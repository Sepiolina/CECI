package certs

// CECI's own HTTPS certificate from an ACME CA (tls.acme, RFC-007 section
// 4.5). It is an ordinary ACME certificate called ceci-acme whose parameters
// come from ceci.yaml. Until it exists, and for every name it does not
// cover, `listen` presents the internal certificate.

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ceci/internal/audit"
	"ceci/internal/store"
)

// ServerACMEName is the certificate `listen` uses with tls.acme.
const ServerACMEName = "ceci-acme"

func (m *Manager) isACMEServerCert(name string) bool {
	return name == ServerACMEName && m.cfg.TLS.ACME.Enabled()
}

// ACMETLSConfig is TLSConfig for `listen` with tls.acme.
func (m *Manager) ACMETLSConfig() *tls.Config {
	cfg := m.TLSConfig(nil, false)
	cfg.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		// Clients that ask for another name, or for none (an IP address), trust
		// the internal CA or nothing: the public certificate cannot help them.
		if c := m.serverACME.Load(); c != nil && h.ServerName != "" && time.Now().Before(c.Leaf.NotAfter) &&
			c.Leaf.VerifyHostname(h.ServerName) == nil {
			return c, nil
		}
		return m.getCertificate(h)
	}
	return cfg
}

// LoadACMEServerCert takes the stored certificate into use. Having none yet is not an error.
func (m *Manager) LoadACMEServerCert(ctx context.Context) error {
	c, err := m.Get(ctx, ServerACMEName)
	if errors.Is(err, store.ErrNotFound) || (err == nil && c.RevokedAt != nil) {
		m.serverACME.Store(nil)
		return nil
	}
	if err != nil {
		return err
	}
	f, err := m.FilesFor(c, true)
	if err != nil {
		return err
	}
	kp, err := tls.X509KeyPair(f.FullChain, f.Key)
	if err != nil {
		return err
	}
	m.serverACME.Store(&kp)
	return nil
}

// EnsureACMEServerCert orders the certificate when there is none, when it was
// revoked, or when tls.acme changed. Renewals are AutoRenewACME's work.
func (m *Manager) EnsureACMEServerCert(ctx context.Context) error {
	w := m.cfg.TLS.ACME
	if !w.Enabled() {
		return nil
	}
	c, err := m.Get(ctx, ServerACMEName)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	kind := "order"
	if c != nil {
		if c.RevokedAt == nil && m.acmeServerMatches(c) {
			if m.serverACME.Load() == nil {
				return m.LoadACMEServerCert(ctx)
			}
			return nil
		}
		kind = "renew"
	}
	if wait, err := m.acmeServerWaits(ctx, time.Now()); err != nil || wait {
		return err
	}
	p, a, err := m.checkOrder(ctx, ACMEOrderInput{Account: w.Account, Names: w.Names, Solver: w.Solver, Profile: w.Profile,
		AutoRenew: true, Notes: "CECI's own HTTPS certificate (tls.acme in ceci.yaml). Renewed automatically."})
	if err != nil {
		return err
	}
	_, err = m.startOrder(ctx, audit.Event{ActorName: "system", ActorKind: "system", Reason: "tls.acme"}, a, ServerACMEName, kind, p)
	return err
}

// acmeServerMatches reports whether c is what tls.acme asks for.
func (m *Manager) acmeServerMatches(c *Cert) bool {
	w := m.cfg.TLS.ACME
	return sameNames(c.Params.SANs, w.Names) && c.Params.ACMEAccount == w.Account &&
		c.Params.ACMESolver == w.Solver && (w.Profile == "" || c.Params.ACMEProfile == w.Profile)
}

// acmeServerWaits reports whether an order is running, or failed so recently
// that the next one has to wait. A change in ceci.yaml ends the wait.
func (m *Manager) acmeServerWaits(ctx context.Context, now time.Time) (bool, error) {
	rows, err := m.st.R.QueryContext(ctx, "SELECT "+acmeOrderCols+
		" FROM acme_orders o JOIN acme_accounts a ON a.id = o.account_id WHERE o.cert_name = ? ORDER BY o.id DESC LIMIT 10", ServerACMEName)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	w := m.cfg.TLS.ACME
	failures := 0
	var last int64
	for rows.Next() {
		o, p, err := scanACMEOrder(rows)
		if err != nil {
			return false, err
		}
		if o.Status == "pending" {
			return true, nil
		}
		if o.Status != "invalid" || !sameNames(p.Names, w.Names) || o.Account != w.Account ||
			p.Solver != w.Solver || (w.Profile != "" && p.Profile != w.Profile) {
			break
		}
		if strings.HasPrefix(o.Problem, orderInterrupted) {
			continue // a restart, not a refusal
		}
		if failures == 0 && o.FinishedAt != nil {
			last = *o.FinishedAt
		}
		failures++
	}
	return now.Before(time.UnixMilli(last).Add(renewBackoff(failures))), rows.Err()
}

// acmeServerState is what doctor says about tls.acme ("" when not set).
func (m *Manager) acmeServerState(ctx context.Context) (state string, ok bool) {
	w := m.cfg.TLS.ACME
	if !w.Enabled() {
		return "", false
	}
	c, err := m.Get(ctx, ServerACMEName)
	if err == nil && c.RevokedAt == nil && c.NotAfter > store.Now() && m.acmeServerMatches(c) {
		return fmt.Sprintf("%s from %s, valid until %s", strings.Join(c.Params.SANs, ", "), c.Params.ACMEAccount,
			time.UnixMilli(c.NotAfter).UTC().Format("2006-01-02")), true
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err.Error(), false
	}
	if _, err := m.acmeAccount(ctx, m.st.R, w.Account); err != nil {
		return fmt.Sprintf("there is no ACME account %q; make it in Settings -> ACME", w.Account), false
	}
	var status, problem string
	err = m.st.R.QueryRowContext(ctx, "SELECT status, problem FROM acme_orders WHERE cert_name = ? ORDER BY id DESC LIMIT 1",
		ServerACMEName).Scan(&status, &problem)
	switch {
	case errors.Is(err, sql.ErrNoRows) || status == "valid":
		return "not ordered yet; a running CECI orders it within 5 minutes", false
	case err != nil:
		return err.Error(), false
	case status == "pending":
		return "the order is running", false
	}
	return "the last order failed: " + problem, false
}

// sameNames compares DNS names without order, case or duplicates.
func sameNames(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, n := range in {
			if n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), "."); n != "" { // as cleanACMENames
				out = append(out, n)
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}
