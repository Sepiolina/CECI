package certs

// Automatic renewal of ACME certificates (RFC-007 phase 2): the CA's renewal
// window (ARI, RFC 9773) when it offers one, otherwise 2/3 of the lifetime;
// a random time inside the window; backoff after failures, so a broken
// solver does not run into the CA's rate limits; a notice per failure.

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"ceci/internal/audit"
)

// renewBackoff is the wait after the n-th failed automatic renewal in a row.
func renewBackoff(failures int) time.Duration {
	switch failures {
	case 0:
		return 0
	case 1:
		return 15 * time.Minute
	case 2:
		return time.Hour
	case 3:
		return 4 * time.Hour
	}
	return 12 * time.Hour
}

const (
	ariDefaultRecheck = 6 * time.Hour
	ariMinRecheck     = time.Hour
	ariMaxRecheck     = 24 * time.Hour
)

// ARICertID is the RFC 9773 identifier of a certificate:
// base64url(authority key id) "." base64url(DER serial value).
func ARICertID(leaf *x509.Certificate) (string, error) {
	if len(leaf.AuthorityKeyId) == 0 {
		return "", errors.New("the certificate has no authority key identifier")
	}
	der, err := asn1.Marshal(leaf.SerialNumber)
	if err != nil {
		return "", err
	}
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(der, &raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(leaf.AuthorityKeyId) + "." + base64.RawURLEncoding.EncodeToString(raw.Bytes), nil
}

// ariCache remembers each directory's renewalInfo URL ("" = no ARI).
type ariCache struct {
	mu   sync.Mutex
	urls map[string]ariURL
}

type ariURL struct {
	url   string
	until time.Time
}

func (m *Manager) renewalInfoURL(ctx context.Context, dir string) (string, error) {
	m.acme.ari.mu.Lock()
	if v, ok := m.acme.ari.urls[dir]; ok && time.Now().Before(v.until) {
		m.acme.ari.mu.Unlock()
		return v.url, nil
	}
	m.acme.ari.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dir, nil)
	if err != nil {
		return "", err
	}
	resp, err := m.acmeHTTP().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var d struct {
		RenewalInfo string `json:"renewalInfo"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&d); err != nil {
		return "", err
	}
	m.acme.ari.mu.Lock()
	if m.acme.ari.urls == nil {
		m.acme.ari.urls = map[string]ariURL{}
	}
	m.acme.ari.urls[dir] = ariURL{d.RenewalInfo, time.Now().Add(time.Hour)}
	m.acme.ari.mu.Unlock()
	return d.RenewalInfo, nil
}

// ARIWindow is the CA's suggested renewal window.
type ARIWindow struct {
	Start, End time.Time
	Recheck    time.Duration
}

// fetchARI asks the CA when to renew leaf. ok is false when the CA has no ARI.
func (m *Manager) fetchARI(ctx context.Context, dir string, leaf *x509.Certificate) (w ARIWindow, ok bool, err error) {
	base, err := m.renewalInfoURL(ctx, dir)
	if err != nil || base == "" {
		return w, false, err
	}
	id, err := ARICertID(leaf)
	if err != nil {
		return w, false, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(base, "/")+"/"+id, nil)
	if err != nil {
		return w, false, err
	}
	resp, err := m.acmeHTTP().Do(req)
	if err != nil {
		return w, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return w, false, fmt.Errorf("renewal info: %s", resp.Status)
	}
	var body struct {
		SuggestedWindow struct {
			Start time.Time `json:"start"`
			End   time.Time `json:"end"`
		} `json:"suggestedWindow"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&body); err != nil {
		return w, false, err
	}
	w.Start, w.End = body.SuggestedWindow.Start, body.SuggestedWindow.End
	if w.Start.IsZero() || !w.End.After(w.Start) {
		return w, false, errors.New("renewal info: invalid window")
	}
	w.Recheck = ariDefaultRecheck
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
		w.Recheck = time.Duration(s) * time.Second
	}
	w.Recheck = min(max(w.Recheck, ariMinRecheck), ariMaxRecheck)
	return w, true, nil
}

type renewalRow struct {
	serial           string
	ariStart, ariEnd sql.NullInt64
	ariNextCheck     int64
	renewAt, nextTry sql.NullInt64
	failures         int
	lastError        string
}

// AutoRenewACME starts renewals that are due. Orders run in the background;
// their outcome updates acme_renewals (see acmeRenewDone).
func (m *Manager) AutoRenewACME(ctx context.Context) {
	rows, err := m.st.R.QueryContext(ctx, `SELECT id FROM certificates WHERE source = 'acme' AND auto_renew = 1 AND revoked_at IS NULL`)
	if err != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		if err := m.autoRenewOne(ctx, id, time.Now()); err != nil {
			m.log.Warn("acme auto-renew", "cert_id", id, "err", err)
		}
	}
}

func (m *Manager) autoRenewOne(ctx context.Context, id int64, now time.Time) error {
	c, err := m.Get(ctx, fmt.Sprint(id))
	if err != nil {
		return err
	}
	var r renewalRow
	err = m.st.R.QueryRowContext(ctx, `SELECT serial, ari_start, ari_end, ari_next_check, renew_at, next_try_at, failures, last_error
		FROM acme_renewals WHERE cert_id = ?`, id).Scan(&r.serial, &r.ariStart, &r.ariEnd, &r.ariNextCheck, &r.renewAt, &r.nextTry,
		&r.failures, &r.lastError)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && r.serial != c.Serial) {
		r = renewalRow{serial: c.Serial} // a new certificate starts a new schedule
	} else if err != nil {
		return err
	}
	changed := false
	if now.UnixMilli() >= r.ariNextCheck {
		if a, err := m.acmeAccount(ctx, m.st.R, c.Params.ACMEAccount); err == nil {
			if leaf, err := c.Leaf(); err == nil {
				actx, cancel := context.WithTimeout(ctx, 20*time.Second)
				w, ok, err := m.fetchARI(actx, a.Directory, leaf)
				cancel()
				switch {
				case ok:
					if !r.ariStart.Valid || r.ariStart.Int64 != w.Start.UnixMilli() || r.ariEnd.Int64 != w.End.UnixMilli() {
						r.ariStart = sql.NullInt64{Int64: w.Start.UnixMilli(), Valid: true}
						r.ariEnd = sql.NullInt64{Int64: w.End.UnixMilli(), Valid: true}
						r.renewAt = sql.NullInt64{} // the CA moved the window: pick again
					}
					r.ariNextCheck = now.Add(w.Recheck).UnixMilli()
				case err != nil:
					r.ariNextCheck = now.Add(ariMinRecheck).UnixMilli()
				default:
					r.ariNextCheck = now.Add(ariMaxRecheck).UnixMilli()
				}
				changed = true
			}
		}
	}
	if !r.renewAt.Valid {
		r.renewAt = sql.NullInt64{Int64: pickRenewAt(c, r, now).UnixMilli(), Valid: true}
		changed = true
	}
	due := now.UnixMilli() >= r.renewAt.Int64 && (!r.nextTry.Valid || now.UnixMilli() >= r.nextTry.Int64)
	if changed || due {
		if _, err := m.st.W.ExecContext(ctx, `INSERT INTO acme_renewals(cert_id, serial, ari_start, ari_end, ari_next_check, renew_at,
			next_try_at, failures, last_error) VALUES(?,?,?,?,?,?,?,?,?)
			ON CONFLICT(cert_id) DO UPDATE SET serial = excluded.serial, ari_start = excluded.ari_start, ari_end = excluded.ari_end,
			ari_next_check = excluded.ari_next_check, renew_at = excluded.renew_at, next_try_at = excluded.next_try_at,
			failures = excluded.failures, last_error = excluded.last_error`,
			id, r.serial, r.ariStart, r.ariEnd, r.ariNextCheck, r.renewAt, r.nextTry, r.failures, r.lastError); err != nil {
			return err
		}
	}
	if !due || c.Params.Enrolled { // a key on its host: the agent asks (ACMEAgentCert) and sends a CSR
		return nil
	}
	ev := audit.Event{ActorName: "system", ActorKind: "system", Reason: "auto-renew"}
	if _, err := m.RenewACME(ctx, ev, c.Name); err != nil {
		var e *Error
		if errors.As(err, &e) && e.Code == 409 {
			return nil // an order is already running
		}
		m.acmeRenewFailed(context.Background(), c.Name, err.Error())
		return err
	}
	return nil
}

// pickRenewAt is a random time inside the ARI window (now if it has
// passed), or around 2/3 of the lifetime when the CA offers no ARI.
func pickRenewAt(c *Cert, r renewalRow, now time.Time) time.Time {
	if r.ariStart.Valid && r.ariEnd.Valid {
		start, end := time.UnixMilli(r.ariStart.Int64), time.UnixMilli(r.ariEnd.Int64)
		if !now.Before(end) {
			return now
		}
		if start.Before(now) {
			start = now
		}
		return start.Add(time.Duration(rand.Int64N(int64(end.Sub(start)) + 1)))
	}
	life := time.Duration(c.NotAfter-c.NotBefore) * time.Millisecond
	at := time.UnixMilli(c.NotBefore).Add(life * 2 / 3)
	return at.Add(time.Duration(rand.Int64N(int64(life/50) + 1))) // up to 2% later, so certificates spread out
}

// acmeRenewFailed records a failed automatic renewal, backs off and notifies.
func (m *Manager) acmeRenewFailed(ctx context.Context, certName, problem string) {
	c, err := m.Get(ctx, certName)
	if err != nil {
		return
	}
	var failures int
	m.st.R.QueryRowContext(ctx, "SELECT failures FROM acme_renewals WHERE cert_id = ? AND serial = ?", c.ID, c.Serial).Scan(&failures)
	failures++
	next := time.Now().Add(renewBackoff(failures))
	if _, err := m.st.W.ExecContext(ctx, `INSERT INTO acme_renewals(cert_id, serial, failures, next_try_at, last_error, renew_at)
		VALUES(?,?,?,?,?,?) ON CONFLICT(cert_id) DO UPDATE SET failures = excluded.failures, next_try_at = excluded.next_try_at,
		last_error = excluded.last_error`, c.ID, c.Serial, failures, next.UnixMilli(), problem, time.Now().UnixMilli()); err != nil {
		m.log.Error("acme: record renewal failure", "cert", certName, "err", err)
	}
	n := m.noticeFor(c)
	n.Event, n.Status = "cert.acme_failed", c.Status
	n.Text = fmt.Sprintf("Automatic renewal of %s failed (%d in a row, next try %s): %s. It expires in %s.", c.Name, failures,
		next.UTC().Format("2006-01-02 15:04 UTC"), problem, humanDays(time.Until(time.UnixMilli(c.NotAfter))))
	if err := m.Notify(ctx, n); err != nil {
		m.log.Warn("acme: failure notice", "cert", certName, "err", err)
	}
}

// ACMERenewal is the renewal schedule of an ACME certificate (API view).
type ACMERenewal struct {
	AutoRenew bool   `json:"auto_renew"`
	ARIStart  *int64 `json:"ari_start,omitempty"`
	ARIEnd    *int64 `json:"ari_end,omitempty"`
	RenewAt   *int64 `json:"renew_at,omitempty"`
	Failures  int    `json:"failures"`
	NextTryAt *int64 `json:"next_try_at,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

// ACMERenewalOf returns the current schedule of c (empty before the first run).
func (m *Manager) ACMERenewalOf(ctx context.Context, c *Cert) ACMERenewal {
	out := ACMERenewal{AutoRenew: c.AutoRenew}
	var r renewalRow
	if err := m.st.R.QueryRowContext(ctx, `SELECT serial, ari_start, ari_end, renew_at, next_try_at, failures, last_error
		FROM acme_renewals WHERE cert_id = ?`, c.ID).Scan(&r.serial, &r.ariStart, &r.ariEnd, &r.renewAt, &r.nextTry, &r.failures,
		&r.lastError); err != nil || r.serial != c.Serial {
		return out
	}
	p := func(v sql.NullInt64) *int64 {
		if v.Valid {
			return &v.Int64
		}
		return nil
	}
	out.ARIStart, out.ARIEnd, out.RenewAt, out.NextTryAt = p(r.ariStart), p(r.ariEnd), p(r.renewAt), p(r.nextTry)
	out.Failures, out.LastError = r.failures, r.lastError
	return out
}

// isRateLimited reports whether the CA said to slow down.
func isRateLimited(err error) bool {
	var ae *acme.Error
	return errors.As(err, &ae) && strings.HasSuffix(ae.ProblemType, ":rateLimited")
}

// ACMEHealth is what `ceci doctor` reports about ACME.
type ACMEHealth struct {
	Accounts    int
	Unreachable []string // account: error
	SolverIssue []string // solver: problem
	Failing     []string // certificates whose automatic renewal failed
	Manual      []string // ACME certificates without auto-renew
	OwnHTTPS    string   // tls.acme: state of CECI's own certificate; "" when not configured
	OwnHTTPSOK  bool
	HostLate    []string // key on the host, due for more than a day: is its agent running?
}

// CheckACME looks at accounts (directory reachable), solvers (hook command
// usable, secrets readable) and the renewal state of ACME certificates.
func (m *Manager) CheckACME(ctx context.Context) (ACMEHealth, error) {
	var h ACMEHealth
	accts, err := m.ACMEAccounts(ctx)
	if err != nil {
		return h, err
	}
	h.Accounts = len(accts)
	h.OwnHTTPS, h.OwnHTTPSOK = m.acmeServerState(ctx)
	for _, a := range accts {
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if _, err := m.discover(dctx, a.Directory); err != nil {
			h.Unreachable = append(h.Unreachable, a.Name+": "+err.Error())
		}
		cancel()
	}
	solvers, err := m.ACMESolvers(ctx)
	if err != nil {
		return h, err
	}
	for _, s := range solvers {
		switch {
		case len(s.secretEnc) > 0 && !s.unsealedOK:
			h.SolverIssue = append(h.SolverIssue, s.Name+": its secrets cannot be decrypted with this master key")
		case s.Kind == SolverHook && !m.cfg.Inject.AllowHooks:
			h.SolverIssue = append(h.SolverIssue, s.Name+": hook commands are disabled (inject.allow_hooks: false)")
		case s.Kind == SolverHook:
			if err := checkHookCommand(s.Command); err != nil {
				h.SolverIssue = append(h.SolverIssue, s.Name+": "+err.Error())
			}
		}
	}
	rows, err := m.st.R.QueryContext(ctx, `SELECT c.name, c.auto_renew, COALESCE(r.failures, 0), COALESCE(r.last_error, ''),
		COALESCE(json_extract(c.params, '$.enrolled'), 0), COALESCE(r.renew_at, 0)
		FROM certificates c LEFT JOIN acme_renewals r ON r.cert_id = c.id AND r.serial = c.serial
		WHERE c.source = 'acme' AND c.revoked_at IS NULL ORDER BY c.name`)
	if err != nil {
		return h, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, last string
		var auto bool
		var failures int
		var onHost bool
		var renewAt int64
		if err := rows.Scan(&name, &auto, &failures, &last, &onHost, &renewAt); err != nil {
			return h, err
		}
		switch {
		case !auto:
			h.Manual = append(h.Manual, name)
		case failures > 0:
			h.Failing = append(h.Failing, fmt.Sprintf("%s (%d failed: %s)", name, failures, last))
		case onHost && renewAt > 0 && time.Since(time.UnixMilli(renewAt)) > 24*time.Hour:
			h.HostLate = append(h.HostLate, name)
		}
	}
	return h, rows.Err()
}
