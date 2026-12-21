package certs

// ACME phase 3a (RFC-007): revoking at the CA, converting an imported
// certificate, and certificates whose key never leaves the service's host
// (the host's agent sends a CSR).

import (
	"context"
	"crypto"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"ceci/internal/audit"
	"ceci/internal/pki"
	"ceci/internal/store"
)

// ---- revoke at the CA ----

// acmeRevocationReason maps CECI's free-text reason to the RFC 5280 code sent
// to the CA. Text that names none of them is "unspecified".
func acmeRevocationReason(reason string) acme.CRLReasonCode {
	switch strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(reason)) {
	case "keycompromise", "keycompromised", "compromised":
		return acme.CRLReasonKeyCompromise
	case "affiliationchanged":
		return acme.CRLReasonAffiliationChanged
	case "superseded":
		return acme.CRLReasonSuperseded
	case "cessationofoperation":
		return acme.CRLReasonCessationOfOperation
	}
	return acme.CRLReasonUnspecified
}

// revokeAtCA revokes c at its CA with the account key and returns what
// happened, for the audit log.
func (m *Manager) revokeAtCA(ctx context.Context, c *Cert, reason string, localOnly bool) (string, error) {
	if localOnly {
		return "not asked (local_only)", nil
	}
	if time.Now().UnixMilli() >= c.NotAfter {
		return "not asked (expired)", nil
	}
	fail := func(err error) (string, error) {
		return "", errf(502, "the CA did not revoke %s: %s. Nothing was changed; if this CA is gone for good, repeat with local_only",
			c.Name, acmeProblem(err))
	}
	a, err := m.acmeAccount(ctx, m.st.R, c.Params.ACMEAccount)
	if err != nil {
		return fail(err)
	}
	cl, err := m.acmeClient(a)
	if err != nil {
		return fail(err)
	}
	leaf, err := c.Leaf()
	if err != nil {
		return fail(err)
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Revoked there already counts as done (x/crypto/acme returns no error).
	if err := cl.RevokeCert(rctx, nil, leaf.Raw, acmeRevocationReason(reason)); err != nil {
		return fail(err)
	}
	return "revoked", nil
}

// ---- convert an imported certificate ----

// ACMEConvertInput says how to order the replacement of an imported certificate.
type ACMEConvertInput struct {
	Account   string `json:"account"`
	Solver    string `json:"solver"`
	Profile   string `json:"profile"`
	KeyType   string `json:"key_type"`   // default: as the imported certificate, else ecdsa-p256
	AutoRenew *bool  `json:"auto_renew"` // default true
}

// ConvertToACME orders a certificate for the names of an imported one. The
// imported certificate stays in use until the new one is there; then it is
// replaced in place, so its bindings and history stay.
func (m *Manager) ConvertToACME(ctx context.Context, ev audit.Event, ref string, in ACMEConvertInput) (*ACMEOrder, error) {
	c, err := m.Get(ctx, ref)
	if err != nil {
		return nil, err
	}
	if c.Source != "imported" {
		return nil, errf(400, "only imported certificates can be converted to ACME")
	}
	leaf, err := c.Leaf()
	if err != nil {
		return nil, err
	}
	if len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) > 0 {
		return nil, errf(400, "%s has names other than DNS names (IP, e-mail or URI), which CECI cannot order through ACME", c.Name)
	}
	if len(leaf.DNSNames) == 0 {
		return nil, errf(400, "%s has no DNS names to order", c.Name)
	}
	if in.KeyType == "" {
		if in.KeyType = pki.KeyType(leaf.PublicKey); !pki.ValidKeyType(in.KeyType) {
			in.KeyType = pki.KeyECDSAP256
		}
	}
	p, a, err := m.checkOrder(ctx, ACMEOrderInput{Account: in.Account, Names: leaf.DNSNames, Solver: in.Solver, Profile: in.Profile,
		KeyType: in.KeyType, Service: c.Service, AutoRenew: in.AutoRenew == nil || *in.AutoRenew})
	if err != nil {
		return nil, err
	}
	p.ConvertSerial = c.Serial
	return m.startOrder(ctx, ev, a, c.Name, "convert", p)
}

// finishConvert puts the ordered certificate in the place of the imported one.
func (m *Manager) finishConvert(ctx context.Context, tx *store.Tx, o *ACMEOrder, p acmeOrderParams, params Params,
	leaf *x509.Certificate, chain []*x509.Certificate, key crypto.Signer, chainStatus string) (int64, error) {
	c, err := m.get(ctx, tx, o.CertName)
	if err != nil {
		return 0, err
	}
	if c.Source != "imported" || c.Serial != p.ConvertSerial {
		return 0, fmt.Errorf("%s was replaced while the order was running", c.Name)
	}
	if c.RevokedAt != nil && *c.RevokedAt >= o.CreatedAt {
		return 0, fmt.Errorf("%s was revoked while the order was running", c.Name)
	}
	if err := m.replaceLeaf(ctx, tx, c, leaf, chain, key, "set", chainStatus, false); err != nil {
		return 0, err
	}
	params.Service = c.Service
	pj, _ := json.Marshal(params)
	_, err = tx.ExecContext(ctx, `UPDATE certificates SET source = 'acme', profile = ?, params = ?, keep_key = 1, auto_renew = ? WHERE id = ?`,
		pki.ProfileOf(leaf), string(pj), p.AutoRenew, c.ID)
	return c.ID, err
}

// ---- the key stays on the host ----

const (
	// awaitingCSRFor is how long an order waits for its host's first CSR.
	awaitingCSRFor = 7 * 24 * time.Hour
	// earlyCSREvery limits CSRs for a certificate that is not due (a host
	// that lost its key). Two hosts that share one certificate would
	// otherwise replace each other's until the CA's rate limit.
	earlyCSREvery = 24 * time.Hour
)

// expireAwaitingTx closes an order whose host never sent a CSR.
func expireAwaitingTx(ctx context.Context, tx *store.Tx, certName string) error {
	_, err := tx.ExecContext(ctx, `UPDATE acme_orders SET status = 'invalid', finished_at = ?, problem = 'no CSR came from the host in time'
		WHERE cert_name = ? AND status = 'awaiting_csr' AND created_at < ?`, store.Now(), certName, store.Now()-awaitingCSRFor.Milliseconds())
	return err
}

// OpenACMEOrders lists the latest order of every name that has no
// certificate yet, when it is running, waiting for a CSR or failed in the
// last week.
func (m *Manager) OpenACMEOrders(ctx context.Context) ([]*ACMEOrder, error) {
	rows, err := m.st.R.QueryContext(ctx, "SELECT "+acmeOrderCols+` FROM acme_orders o JOIN acme_accounts a ON a.id = o.account_id
		WHERE o.kind = 'order' AND o.id IN (SELECT MAX(id) FROM acme_orders GROUP BY cert_name)
		AND NOT EXISTS (SELECT 1 FROM certificates c WHERE c.name = o.cert_name)
		AND (o.status IN ('pending','awaiting_csr') OR (o.status = 'invalid' AND o.problem != ? AND o.finished_at > ?))
		ORDER BY o.id DESC LIMIT 100`, orderCancelled, store.Now()-awaitingCSRFor.Milliseconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ACMEOrder{}
	for rows.Next() {
		o, _, err := scanACMEOrder(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// orderCancelled is the problem recorded on an order an admin withdrew.
const orderCancelled = "cancelled"

// CancelACMEOrder withdraws an order that still waits for a host's CSR.
func (m *Manager) CancelACMEOrder(ctx context.Context, ev audit.Event, id int64) error {
	o, err := m.ACMEOrderByID(ctx, id)
	if err != nil {
		return err
	}
	return m.st.Tx(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE acme_orders SET status = 'invalid', finished_at = ?, problem = ?
			WHERE id = ? AND status = 'awaiting_csr'`, store.Now(), orderCancelled, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errf(409, "only an order that waits for a host's CSR can be cancelled")
		}
		ev.Action, ev.Resource = "cert.acme.cancel", "cert/"+o.CertName
		ev.Detail = merge(ev.Detail, map[string]any{"order_id": id})
		return m.audit.LogTx(ctx, tx, ev)
	})
}

// ACMEAgentInfo is what a host needs to keep an ACME certificate whose key it holds.
type ACMEAgentInfo struct {
	Name        string   `json:"name"`
	Names       []string `json:"names"` // DNS names the CSR must have
	KeyType     string   `json:"key_type"`
	Due         bool     `json:"due"` // send a CSR now
	NextTryAt   *int64   `json:"next_try_at,omitempty"`
	OrderStatus string   `json:"order_status"` // of the latest order
	Problem     string   `json:"problem,omitempty"`
	Serial      string   `json:"serial"` // current certificate; "" before the first
	Certificate string   `json:"certificate,omitempty"`
	Chain       string   `json:"chain,omitempty"`
	CA          string   `json:"ca,omitempty"`
	FullChain   string   `json:"fullchain,omitempty"`
}

// hostKeyCert finds the certificate (or, before the first one, the waiting
// order) called name whose key lives on a host of the service principalID.
func (m *Manager) hostKeyCert(ctx context.Context, name string, principalID int64) (*Cert, *ACMEOrder, acmeOrderParams, error) {
	// One answer for "not yours" and "does not exist".
	denied := errf(403, "there is no ACME certificate %q with its key on a host of this service", name)
	var none acmeOrderParams
	o, p, err := scanACMEOrder(m.st.R.QueryRowContext(ctx, "SELECT "+acmeOrderCols+
		" FROM acme_orders o JOIN acme_accounts a ON a.id = o.account_id WHERE o.cert_name = ? ORDER BY o.id DESC LIMIT 1", name))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, nil, none, err
	}
	c, err := m.Get(ctx, name)
	switch {
	case err == nil:
		if c.Name != name || c.Source != "acme" || !c.Params.Enrolled || c.PrincipalID == nil || *c.PrincipalID != principalID {
			return nil, nil, none, denied
		}
		return c, o, p, nil
	case !errors.Is(err, store.ErrNotFound):
		return nil, nil, none, err
	}
	if o == nil || o.Kind != "order" || !p.KeyOnHost {
		return nil, nil, none, denied
	}
	pid, err := servicePrincipal(ctx, m.st.R, p.Service)
	if err != nil || pid == nil || *pid != principalID {
		return nil, nil, none, denied
	}
	return nil, o, p, nil
}

// hostRenewal reports whether the host should renew c now, and until when it
// has to wait after a failure.
func (m *Manager) hostRenewal(ctx context.Context, c *Cert, now time.Time) (due bool, nextTry *int64) {
	r := m.ACMERenewalOf(ctx, c)
	if r.NextTryAt != nil && now.UnixMilli() < *r.NextTryAt {
		return false, r.NextTryAt
	}
	at := c.NotBefore + (c.NotAfter-c.NotBefore)*2/3 // until the schedule is there
	if r.RenewAt != nil {
		at = *r.RenewAt
	}
	return now.UnixMilli() >= at, nil
}

// ACMEAgentCert is the host's view of a certificate whose key it holds.
func (m *Manager) ACMEAgentCert(ctx context.Context, name string, principalID int64) (*ACMEAgentInfo, error) {
	c, o, p, err := m.hostKeyCert(ctx, name, principalID)
	if err != nil {
		return nil, err
	}
	out := &ACMEAgentInfo{Name: name}
	if o != nil {
		out.OrderStatus, out.Problem = o.Status, o.Problem
	}
	if c == nil {
		out.Names, out.KeyType, out.Due = p.Names, p.KeyType, o.Status == "awaiting_csr"
		return out, nil
	}
	if c.RevokedAt != nil {
		return nil, errf(409, "%s is revoked", name)
	}
	out.Names, out.KeyType, out.Serial = c.Params.SANs, c.Params.KeyType, c.Serial
	out.Due, out.NextTryAt = m.hostRenewal(ctx, c, time.Now())
	f, err := m.FilesFor(c, false)
	if err != nil {
		return nil, err
	}
	out.Certificate, out.Chain, out.CA, out.FullChain = string(f.Cert), string(f.Chain), string(f.CA), string(f.FullChain)
	return out, nil
}

// checkHostCSR makes sure a CSR asks for exactly the names the admin set.
func checkHostCSR(csrPEM string, names []string) (*x509.CertificateRequest, error) {
	csr, err := pki.ParseCSR(csrPEM)
	if err != nil {
		return nil, errf(400, "%v", err)
	}
	if kt := pki.KeyType(csr.PublicKey); !pki.ValidKeyType(kt) {
		return nil, errf(400, "the CSR's key is %s; use ecdsa-p256, ecdsa-p384, rsa-2048 or rsa-4096", kt)
	}
	if len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) > 0 || !sameNames(csr.DNSNames, names) ||
		(csr.Subject.CommonName != "" && !slices.Contains(names, strings.ToLower(csr.Subject.CommonName))) {
		return nil, errf(400, "the CSR must ask for exactly these names: %s", strings.Join(names, ", "))
	}
	return csr, nil
}

// SubmitACMECSR orders (or renews) the certificate called name for a key its
// host made. The names, account and solver are the ones an admin set.
func (m *Manager) SubmitACMECSR(ctx context.Context, ev audit.Event, name string, principalID int64, csrPEM string) (*ACMEOrder, error) {
	c, o, p, err := m.hostKeyCert(ctx, name, principalID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return m.submitFirstCSR(ctx, ev, o, p, csrPEM)
	}
	if c.RevokedAt != nil {
		return nil, errf(409, "%s is revoked", name)
	}
	csr, err := checkHostCSR(csrPEM, c.Params.SANs)
	if err != nil {
		return nil, err
	}
	leaf, err := c.Leaf()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	due, nextTry := m.hostRenewal(ctx, c, now)
	if nextTry != nil {
		return nil, errf(429, "the last renewal of %s failed; try again after %s", name, time.UnixMilli(*nextTry).UTC().Format(time.RFC3339))
	}
	if !due && o != nil && o.Status == "valid" && o.FinishedAt != nil && now.Sub(time.UnixMilli(*o.FinishedAt)) < earlyCSREvery {
		return nil, errf(429, "%s was issued less than %s ago and is not due: do two hosts share it? Each host needs its own certificate",
			name, earlyCSREvery)
	}
	if string(csr.RawSubjectPublicKeyInfo) == string(leaf.RawSubjectPublicKeyInfo) {
		return nil, errf(400, "make a new key for each certificate")
	}
	a, err := m.acmeAccount(ctx, m.st.R, c.Params.ACMEAccount)
	if err != nil {
		return nil, err
	}
	rp := acmeOrderParams{Names: c.Params.SANs, Solver: c.Params.ACMESolver, Profile: c.Params.ACMEProfile,
		KeyType: c.Params.KeyType, Service: c.Service, KeyOnHost: true}
	return m.startOrderWith(ctx, ev, a, c.Name, "renew", rp, csr.Raw)
}

// submitFirstCSR hands the host's CSR to the order an admin defined.
func (m *Manager) submitFirstCSR(ctx context.Context, ev audit.Event, o *ACMEOrder, p acmeOrderParams, csrPEM string) (*ACMEOrder, error) {
	csr, err := checkHostCSR(csrPEM, p.Names)
	if err != nil {
		return nil, err
	}
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		// Only one CSR wins, and only while the order is fresh.
		res, err := tx.ExecContext(ctx, "UPDATE acme_orders SET status = 'pending', csr = ? WHERE id = ? AND status = 'awaiting_csr' AND created_at >= ?",
			csr.Raw, o.ID, store.Now()-awaitingCSRFor.Milliseconds())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errf(409, "the order for %s does not wait for a CSR any more: an admin has to order it again", o.CertName)
		}
		ev.Action, ev.Resource = "cert.acme.csr", "cert/"+o.CertName
		ev.Detail = merge(ev.Detail, map[string]any{"order_id": o.ID, "names": p.Names})
		if err := m.audit.LogTx(ctx, tx, ev); err != nil {
			return err
		}
		m.runAfterCommit(tx, o.ID, ev)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return m.ACMEOrderByID(ctx, o.ID)
}
