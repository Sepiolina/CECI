package certs

// ACME client (RFC-007 phase 1): accounts at an ACME CA, orders answered with
// http-01, and certificates stored as source "acme" so the existing bindings,
// notices and audit apply. Orders run in the background because a CA can take
// longer than an HTTP request; acme_orders records each one and why it failed.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"ceci/internal/audit"
	"ceci/internal/pki"
	"ceci/internal/store"
)

// ACMEDirectories are the directory presets an account can name instead of a URL.
var ACMEDirectories = map[string]string{
	"letsencrypt":         "https://acme-v02.api.letsencrypt.org/directory",
	"letsencrypt-staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
}

// DefaultACMEProfile is used when the CA offers it and the order names none
// (RFC-007 Q3: 45-day certificates, where the industry lands in 2028).
const DefaultACMEProfile = "tlsserver"

const acmeOrderTimeout = 10 * time.Minute

// acmeState is the manager's ACME runtime: the HTTP client and the http-01
// answers of running orders.
type acmeState struct {
	mu     sync.Mutex
	hc     *http.Client
	tokens map[string]string // http-01 token -> key authorization
	wg     sync.WaitGroup    // running orders (tests wait for them)
	ari    ariCache
}

func (m *Manager) acmeHTTP() *http.Client {
	m.acme.mu.Lock()
	defer m.acme.mu.Unlock()
	if m.acme.hc == nil {
		m.acme.hc = &http.Client{Timeout: 30 * time.Second}
	}
	return m.acme.hc
}

// SetACMEHTTPClient replaces the client used to talk to ACME CAs (tests, or
// a proxy that needs its own transport).
func (m *Manager) SetACMEHTTPClient(c *http.Client) {
	m.acme.mu.Lock()
	m.acme.hc = c
	m.acme.mu.Unlock()
}

// ACMEChallenge answers GET /.well-known/acme-challenge/{token} while an
// order is waiting for its http-01 validation.
func (m *Manager) ACMEChallenge(token string) (string, bool) {
	m.acme.mu.Lock()
	defer m.acme.mu.Unlock()
	ka, ok := m.acme.tokens[token]
	return ka, ok
}

func (m *Manager) setChallenge(token, keyAuth string) func() {
	m.acme.mu.Lock()
	if m.acme.tokens == nil {
		m.acme.tokens = map[string]string{}
	}
	m.acme.tokens[token] = keyAuth
	m.acme.mu.Unlock()
	return func() {
		m.acme.mu.Lock()
		delete(m.acme.tokens, token)
		m.acme.mu.Unlock()
	}
}

// WaitACME waits until no order is running (tests).
func (m *Manager) WaitACME() { m.acme.wg.Wait() }

// ---- directories and accounts ----

// ResolveACMEDirectory turns a preset name or an https URL into a directory URL.
func ResolveACMEDirectory(s string) (string, error) {
	s = strings.TrimSpace(s)
	if u, ok := ACMEDirectories[s]; ok {
		return u, nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errf(400, "directory must be letsencrypt, letsencrypt-staging or an https:// directory URL")
	}
	return u.String(), nil
}

// ACMEDirectoryInfo is what a CA's directory says, shown before an owner
// accepts its terms.
type ACMEDirectoryInfo struct {
	URL                     string            `json:"url"`
	Terms                   string            `json:"terms"`
	Website                 string            `json:"website"`
	Profiles                map[string]string `json:"profiles"`
	ExternalAccountRequired bool              `json:"external_account_required"`
}

func (m *Manager) discover(ctx context.Context, dir string) (acme.Directory, error) {
	cl := &acme.Client{DirectoryURL: dir, HTTPClient: m.acmeHTTP(), UserAgent: "ceci"}
	d, err := cl.Discover(ctx)
	if err != nil {
		return d, errf(502, "the ACME directory %s did not answer: %v", dir, err)
	}
	return d, nil
}

// ACMEDirectory fetches a CA's directory.
func (m *Manager) ACMEDirectory(ctx context.Context, directory string) (*ACMEDirectoryInfo, error) {
	dir, err := ResolveACMEDirectory(directory)
	if err != nil {
		return nil, err
	}
	d, err := m.discover(ctx, dir)
	if err != nil {
		return nil, err
	}
	info := &ACMEDirectoryInfo{URL: dir, Terms: d.Terms, Website: d.Website, Profiles: map[string]string{},
		ExternalAccountRequired: d.ExternalAccountRequired}
	for k, v := range d.Profiles {
		info.Profiles[string(k)] = v
	}
	return info, nil
}

// ACMEAccount is the API view of an account (never its key).
type ACMEAccount struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Directory  string `json:"directory"`
	AccountURL string `json:"account_url"`
	Contact    string `json:"contact"`
	EABKID     string `json:"eab_kid,omitempty"`
	TermsURL   string `json:"terms_url"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  int64  `json:"created_at"`
	Certs      int    `json:"certs"`

	keyEnc, dek []byte
}

// ACMEAccountInput registers an account. AgreeTerms must repeat the CA's
// terms-of-service URL: that is the owner's explicit acceptance.
type ACMEAccountInput struct {
	Name       string `json:"name"`
	Directory  string `json:"directory"`
	Contact    string `json:"contact"`
	AgreeTerms string `json:"agree_terms"`
	EABKID     string `json:"eab_kid"`
	EABHMAC    string `json:"eab_hmac"` // base64url, as CAs show it; used once, not stored
}

func acmeKeyAAD(name string) []byte { return []byte("acmeacct/" + name) }

const acmeAccountCols = `a.id, a.name, a.directory, a.account_url, a.contact, a.eab_kid, a.terms_url, a.created_by, a.created_at,
	a.key_enc, a.dek, (SELECT COUNT(*) FROM certificates c WHERE c.source = 'acme' AND json_extract(c.params, '$.acme_account') = a.name)`

func scanACMEAccount(sc interface{ Scan(...any) error }) (*ACMEAccount, error) {
	var a ACMEAccount
	err := sc.Scan(&a.ID, &a.Name, &a.Directory, &a.AccountURL, &a.Contact, &a.EABKID, &a.TermsURL, &a.CreatedBy, &a.CreatedAt,
		&a.keyEnc, &a.dek, &a.Certs)
	return &a, err
}

// ACMEAccounts lists the accounts.
func (m *Manager) ACMEAccounts(ctx context.Context) ([]*ACMEAccount, error) {
	rows, err := m.st.R.QueryContext(ctx, "SELECT "+acmeAccountCols+" FROM acme_accounts a ORDER BY a.name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ACMEAccount{}
	for rows.Next() {
		a, err := scanACMEAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (m *Manager) acmeAccount(ctx context.Context, q store.Querier, name string) (*ACMEAccount, error) {
	a, err := scanACMEAccount(q.QueryRowContext(ctx, "SELECT "+acmeAccountCols+" FROM acme_accounts a WHERE a.name = ?", name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errf(404, "no ACME account named %q", name)
	}
	return a, err
}

// acmeClient is a client signed in as account a.
func (m *Manager) acmeClient(a *ACMEAccount) (*acme.Client, error) {
	p, err := m.kr.Open(a.keyEnc, a.dek, acmeKeyAAD(a.Name))
	if err != nil {
		return nil, err
	}
	key, err := pki.ParseKey(p)
	clear(p)
	if err != nil {
		return nil, err
	}
	return &acme.Client{Key: key, KID: acme.KeyID(a.AccountURL), DirectoryURL: a.Directory, HTTPClient: m.acmeHTTP(), UserAgent: "ceci"}, nil
}

// CreateACMEAccount registers a new account key with the CA and stores it.
func (m *Manager) CreateACMEAccount(ctx context.Context, ev audit.Event, in ACMEAccountInput) (*ACMEAccount, error) {
	in.Name = strings.TrimSpace(in.Name)
	if !ValidName(in.Name) {
		return nil, errf(400, "invalid name (letters, digits, . _ -; up to 64)")
	}
	dir, err := ResolveACMEDirectory(in.Directory)
	if err != nil {
		return nil, err
	}
	var contact []string
	if c := strings.TrimSpace(in.Contact); c != "" {
		addr, err := mail.ParseAddress(strings.TrimPrefix(c, "mailto:"))
		if err != nil || addr.Name != "" {
			return nil, errf(400, "contact must be an e-mail address")
		}
		in.Contact = addr.Address
		contact = []string{"mailto:" + addr.Address}
	}
	if _, err := m.acmeAccount(ctx, m.st.R, in.Name); err == nil {
		return nil, errf(409, "an ACME account named %q already exists", in.Name)
	}
	d, err := m.discover(ctx, dir)
	if err != nil {
		return nil, err
	}
	if d.Terms != "" && strings.TrimSpace(in.AgreeTerms) != d.Terms {
		return nil, errf(400, "this CA's terms of service are at %s: read them, then send that URL as agree_terms to accept", d.Terms)
	}
	var eab *acme.ExternalAccountBinding
	if in.EABKID != "" || in.EABHMAC != "" {
		hmacKey, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(in.EABHMAC), "="))
		if err != nil || len(hmacKey) == 0 || in.EABKID == "" {
			return nil, errf(400, "external account binding needs eab_kid and eab_hmac (base64url) from the CA")
		}
		eab = &acme.ExternalAccountBinding{KID: strings.TrimSpace(in.EABKID), Key: hmacKey}
		defer clear(hmacKey)
	} else if d.ExternalAccountRequired {
		return nil, errf(400, "this CA requires an external account binding: give eab_kid and eab_hmac from your CA account")
	}
	key, err := pki.GenerateKey(pki.KeyECDSAP256)
	if err != nil {
		return nil, err
	}
	cl := &acme.Client{Key: key, DirectoryURL: dir, HTTPClient: m.acmeHTTP(), UserAgent: "ceci"}
	acct, err := cl.Register(ctx, &acme.Account{Contact: contact, ExternalAccountBinding: eab},
		func(tos string) bool { return tos == d.Terms })
	if err != nil {
		return nil, errf(502, "the CA refused the registration: %s", acmeProblem(err))
	}
	p, err := pki.EncodeKey(key)
	if err != nil {
		return nil, err
	}
	enc, dek, err := m.kr.Seal(p, acmeKeyAAD(in.Name))
	clear(p)
	if err != nil {
		return nil, err
	}
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO acme_accounts(name, directory, account_url, contact, key_enc, dek, eab_kid,
			terms_url, created_by, created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			in.Name, dir, acct.URI, in.Contact, enc, dek, in.EABKID, d.Terms, ev.ActorName, store.Now()); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return errf(409, "an ACME account named %q already exists", in.Name)
			}
			return err
		}
		ev.Action, ev.Resource = "acme.account.create", "acme-account/"+in.Name
		ev.Detail = merge(ev.Detail, map[string]any{"directory": dir, "account_url": acct.URI, "terms_url": d.Terms,
			"eab_kid": in.EABKID, "contact": in.Contact != ""})
		return m.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	return m.acmeAccount(ctx, m.st.R, in.Name)
}

// DeleteACMEAccount deactivates the account at the CA (best effort) and
// forgets it. Accounts still used by a certificate are kept.
func (m *Manager) DeleteACMEAccount(ctx context.Context, ev audit.Event, name string) error {
	a, err := m.acmeAccount(ctx, m.st.R, name)
	if err != nil {
		return err
	}
	if a.Certs > 0 {
		return errf(409, "%d certificate(s) renew through %s: delete them or move them to another account first", a.Certs, name)
	}
	var running int
	m.st.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM acme_orders WHERE account_id = ? AND status IN ('pending','awaiting_csr')", a.ID).Scan(&running)
	if running > 0 {
		return errf(409, "an order is running or waiting for a host's CSR on %s; try again when it has finished", name)
	}
	deactivated := ""
	if cl, err := m.acmeClient(a); err == nil {
		dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		if err := cl.DeactivateReg(dctx); err != nil {
			deactivated = acmeProblem(err)
		}
		cancel()
	}
	return m.st.Tx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM acme_accounts WHERE id = ?", a.ID); err != nil {
			return err
		}
		ev.Action, ev.Resource = "acme.account.delete", "acme-account/"+name
		d := map[string]any{"directory": a.Directory, "account_url": a.AccountURL, "deactivated": deactivated == ""}
		if deactivated != "" {
			d["deactivate_error"] = deactivated
		}
		ev.Detail = merge(ev.Detail, d)
		return m.audit.LogTx(ctx, tx, ev)
	})
}

// ---- orders ----

// ACMEOrderInput asks for a new certificate from an ACME CA.
type ACMEOrderInput struct {
	Name      string   `json:"name"`
	Account   string   `json:"account"`
	Names     []string `json:"names"`    // DNS names; the first is the subject
	Solver    string   `json:"solver"`   // "" = CECI answers http-01 itself
	Profile   string   `json:"profile"`  // CA profile; "" = tlsserver when offered
	KeyType   string   `json:"key_type"` // default ecdsa-p256
	Service   string   `json:"service"`
	AutoRenew bool     `json:"auto_renew"`
	Notes     string   `json:"notes"`
	// KeyOnHost: the service's host makes the key and sends a CSR (ceci agent,
	// a cert sink with acme: true); CECI never holds the key. Needs Service.
	KeyOnHost bool `json:"key_on_host"`
}

// ACMEOrder is one order (new certificate or renewal) and its outcome.
type ACMEOrder struct {
	ID         int64    `json:"id"`
	CertName   string   `json:"cert_name"`
	Account    string   `json:"account"`
	Kind       string   `json:"kind"`
	Status     string   `json:"status"` // awaiting_csr | pending | valid | invalid
	Names      []string `json:"names"`
	Profile    string   `json:"profile"`
	OrderURL   string   `json:"order_url"`
	Serial     string   `json:"serial"`
	Problem    string   `json:"problem"`
	CreatedBy  string   `json:"created_by"`
	CreatedAt  int64    `json:"created_at"`
	FinishedAt *int64   `json:"finished_at"`
}

type acmeOrderParams struct {
	Names     []string `json:"names"`
	Solver    string   `json:"solver,omitempty"`
	Profile   string   `json:"profile"`
	KeyType   string   `json:"key_type"`
	Service   string   `json:"service,omitempty"`
	AutoRenew bool     `json:"auto_renew,omitempty"`
	Notes     string   `json:"notes,omitempty"`
	KeyOnHost bool     `json:"key_on_host,omitempty"` // the order is finalized with the host's CSR
	// Convert: the imported certificate this order replaces.
	ConvertSerial string `json:"convert_serial,omitempty"`
}

// CTWarning is returned with every order: public certificates are logged.
const CTWarning = "Publicly trusted certificates are published in Certificate Transparency logs: every name in this order becomes public."

// cleanACMENames lower-cases, de-duplicates and checks DNS names. Only
// dns-01 can prove a wildcard; IP addresses are not ordered yet.
func cleanACMENames(in []string, wildcards bool) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, n := range in {
		n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		if n == "" || seen[n] {
			continue
		}
		base := n
		switch {
		case strings.HasPrefix(n, "*."):
			if !wildcards {
				return nil, errf(400, "%s: wildcards need a dns-01 solver", n)
			}
			base = n[2:]
		case net.ParseIP(n) != nil:
			return nil, errf(400, "%s: IP addresses are not supported for ACME orders yet", n)
		}
		if dns, _, err := pki.SplitSANs([]string{base}); err != nil || len(dns) != 1 || !strings.Contains(base, ".") || strings.Contains(base, "*") {
			return nil, errf(400, "%s is not a valid public DNS name", n)
		}
		seen[n] = true
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, errf(400, "give at least one DNS name")
	}
	if len(out) > 25 {
		return nil, errf(400, "at most 25 names per certificate")
	}
	return out, nil
}

// pickProfile checks a requested profile against the directory, or picks
// the default when the CA offers it.
func pickProfile(d acme.Directory, want string) (string, error) {
	want = strings.TrimSpace(want)
	if want == "" {
		if _, ok := d.Profiles[DefaultACMEProfile]; ok {
			return DefaultACMEProfile, nil
		}
		return "", nil
	}
	if _, ok := d.Profiles[acme.ProfileName(want)]; !ok {
		var names []string
		for k := range d.Profiles {
			names = append(names, string(k))
		}
		if len(names) == 0 {
			return "", errf(400, "this CA does not offer profiles: leave profile empty")
		}
		return "", errf(400, "profile %q is not offered by this CA (offered: %s)", want, strings.Join(names, ", "))
	}
	return want, nil
}

// OrderACME starts an order for a new certificate. It returns at once; the
// order runs in the background (see ACMEOrderByID / WaitACMEOrder).
func (m *Manager) OrderACME(ctx context.Context, ev audit.Event, in ACMEOrderInput) (*ACMEOrder, error) {
	in.Name = strings.TrimSpace(in.Name)
	if !ValidName(in.Name) || strings.HasPrefix(in.Name, "ceci-") {
		return nil, errf(400, "invalid name (letters, digits, . _ -; up to 64; not starting with ceci-)")
	}
	if _, err := m.Get(ctx, in.Name); err == nil {
		return nil, errf(409, "a certificate named %q already exists", in.Name)
	}
	p, a, err := m.checkOrder(ctx, in)
	if err != nil {
		return nil, err
	}
	if in.KeyOnHost {
		// The host renews it: the server only keeps the schedule (see AutoRenewACME).
		p.AutoRenew = true
		return m.startOrderWith(ctx, ev, a, in.Name, "order", p, nil)
	}
	return m.startOrder(ctx, ev, a, in.Name, "order", p)
}

// checkOrder validates what an order asks for before anything reaches the CA.
func (m *Manager) checkOrder(ctx context.Context, in ACMEOrderInput) (p acmeOrderParams, a *ACMEAccount, err error) {
	var solver *ACMESolver
	if in.Solver = strings.TrimSpace(in.Solver); in.Solver != "" {
		var err error
		if solver, err = m.acmeSolver(ctx, m.st.R, in.Solver); err != nil {
			return p, nil, err
		}
	}
	names, err := cleanACMENames(in.Names, solver.challengeType() == "dns-01")
	if err != nil {
		return p, nil, err
	}
	if solver != nil {
		for _, n := range names {
			if !solver.covers(n) {
				return p, nil, errf(400, "the solver %s may only answer for %s, not %s", solver.Name, strings.Join(solver.Domains, ", "), n)
			}
		}
	}
	if in.KeyType == "" {
		in.KeyType = pki.KeyECDSAP256
	}
	if !pki.ValidKeyType(in.KeyType) {
		return p, nil, errf(400, "key_type must be ecdsa-p256, ecdsa-p384, rsa-2048 or rsa-4096")
	}
	if _, err := servicePrincipal(ctx, m.st.R, in.Service); err != nil {
		return p, nil, err
	}
	if in.KeyOnHost && strings.TrimSpace(in.Service) == "" {
		return p, nil, errf(400, "key_on_host needs the service whose host sends the CSR")
	}
	a, err = m.acmeAccount(ctx, m.st.R, strings.TrimSpace(in.Account))
	if err != nil {
		return p, nil, err
	}
	d, err := m.discover(ctx, a.Directory)
	if err != nil {
		return p, nil, err
	}
	profile, err := pickProfile(d, in.Profile)
	if err != nil {
		return p, nil, err
	}
	p = acmeOrderParams{Names: names, Solver: in.Solver, Profile: profile, KeyType: in.KeyType, Service: in.Service,
		AutoRenew: in.AutoRenew, Notes: in.Notes, KeyOnHost: in.KeyOnHost}
	return p, a, nil
}

// runAfterCommit runs order id in the background once tx has committed.
func (m *Manager) runAfterCommit(tx *store.Tx, id int64, ev audit.Event) {
	tx.AfterCommit(func() {
		m.acme.wg.Add(1)
		go func() {
			defer m.acme.wg.Done()
			m.runOrder(id, ev)
		}()
	})
}

// RenewACME starts a renewal of an ACME certificate with its stored parameters.
func (m *Manager) RenewACME(ctx context.Context, ev audit.Event, ref string) (*ACMEOrder, error) {
	c, err := m.Get(ctx, ref)
	if err != nil {
		return nil, err
	}
	if c.Source != "acme" {
		return nil, errf(400, "%s was not ordered through ACME", c.Name)
	}
	if c.Params.Enrolled {
		return nil, errf(400, "the key of %s lives on its host: the host renews it (ceci agent)", c.Name)
	}
	a, err := m.acmeAccount(ctx, m.st.R, c.Params.ACMEAccount)
	if err != nil {
		return nil, err
	}
	p := acmeOrderParams{Names: c.Params.SANs, Solver: c.Params.ACMESolver, Profile: c.Params.ACMEProfile, KeyType: c.Params.KeyType}
	if p.KeyType == "" {
		p.KeyType = pki.KeyECDSAP256
	}
	return m.startOrder(ctx, ev, a, c.Name, "renew", p)
}

func (m *Manager) startOrder(ctx context.Context, ev audit.Event, a *ACMEAccount, certName, kind string, p acmeOrderParams) (*ACMEOrder, error) {
	return m.startOrderWith(ctx, ev, a, certName, kind, p, nil)
}

// startOrderWith records an order and runs it. An order with KeyOnHost and
// no CSR yet is only recorded (status awaiting_csr) until the host sends one.
func (m *Manager) startOrderWith(ctx context.Context, ev audit.Event, a *ACMEAccount, certName, kind string, p acmeOrderParams,
	csr []byte) (*ACMEOrder, error) {
	pj, _ := json.Marshal(p)
	status := "pending"
	if p.KeyOnHost && csr == nil {
		status = "awaiting_csr"
	}
	var id int64
	err := m.st.Tx(ctx, func(tx *store.Tx) error {
		if err := expireAwaitingTx(ctx, tx, certName); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO acme_orders(cert_name, account_id, kind, status, params, created_by, created_at, csr)
			VALUES(?,?,?,?,?,?,?,?)`, certName, a.ID, kind, status, string(pj), ev.ActorName, store.Now(), csr)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return errf(409, "an order for %s is already running or waiting for its host's CSR", certName)
			}
			return err
		}
		id, _ = res.LastInsertId()
		ev.Action, ev.Resource = "cert.acme."+kind, "cert/"+certName
		if kind == "test" {
			ev.Action, ev.Resource = "acme.solver.test", "acme-solver/"+p.Solver
		}
		d := map[string]any{"order_id": id, "account": a.Name, "names": p.Names, "profile": p.Profile}
		if p.KeyOnHost {
			d["key_on_host"] = true
		}
		ev.Detail = merge(ev.Detail, d)
		if err := m.audit.LogTx(ctx, tx, ev); err != nil {
			return err
		}
		if status == "pending" {
			m.runAfterCommit(tx, id, ev)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return m.ACMEOrderByID(ctx, id)
}

const acmeOrderCols = `o.id, o.cert_name, a.name, o.kind, o.status, o.params, o.order_url, o.serial, o.problem, o.created_by,
	o.created_at, o.finished_at`

func scanACMEOrder(sc interface{ Scan(...any) error }) (*ACMEOrder, acmeOrderParams, error) {
	var o ACMEOrder
	var pj string
	var fin sql.NullInt64
	var p acmeOrderParams
	if err := sc.Scan(&o.ID, &o.CertName, &o.Account, &o.Kind, &o.Status, &pj, &o.OrderURL, &o.Serial, &o.Problem,
		&o.CreatedBy, &o.CreatedAt, &fin); err != nil {
		return nil, p, err
	}
	_ = json.Unmarshal([]byte(pj), &p)
	o.Names, o.Profile = p.Names, p.Profile
	if fin.Valid {
		o.FinishedAt = &fin.Int64
	}
	return &o, p, nil
}

// ACMEOrderByID returns one order.
func (m *Manager) ACMEOrderByID(ctx context.Context, id int64) (*ACMEOrder, error) {
	o, _, err := scanACMEOrder(m.st.R.QueryRowContext(ctx, "SELECT "+acmeOrderCols+
		" FROM acme_orders o JOIN acme_accounts a ON a.id = o.account_id WHERE o.id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errf(404, "no such order")
	}
	return o, err
}

// ACMEOrders lists the latest orders for a certificate name, newest first.
func (m *Manager) ACMEOrders(ctx context.Context, certName string, limit int) ([]*ACMEOrder, error) {
	rows, err := m.st.R.QueryContext(ctx, "SELECT "+acmeOrderCols+
		" FROM acme_orders o JOIN acme_accounts a ON a.id = o.account_id WHERE o.cert_name = ? ORDER BY o.id DESC LIMIT ?", certName, limit)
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

// WaitACMEOrder waits up to d for an order to finish and returns its state.
func (m *Manager) WaitACMEOrder(ctx context.Context, id int64, d time.Duration) (*ACMEOrder, error) {
	deadline := time.Now().Add(d)
	for {
		o, err := m.ACMEOrderByID(ctx, id)
		if err != nil || o.Status != "pending" || time.Now().After(deadline) {
			return o, err
		}
		select {
		case <-ctx.Done():
			return o, nil
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// TestACMESolver starts a dry run: the solver proves control of name with the
// account's CA, and the order stops before a certificate is issued. Use a
// staging account to stay clear of production rate limits.
func (m *Manager) TestACMESolver(ctx context.Context, ev audit.Event, solverName, account, name string) (*ACMEOrder, error) {
	s, err := m.acmeSolver(ctx, m.st.R, solverName)
	if err != nil {
		return nil, err
	}
	names, err := cleanACMENames([]string{name}, s.challengeType() == "dns-01")
	if err != nil {
		return nil, err
	}
	if !s.covers(names[0]) {
		return nil, errf(400, "the solver %s may only answer for %s", s.Name, strings.Join(s.Domains, ", "))
	}
	a, err := m.acmeAccount(ctx, m.st.R, strings.TrimSpace(account))
	if err != nil {
		return nil, err
	}
	return m.startOrder(ctx, ev, a, TestOrderName(s.Name), "test", acmeOrderParams{Names: names, Solver: s.Name, KeyType: pki.KeyECDSAP256})
}

// TestOrderName is the cert_name under which a solver's dry runs are kept.
func TestOrderName(solver string) string { return "~test/" + solver }

// orderInterrupted is the problem recorded on an order that a restart cut off.
const orderInterrupted = "interrupted: CECI stopped while the order was running"

// FailInterruptedACMEOrders closes orders a previous run left pending.
// First orders for a key that lives on a host go back to waiting: the admin's
// definition stays good and the host sends a new CSR.
func (m *Manager) FailInterruptedACMEOrders(ctx context.Context) {
	if _, err := m.st.W.ExecContext(ctx, `UPDATE acme_orders SET status = 'awaiting_csr', csr = NULL WHERE status = 'pending'
		AND kind = 'order' AND json_extract(params, '$.key_on_host')`); err != nil && ctx.Err() == nil {
		m.log.Warn("acme: reopen interrupted orders", "err", err)
	}
	if _, err := m.st.W.ExecContext(ctx, `UPDATE acme_orders SET status = 'invalid', finished_at = ?, csr = NULL,
		problem = ? WHERE status = 'pending'`, store.Now(), orderInterrupted); err != nil && ctx.Err() == nil {
		m.log.Warn("acme: close interrupted orders", "err", err)
	}
}

// acmeProblem is a one-line description of an ACME error.
func acmeProblem(err error) string {
	var ae *acme.Error
	if errors.As(err, &ae) {
		s := strings.TrimPrefix(ae.ProblemType, "urn:ietf:params:acme:error:")
		if ae.Detail != "" {
			s += ": " + ae.Detail
		}
		for _, sub := range ae.Subproblems {
			s += "; " + sub.Identifier.Value + ": " + sub.Detail
		}
		return s
	}
	var oe *acme.OrderError
	if errors.As(err, &oe) {
		if oe.Problem != nil {
			return "order " + oe.Status + ": " + acmeProblem(oe.Problem)
		}
		return "order " + oe.Status
	}
	var ze *acme.AuthorizationError
	if errors.As(err, &ze) {
		var parts []string
		for _, e := range ze.Errors {
			parts = append(parts, acmeProblem(e))
		}
		return ze.Identifier + ": validation failed: " + strings.Join(parts, "; ")
	}
	return err.Error()
}

// runOrder carries an order through the CA and stores the result.
func (m *Manager) runOrder(id int64, ev audit.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), acmeOrderTimeout)
	defer cancel()
	o, p, err := scanACMEOrder(m.st.R.QueryRowContext(ctx, "SELECT "+acmeOrderCols+
		" FROM acme_orders o JOIN acme_accounts a ON a.id = o.account_id WHERE o.id = ?", id))
	if err == nil {
		err = m.fulfil(ctx, o, p, ev)
	}
	if err == nil {
		return
	}
	problem := acmeProblem(err)
	if len(problem) > 2000 {
		problem = problem[:2000]
	}
	m.log.Warn("acme order failed", "order", id, "err", problem)
	if _, uerr := m.st.W.ExecContext(context.Background(), `UPDATE acme_orders SET status = 'invalid', problem = ?, finished_at = ?, csr = NULL
		WHERE id = ?`, problem, store.Now(), id); uerr != nil {
		m.log.Error("acme: record failure", "order", id, "err", uerr)
	}
	auto := ev.Reason == "auto-renew"
	ev.Action, ev.Outcome, ev.Reason = "cert.acme.fail", audit.OutcomeError, problem
	if o != nil {
		ev.Resource = "cert/" + o.CertName
		if o.Kind == "test" {
			ev.Resource = "acme-solver/" + p.Solver
		}
		if (auto || p.KeyOnHost) && o.Kind == "renew" {
			if isRateLimited(err) {
				problem += " (the CA's rate limit: CECI backs off)"
			}
			defer m.acmeRenewFailed(context.Background(), o.CertName, problem)
		}
	}
	ev.Detail = merge(ev.Detail, map[string]any{"order_id": id})
	m.audit.Log(context.Background(), ev)
}

func (m *Manager) fulfil(ctx context.Context, o *ACMEOrder, p acmeOrderParams, ev audit.Event) error {
	a, err := m.acmeAccount(ctx, m.st.R, o.Account)
	if err != nil {
		return err
	}
	cl, err := m.acmeClient(a)
	if err != nil {
		return err
	}
	var solver *ACMESolver
	if p.Solver != "" {
		if solver, err = m.acmeSolver(ctx, m.st.R, p.Solver); err != nil {
			return err
		}
	}
	var opts []acme.OrderOption
	if p.Profile != "" {
		opts = append(opts, acme.WithOrderIssuanceProfile(acme.ProfileName(p.Profile)))
	}
	order, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(p.Names...), opts...)
	if err != nil {
		return err
	}
	m.st.W.ExecContext(ctx, "UPDATE acme_orders SET order_url = ? WHERE id = ?", order.URI, o.ID)
	for _, u := range order.AuthzURLs {
		z, err := cl.GetAuthorization(ctx, u)
		if err != nil {
			return err
		}
		if z.Status == acme.StatusValid {
			continue // still valid from an earlier order
		}
		want := solver.challengeType()
		var chal *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == want {
				chal = c
			}
		}
		if chal == nil {
			return fmt.Errorf("%s: the CA offers no %s challenge for this name", z.Identifier.Value, want)
		}
		var done func()
		if want == "http-01" {
			ka, err := cl.HTTP01ChallengeResponse(chal.Token)
			if err != nil {
				return err
			}
			done = m.setChallenge(chal.Token, ka)
		} else {
			value, err := cl.DNS01ChallengeRecord(chal.Token)
			if err != nil {
				return err
			}
			fqdn := "_acme-challenge." + strings.TrimSuffix(z.Identifier.Value, ".") + "."
			if done, err = m.presentDNS(ctx, solver, ev, z.Identifier.Value, fqdn, value); err != nil {
				return fmt.Errorf("%s: publishing the TXT record: %w", z.Identifier.Value, err)
			}
			if err := m.waitTXT(ctx, solver, fqdn, value); err != nil {
				done()
				return err
			}
		}
		if _, err = cl.Accept(ctx, chal); err == nil {
			_, err = cl.WaitAuthorization(ctx, z.URI)
		}
		done()
		if err != nil {
			return err
		}
	}
	if o.Kind == "test" {
		// A dry run stops here: the solver works. Give the authorizations
		// back so they cannot be reused for an order nobody asked for.
		for _, u := range order.AuthzURLs {
			_ = cl.RevokeAuthorization(ctx, u)
		}
		_, err := m.st.W.ExecContext(ctx, "UPDATE acme_orders SET status = 'valid', finished_at = ? WHERE id = ?", store.Now(), o.ID)
		return err
	}
	if order, err = cl.WaitOrder(ctx, order.URI); err != nil {
		return err
	}
	var key crypto.Signer // nil when the key stays on the host
	var csr []byte
	if p.KeyOnHost {
		if err := m.st.R.QueryRowContext(ctx, "SELECT csr FROM acme_orders WHERE id = ?", o.ID).Scan(&csr); err != nil {
			return err
		}
	} else {
		if key, err = pki.GenerateKey(p.KeyType); err != nil {
			return err
		}
		if csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: p.Names}, key); err != nil {
			return err
		}
	}
	req, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return err
	}
	der, _, err := cl.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return err
	}
	certs := make([]*x509.Certificate, 0, len(der))
	for _, b := range der {
		c, err := x509.ParseCertificate(b)
		if err != nil {
			return fmt.Errorf("the CA returned a certificate CECI cannot read: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return errors.New("the CA returned no certificate")
	}
	leaf, chain := certs[0], certs[1:]
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, req.RawSubjectPublicKeyInfo) {
		return errors.New("the CA returned a certificate for another key")
	}
	have := map[string]bool{}
	for _, n := range leaf.DNSNames {
		have[strings.ToLower(n)] = true
	}
	for _, n := range p.Names {
		if !have[n] {
			return fmt.Errorf("the CA returned a certificate without %s", n)
		}
	}
	m.mu.RLock()
	extra := append([]*x509.Certificate{}, m.cas...)
	m.mu.RUnlock()
	status := pki.VerifyChain(leaf, chain, extra)
	serial := pki.SerialHex(leaf.SerialNumber)
	params := Params{SANs: p.Names, KeyType: p.KeyType, Service: p.Service, CommonName: p.Names[0],
		ACMEAccount: a.Name, ACMEProfile: p.Profile, ACMESolver: p.Solver, Enrolled: p.KeyOnHost}
	return m.st.Tx(ctx, func(tx *store.Tx) error {
		var certID int64
		action := "cert.acme.issue"
		switch o.Kind {
		case "renew":
			action = "cert.acme.renewed"
			c, err := m.get(ctx, tx, o.CertName)
			if err != nil {
				return err
			}
			certID = c.ID
			if c.RevokedAt != nil && *c.RevokedAt >= o.CreatedAt {
				return fmt.Errorf("%s was revoked while it was being renewed", c.Name)
			}
			keyMode := "set"
			if p.KeyOnHost {
				keyMode = "clear"
			}
			if err := m.replaceLeaf(ctx, tx, c, leaf, chain, key, keyMode, status, false); err != nil {
				return err
			}
			if c.Name == ServerACMEName { // its parameters follow ceci.yaml
				pj, _ := json.Marshal(params)
				if _, err := tx.ExecContext(ctx, "UPDATE certificates SET params = ?, auto_renew = 1 WHERE id = ?", string(pj), c.ID); err != nil {
					return err
				}
			}
			ev.Detail = merge(ev.Detail, map[string]any{"old_serial": c.Serial})
		case "convert":
			action = "cert.acme.converted"
			var err error
			if certID, err = m.finishConvert(ctx, tx, o, p, params, leaf, chain, key, status); err != nil {
				return err
			}
			ev.Detail = merge(ev.Detail, map[string]any{"old_serial": p.ConvertSerial})
		default:
			pid, err := servicePrincipal(ctx, tx, p.Service)
			if err != nil {
				return err
			}
			if certID, err = m.insert(ctx, tx, record{Name: o.CertName, Source: "acme", Profile: pki.ProfileOf(leaf), PrincipalID: pid,
				Leaf: leaf, Chain: chain, Key: key, KeepKey: !p.KeyOnHost, AutoRenew: p.AutoRenew, Params: params, ChainStatus: status,
				Notes: p.Notes, CreatedBy: o.CreatedBy}); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE acme_orders SET status = 'valid', serial = ?, finished_at = ?, csr = NULL WHERE id = ?",
			serial, store.Now(), o.ID); err != nil {
			return err
		}
		ev.Action, ev.Resource = action, "cert/"+o.CertName
		ev.Detail = merge(ev.Detail, map[string]any{"order_id": o.ID, "serial": serial, "issuer": leaf.Issuer.String(),
			"not_after": leaf.NotAfter.UTC().Format(time.RFC3339)})
		if err := m.audit.LogTx(ctx, tx, ev); err != nil {
			return err
		}
		if o.CertName == ServerACMEName {
			tx.AfterCommit(func() {
				if err := m.LoadACMEServerCert(context.Background()); err != nil {
					m.log.Error("tls.acme: load the new certificate", "err", err)
				}
			})
		}
		if o.Kind != "order" {
			if _, err := tx.ExecContext(ctx, "DELETE FROM acme_renewals WHERE cert_id = ?", certID); err != nil {
				return err
			}
			tx.AfterCommit(func() { go m.ApplyCert(context.Background(), certID) })
		}
		return nil
	})
}
