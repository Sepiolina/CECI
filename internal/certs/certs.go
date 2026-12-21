// Package certs stores and manages certificates: the internal CA, issuing,
// importing, renewal, revocation, enrollment, bundles, file injection and
// expiry notifications.
package certs

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ceci/internal/attest"
	"ceci/internal/audit"
	"ceci/internal/config"
	ccrypto "ceci/internal/crypto"
	"ceci/internal/pki"
	"ceci/internal/store"
	"ceci/internal/trust"
)

const (
	rootName   = "ceci-root-ca"
	interName  = "ceci-intermediate-ca"
	ServerName = "ceci-server"
	day        = 24 * time.Hour
)

var nameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// Error is a user-facing error with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string   { return e.Msg }
func (e *Error) HTTPStatus() int { return e.Code }

func errf(code int, format string, a ...any) error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// Manager owns all certificate state. It is safe for concurrent use.
type Manager struct {
	st    *store.Store
	kr    *ccrypto.Keyring
	audit *audit.Logger
	cfg   *config.Config
	log   *slog.Logger
	http  *http.Client

	mu      sync.RWMutex
	root    *pki.CA
	inter   *pki.CA
	cas     []*x509.Certificate // every CA certificate we know (root first); old intermediates stay for verification
	revoked map[string]struct{}

	server atomic.Pointer[tls.Certificate]
	// serverACME is the public certificate for listen (tls.acme), nil until there is one.
	serverACME atomic.Pointer[tls.Certificate]

	crlMu sync.Mutex
	crls  map[string]cachedCRL // by issuer kid; "" is /pki/crl.pem

	trust trust.Sink // nil: no trust events

	codesign    *pki.CA             // current code-signing CA; nil until first use (guarded by mu)
	codesignCAs []*x509.Certificate // every code-signing CA, current first (guarded by mu)
	codesignMu  sync.Mutex          // serialises creating and rotating the code-signing CA
	release     *attest.Keys        // release keys (path B); nil: digest signing is unavailable

	profiles     map[string]*Profile // cert_profiles, by name (guarded by mu)
	capabilities CapabilityResolver  // nil: profiles with capabilities cannot issue

	applyMu sync.Mutex // serialises binding writes

	acme acmeState // RFC-007 ACME client
}

func New(st *store.Store, kr *ccrypto.Keyring, al *audit.Logger, cfg *config.Config, log *slog.Logger) *Manager {
	return &Manager{st: st, kr: kr, audit: al, cfg: cfg, log: log, revoked: map[string]struct{}{},
		http: &http.Client{Timeout: 15 * time.Second}}
}

type cachedCRL struct {
	pem   []byte
	until time.Time
}

// SetTrustSink makes revocations and CA rotations emit trust events.
func (m *Manager) SetTrustSink(s trust.Sink) { m.trust = s }

// Params are the issue parameters of a certificate, reused on renewal.
type Params struct {
	Profile    string   `json:"profile,omitempty"`
	Service    string   `json:"service,omitempty"`
	CommonName string   `json:"common_name,omitempty"`
	SANs       []string `json:"sans,omitempty"`
	TTL        string   `json:"ttl,omitempty"`
	KeyType    string   `json:"key_type,omitempty"`
	Enrolled   bool     `json:"enrolled,omitempty"` // the key lives on the service host
	// Fleet hosts (RFC-005 section 9.1): ceci://host/<id> is added as a SAN
	// and to the capabilities, with the token's project and environment.
	Host        string `json:"host,omitempty"`
	HostProject string `json:"host_project,omitempty"`
	HostEnv     string `json:"host_env,omitempty"`
	// ACME (RFC-007): the account and CA profile used on renewal.
	ACMEAccount string `json:"acme_account,omitempty"`
	ACMEProfile string `json:"acme_profile,omitempty"`
	ACMESolver  string `json:"acme_solver,omitempty"`
}

// Cert is the API view of a stored certificate.
type Cert struct {
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	Source       string   `json:"source"`
	Profile      string   `json:"profile"`
	Service      string   `json:"service"`
	PrincipalID  *int64   `json:"principal_id"`
	Info         pki.Info `json:"info"`
	Serial       string   `json:"serial"`
	Fingerprint  string   `json:"fingerprint"`
	NotBefore    int64    `json:"not_before"`
	NotAfter     int64    `json:"not_after"`
	HasKey       bool     `json:"has_key"`
	KeepKey      bool     `json:"keep_key"`
	AutoRenew    bool     `json:"auto_renew"`
	Params       Params   `json:"params"`
	ChainStatus  string   `json:"chain_status"`
	RevokedAt    *int64   `json:"revoked_at"`
	RevokeReason string   `json:"revoke_reason"`
	Notes        string   `json:"notes"`
	CreatedBy    string   `json:"created_by"`
	CreatedAt    int64    `json:"created_at"`
	UpdatedAt    int64    `json:"updated_at"`
	Bindings     int      `json:"bindings"`
	Status       string   `json:"status"` // ok | warning | critical | expired | revoked
	CertPEM      string   `json:"cert_pem,omitempty"`
	ChainPEM     string   `json:"chain_pem,omitempty"`

	keyEnc, dek []byte
}

// Status buckets used by the UI and the notifier.
func StatusOf(notAfter int64, revoked bool) string {
	left := time.Until(time.UnixMilli(notAfter))
	switch {
	case revoked:
		return "revoked"
	case left <= 0:
		return "expired"
	case left < 7*day:
		return "critical"
	case left < 30*day:
		return "warning"
	}
	return "ok"
}

// ShortStatusOf buckets a short-lived certificate (hours, renewed at half
// its life) by the share of its lifetime left: day-based buckets would call
// every one of them critical.
func ShortStatusOf(notBefore, notAfter int64, revoked bool) string {
	now := time.Now().UnixMilli()
	life := notAfter - notBefore
	switch {
	case revoked:
		return "revoked"
	case now >= notAfter:
		return "expired"
	case life <= 0:
		return "critical"
	case (notAfter-now)*100 < life*15: // well past its renewal
		return "critical"
	case (notAfter-now)*100 < life*40: // renewal is late
		return "warning"
	}
	return "ok"
}

func (c *Cert) Resource() string { return "cert/" + c.Name }

func (c *Cert) Leaf() (*x509.Certificate, error) { return pki.ParseCert(c.CertPEM) }

func (c *Cert) Chain() []*x509.Certificate {
	cs, _ := pki.ParseCerts([]byte(c.ChainPEM))
	return cs
}

const certCols = `c.id, c.name, c.source, c.profile, c.principal_id, COALESCE(p.name, ''), c.info, c.serial, c.fingerprint,
	c.not_before, c.not_after, c.key_enc, c.dek, c.keep_key, c.params, c.auto_renew, c.chain_status, c.revoked_at,
	c.revoke_reason, c.notes, c.created_by, c.created_at, c.updated_at, c.cert_pem, c.chain_pem,
	(SELECT COUNT(*) FROM cert_bindings b WHERE b.cert_id = c.id)`

const certFrom = ` FROM certificates c LEFT JOIN principals p ON p.id = c.principal_id`

func scanCert(sc interface{ Scan(...any) error }) (*Cert, error) {
	c := &Cert{}
	var info, params string
	var pid, rev sql.NullInt64
	err := sc.Scan(&c.ID, &c.Name, &c.Source, &c.Profile, &pid, &c.Service, &info, &c.Serial, &c.Fingerprint,
		&c.NotBefore, &c.NotAfter, &c.keyEnc, &c.dek, &c.KeepKey, &params, &c.AutoRenew, &c.ChainStatus, &rev,
		&c.RevokeReason, &c.Notes, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt, &c.CertPEM, &c.ChainPEM, &c.Bindings)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(info), &c.Info)
	_ = json.Unmarshal([]byte(params), &c.Params)
	if pid.Valid {
		c.PrincipalID = &pid.Int64
	}
	if rev.Valid {
		c.RevokedAt = &rev.Int64
	}
	c.HasKey = len(c.keyEnc) > 0
	c.Status = StatusOf(c.NotAfter, c.RevokedAt != nil)
	if c.Info.ShortLived {
		c.Status = ShortStatusOf(c.NotBefore, c.NotAfter, c.RevokedAt != nil)
	}
	return c, nil
}

// Get loads a certificate by name or numeric id.
func (m *Manager) Get(ctx context.Context, ref string) (*Cert, error) {
	return m.get(ctx, m.st.R, ref)
}

func (m *Manager) get(ctx context.Context, q store.Querier, ref string) (*Cert, error) {
	row := q.QueryRowContext(ctx, "SELECT "+certCols+certFrom+" WHERE c.name = ? OR (c.id = ? AND ? GLOB '[0-9]*')", ref, ref, ref)
	c, err := scanCert(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return c, err
}

// ListFilter narrows List.
type ListFilter struct {
	Source string
	Status string
	Query  string
}

func (m *Manager) List(ctx context.Context, f ListFilter) ([]*Cert, error) {
	q := "SELECT " + certCols + certFrom + " WHERE 1=1"
	var args []any
	if f.Source != "" {
		q += " AND c.source = ?"
		args = append(args, f.Source)
	}
	if f.Query != "" {
		q += " AND (c.name LIKE ? OR c.info LIKE ? OR COALESCE(p.name,'') LIKE ?)"
		like := "%" + f.Query + "%"
		args = append(args, like, like, like)
	}
	rows, err := m.st.R.QueryContext(ctx, q+" ORDER BY c.source = 'ca', c.not_after", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Cert{}
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		if f.Status != "" && c.Status != f.Status {
			continue
		}
		c.CertPEM, c.ChainPEM = "", ""
		out = append(out, c)
	}
	return out, rows.Err()
}

// PageFilter is a page of List (GET /v1/certs with limit, cursor or sort).
type PageFilter struct {
	ListFilter
	Sort   string // "" or "not_after": CA certificates last, soonest expiry first (as List); "name"
	Cursor string
	Limit  int
	// Allow, when set, keeps only the certificates it returns true for (the
	// caller's permissions), so pages stay full.
	Allow func(*Cert) bool
}

type certCursor struct {
	S  string `json:"s"`
	CA bool   `json:"ca,omitempty"`
	NA int64  `json:"na,omitempty"`
	N  string `json:"n,omitempty"`
	I  int64  `json:"i"`
}

// Page lists certificates with keyset paging; next is "" on the last page.
func (m *Manager) Page(ctx context.Context, f PageFilter) (out []*Cert, next string, err error) {
	if f.Sort == "" {
		f.Sort = "not_after"
	}
	if f.Sort != "not_after" && f.Sort != "name" {
		return nil, "", errf(400, "sort must be not_after or name")
	}
	if f.Limit == 0 {
		f.Limit = 100
	}
	if f.Limit < 1 || f.Limit > 500 {
		return nil, "", errf(400, "limit must be between 1 and 500")
	}
	q := "SELECT " + certCols + certFrom + " WHERE 1=1"
	var args []any
	if f.Source != "" {
		q += " AND c.source = ?"
		args = append(args, f.Source)
	}
	if f.Query != "" {
		q += " AND (c.name LIKE ? OR c.info LIKE ? OR COALESCE(p.name,'') LIKE ?)"
		like := "%" + f.Query + "%"
		args = append(args, like, like, like)
	}
	if f.Cursor != "" {
		var c certCursor
		b, err := base64.RawURLEncoding.DecodeString(f.Cursor)
		if err != nil || json.Unmarshal(b, &c) != nil || c.I <= 0 || c.S != f.Sort {
			return nil, "", errf(400, "cursor is not one this server returned for sort=%s", f.Sort)
		}
		if f.Sort == "name" {
			q += " AND (c.name, c.id) > (?, ?)"
			args = append(args, c.N, c.I)
		} else {
			q += " AND (c.source = 'ca', c.not_after, c.id) > (?, ?, ?)"
			args = append(args, c.CA, c.NA, c.I)
		}
	}
	if f.Sort == "name" {
		q += " ORDER BY c.name, c.id"
	} else {
		q += " ORDER BY c.source = 'ca', c.not_after, c.id"
	}
	rows, err := m.st.R.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	out = []*Cert{}
	more := false
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, "", err
		}
		if (f.Status != "" && c.Status != f.Status) || (f.Allow != nil && !f.Allow(c)) {
			continue
		}
		if len(out) == f.Limit {
			more = true
			break
		}
		c.CertPEM, c.ChainPEM = "", ""
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	if more {
		last := out[len(out)-1]
		b, _ := json.Marshal(certCursor{S: f.Sort, CA: last.Source == "ca", NA: last.NotAfter, N: last.Name, I: last.ID})
		next = base64.RawURLEncoding.EncodeToString(b)
	}
	return out, next, nil
}

// ---- keys ----

func keyAAD(name string) []byte { return []byte("certkey/" + name) }

func (m *Manager) sealKey(name string, k crypto.Signer) (enc, dek []byte, err error) {
	if k == nil {
		return nil, nil, nil
	}
	p, err := pki.EncodeKey(k)
	if err != nil {
		return nil, nil, err
	}
	return m.kr.Seal(p, keyAAD(name))
}

// KeyPEM decrypts the stored private key of c.
func (m *Manager) KeyPEM(c *Cert) ([]byte, error) {
	if !c.HasKey {
		return nil, errf(409, "the private key of %s is not stored on CECI", c.Name)
	}
	return m.kr.Open(c.keyEnc, c.dek, keyAAD(c.Name))
}

// ---- writes ----

type record struct {
	Name, Source, Profile string
	PrincipalID           *int64
	Leaf                  *x509.Certificate
	Chain                 []*x509.Certificate
	Key                   crypto.Signer
	KeepKey, AutoRenew    bool
	Params                Params
	ChainStatus           string
	Notes, CreatedBy      string
	TrackSerial           bool // CECI signed it: record the serial for revocation/mTLS
}

func (m *Manager) insert(ctx context.Context, tx *store.Tx, r record) (int64, error) {
	info, _ := json.Marshal(pki.Describe(r.Leaf))
	params, _ := json.Marshal(r.Params)
	enc, dek, err := m.sealKey(r.Name, r.Key)
	if err != nil {
		return 0, err
	}
	now := store.Now()
	res, err := tx.ExecContext(ctx, `INSERT INTO certificates(name, source, profile, principal_id, info, serial, fingerprint,
		not_before, not_after, cert_pem, chain_pem, key_enc, dek, keep_key, params, auto_renew, chain_status, notes,
		created_by, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.Name, r.Source, r.Profile, r.PrincipalID, string(info), pki.SerialHex(r.Leaf.SerialNumber), pki.Fingerprint(r.Leaf),
		r.Leaf.NotBefore.UnixMilli(), r.Leaf.NotAfter.UnixMilli(), string(pki.EncodeCerts(r.Leaf)), string(pki.EncodeCerts(r.Chain...)),
		enc, dek, r.KeepKey, string(params), r.AutoRenew, r.ChainStatus, r.Notes, r.CreatedBy, now, now)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return 0, errf(409, "a certificate named %q already exists", r.Name)
		}
		return 0, err
	}
	id, _ := res.LastInsertId()
	if r.TrackSerial {
		if err := m.trackSerial(ctx, tx, id, r.PrincipalID, r.Leaf); err != nil {
			return 0, err
		}
	}
	return id, nil
}

func (m *Manager) trackSerial(ctx context.Context, tx *store.Tx, certID int64, pid *int64, leaf *x509.Certificate) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO cert_serials(serial, cert_id, principal_id, not_after, created_at, issuer_fp, purpose)
		VALUES(?,?,?,?,?,?,'mtls')`,
		pki.SerialHex(leaf.SerialNumber), certID, pid, leaf.NotAfter.UnixMilli(), store.Now(), m.issuerFPOf(leaf))
	return err
}

// issuerFPOf is the fingerprint of the intermediate CA that signed leaf, or
// "" when none of CECI's intermediates did.
func (m *Manager) issuerFPOf(leaf *x509.Certificate) string {
	m.mu.RLock()
	cas := m.cas
	m.mu.RUnlock()
	return issuerFP(cas, leaf)
}

func issuerFP(cas []*x509.Certificate, leaf *x509.Certificate) string {
	for _, ca := range cas {
		if !ca.IsCA || ca.Equal(leaf) || (len(leaf.AuthorityKeyId) > 0 && !bytes.Equal(leaf.AuthorityKeyId, ca.SubjectKeyId)) {
			continue
		}
		if leaf.CheckSignatureFrom(ca) == nil {
			return pki.Fingerprint(ca)
		}
	}
	return ""
}

// replaceLeaf swaps in a new certificate (renewal, re-import, re-enrollment).
// keyMode: "set" stores key, "clear" drops the stored key, "keep" leaves it.
func (m *Manager) replaceLeaf(ctx context.Context, tx *store.Tx, c *Cert, leaf *x509.Certificate, chain []*x509.Certificate,
	key crypto.Signer, keyMode, chainStatus string, track bool) error {
	info, _ := json.Marshal(pki.Describe(leaf))
	q := `UPDATE certificates SET info = ?, serial = ?, fingerprint = ?, not_before = ?, not_after = ?, cert_pem = ?,
		chain_pem = ?, chain_status = ?, revoked_at = NULL, revoke_reason = '', updated_at = ?`
	args := []any{string(info), pki.SerialHex(leaf.SerialNumber), pki.Fingerprint(leaf), leaf.NotBefore.UnixMilli(),
		leaf.NotAfter.UnixMilli(), string(pki.EncodeCerts(leaf)), string(pki.EncodeCerts(chain...)), chainStatus, store.Now()}
	switch keyMode {
	case "set":
		enc, dek, err := m.sealKey(c.Name, key)
		if err != nil {
			return err
		}
		q += ", key_enc = ?, dek = ?"
		args = append(args, enc, dek)
	case "clear":
		q += ", key_enc = NULL, dek = NULL"
	}
	if _, err := tx.ExecContext(ctx, q+" WHERE id = ?", append(args, c.ID)...); err != nil {
		return err
	}
	// A fleet host keeps its identity across renewals (RFC-005 section 9).
	if _, err := tx.ExecContext(ctx, "UPDATE hosts SET serial = ?, not_after = ? WHERE cert_id = ? AND revoked_at IS NULL",
		pki.SerialHex(leaf.SerialNumber), leaf.NotAfter.UnixMilli(), c.ID); err != nil {
		return err
	}
	if track {
		return m.trackSerial(ctx, tx, c.ID, c.PrincipalID, leaf)
	}
	return nil
}

// ---- CA ----

func (m *Manager) caNameSuffix() string { return " (" + m.kr.ID() + ")" }

// EnsureCA creates the root and intermediate CA on first use and loads them.
func (m *Manager) EnsureCA(ctx context.Context) error {
	if _, err := store.GetSetting(ctx, m.st.R, "pki_root_id"); errors.Is(err, store.ErrNotFound) {
		root, err := pki.NewRoot("CECI Root CA"+m.caNameSuffix(), 10*365*day)
		if err != nil {
			return err
		}
		inter, err := pki.NewIntermediate(root, "CECI Intermediate CA"+m.caNameSuffix(), 5*365*day)
		if err != nil {
			return err
		}
		err = m.st.Tx(ctx, func(tx *store.Tx) error {
			rid, err := m.insert(ctx, tx, record{Name: rootName, Source: "ca", Profile: pki.ProfileRoot, Leaf: root.Cert,
				Key: root.Key, KeepKey: true, CreatedBy: "system"})
			if err != nil {
				return err
			}
			iid, err := m.insert(ctx, tx, record{Name: interName, Source: "ca", Profile: pki.ProfileIntermediate, Leaf: inter.Cert,
				Chain: []*x509.Certificate{root.Cert}, Key: inter.Key, KeepKey: true, CreatedBy: "system"})
			if err != nil {
				return err
			}
			if err := store.SetSetting(ctx, tx, "pki_root_id", fmt.Sprint(rid)); err != nil {
				return err
			}
			if err := store.SetSetting(ctx, tx, "pki_intermediate_id", fmt.Sprint(iid)); err != nil {
				return err
			}
			return m.audit.LogTx(ctx, tx, audit.Event{Action: "ca.create", Resource: "ca/internal", ActorName: "system",
				ActorKind: "system", Detail: map[string]any{"root_fingerprint": pki.Fingerprint(root.Cert),
					"intermediate_fingerprint": pki.Fingerprint(inter.Cert)}})
		})
		if err != nil {
			return fmt.Errorf("create CA: %w", err)
		}
	} else if err != nil {
		return err
	}
	return m.load(ctx)
}

func (m *Manager) loadCA(ctx context.Context, setting string) (*pki.CA, error) {
	id, err := store.GetSetting(ctx, m.st.R, setting)
	if err != nil {
		return nil, err
	}
	c, err := m.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	leaf, err := c.Leaf()
	if err != nil {
		return nil, err
	}
	kp, err := m.KeyPEM(c)
	if err != nil {
		return nil, err
	}
	key, err := pki.ParseKey(kp)
	if err != nil {
		return nil, err
	}
	return &pki.CA{Cert: leaf, Key: key}, nil
}

// load reads the CA and the revocation list into memory.
func (m *Manager) load(ctx context.Context) error {
	root, err := m.loadCA(ctx, "pki_root_id")
	if err != nil {
		return fmt.Errorf("load root CA: %w", err)
	}
	inter, err := m.loadCA(ctx, "pki_intermediate_id")
	if err != nil {
		return fmt.Errorf("load intermediate CA: %w", err)
	}
	cas := []*x509.Certificate{root.Cert}
	rows, err := m.st.R.QueryContext(ctx, "SELECT cert_pem FROM certificates WHERE source = 'ca' AND profile = 'intermediate'")
	if err != nil {
		return err
	}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err == nil {
			if c, err := pki.ParseCert(p); err == nil {
				cas = append(cas, c)
			}
		}
	}
	rows.Close()
	revoked, err := m.loadRevoked(ctx)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.root, m.inter, m.cas, m.revoked = root, inter, cas, revoked
	m.mu.Unlock()
	m.crlMu.Lock()
	m.crls = nil
	m.crlMu.Unlock()
	if err := m.loadProfiles(ctx); err != nil {
		return fmt.Errorf("load certificate profiles: %w", err)
	}
	if err := m.loadCodesign(ctx); err != nil {
		return fmt.Errorf("load code-signing CA: %w", err)
	}
	return m.backfillIssuers(ctx, cas)
}

const backfillSetting = "pki.issuer_fp_backfill"

// backfillIssuers fills cert_serials.issuer_fp for rows written before
// RFC-005 PR 4, once: each serial whose certificate is still stored is
// checked against the known intermediates. The rest stay ” (legacy) and are
// listed on /pki/crl.pem until they expire.
func (m *Manager) backfillIssuers(ctx context.Context, cas []*x509.Certificate) error {
	if _, err := store.GetSetting(ctx, m.st.R, backfillSetting); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	done, legacy := 0, 0
	err := m.st.Tx(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT s.serial, IFNULL(c.cert_pem, '') FROM cert_serials s
			LEFT JOIN certificates c ON c.id = s.cert_id AND c.serial = s.serial WHERE s.issuer_fp = ''`)
		if err != nil {
			return err
		}
		found := map[string]string{}
		for rows.Next() {
			var serial, pemText string
			if err := rows.Scan(&serial, &pemText); err != nil {
				rows.Close()
				return err
			}
			if leaf, err := pki.ParseCert(pemText); err == nil && pki.SerialHex(leaf.SerialNumber) == serial {
				if fp := issuerFP(cas, leaf); fp != "" {
					found[serial] = fp
					continue
				}
			}
			legacy++
		}
		rows.Close()
		for serial, fp := range found {
			if _, err := tx.ExecContext(ctx, "UPDATE cert_serials SET issuer_fp = ? WHERE serial = ?", fp, serial); err != nil {
				return err
			}
		}
		done = len(found)
		return store.SetSetting(ctx, tx, backfillSetting, fmt.Sprintf("%d filled, %d legacy", done, legacy))
	})
	if err == nil && done+legacy > 0 {
		m.log.Info("recorded the issuing CA of existing certificate serials", "filled", done, "legacy", legacy)
	}
	return err
}

func (m *Manager) loadRevoked(ctx context.Context) (map[string]struct{}, error) {
	rows, err := m.st.R.QueryContext(ctx, "SELECT serial FROM cert_serials WHERE revoked_at IS NOT NULL")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]struct{}{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out[s] = struct{}{}
	}
	return out, rows.Err()
}

func (m *Manager) issuer() (*pki.CA, *pki.CA) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.root, m.inter
}

// RootPEM is the certificate services must trust (ca.pem).
func (m *Manager) RootPEM() []byte {
	root, _ := m.issuer()
	return pki.EncodeCerts(root.Cert)
}

// ChainPEM is the current intermediate followed by the root.
func (m *Manager) ChainPEM() []byte {
	root, inter := m.issuer()
	return pki.EncodeCerts(inter.Cert, root.Cert)
}

// CAInfo describes the internal CA for the UI.
type CAInfo struct {
	Root         pki.Info `json:"root"`
	Intermediate pki.Info `json:"intermediate"`
	Fingerprint  string   `json:"fingerprint"` // of the root, as `ceci enroll --ca-fingerprint` expects
}

func (m *Manager) CAInfo() CAInfo {
	root, inter := m.issuer()
	return CAInfo{Root: pki.Describe(root.Cert), Intermediate: pki.Describe(inter.Cert),
		Fingerprint: pki.FormatFingerprint(pki.Fingerprint(root.Cert))}
}

// RotateIntermediate creates a new intermediate CA. Certificates signed by
// the old one stay valid until they expire or are renewed.
func (m *Manager) RotateIntermediate(ctx context.Context, ev audit.Event) (pki.Info, error) {
	root, old := m.issuer()
	inter, err := pki.NewIntermediate(root, "CECI Intermediate CA"+m.caNameSuffix(), 5*365*day)
	if err != nil {
		return pki.Info{}, err
	}
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM certificates WHERE source = 'ca' AND profile = 'intermediate'").Scan(&n); err != nil {
			return err
		}
		id, err := m.insert(ctx, tx, record{Name: fmt.Sprintf("%s-%d", interName, n+1), Source: "ca", Profile: pki.ProfileIntermediate,
			Leaf: inter.Cert, Chain: []*x509.Certificate{root.Cert}, Key: inter.Key, KeepKey: true, CreatedBy: ev.ActorName})
		if err != nil {
			return err
		}
		if err := store.SetSetting(ctx, tx, "pki_intermediate_id", fmt.Sprint(id)); err != nil {
			return err
		}
		ev.Action, ev.Resource = "ca.rotate", "ca/internal"
		ev.Detail = merge(ev.Detail, map[string]any{"old": pki.Fingerprint(old.Cert), "new": pki.Fingerprint(inter.Cert)})
		if err := trust.Emit(ctx, m.trust, tx, trust.CARotated, map[string]any{"purpose": "mtls",
			"old_kid": pki.IssuerKID(old.Cert), "new_kid": pki.IssuerKID(inter.Cert)}); err != nil {
			return err
		}
		return m.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return pki.Info{}, err
	}
	return pki.Describe(inter.Cert), m.load(ctx)
}

func merge(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// ---- issue ----

// IssueInput is a request to issue a certificate with a key made by CECI.
type IssueInput struct {
	Name       string   `json:"name"`
	Profile    string   `json:"profile"`
	Service    string   `json:"service"`
	CommonName string   `json:"common_name"`
	SANs       []string `json:"sans"`
	TTL        string   `json:"ttl"`
	KeyType    string   `json:"key_type"`
	KeepKey    bool     `json:"keep_key"`
	AutoRenew  bool     `json:"auto_renew"`
	Notes      string   `json:"notes"`
}

func ValidName(n string) bool { return nameRe.MatchString(n) }

// servicePrincipal resolves a service name to its principal id.
func servicePrincipal(ctx context.Context, q store.Querier, name string) (*int64, error) {
	if name == "" {
		return nil, nil
	}
	var id int64
	var kind string
	err := q.QueryRowContext(ctx, "SELECT id, kind FROM principals WHERE name = ?", name).Scan(&id, &kind)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errf(400, "no service named %q (create it in Settings → Services & tokens)", name)
	}
	if err != nil {
		return nil, err
	}
	if kind != "service" {
		return nil, errf(400, "%q is a user, not a service", name)
	}
	return &id, nil
}

// buildRequest turns issue parameters into a signing request. p.Profile
// names a certificate profile (RFC-005 section 6.5); the request carries its
// base profile. Profiles with capabilities compute them now, so a renewal
// refreshes the snapshot.
func (m *Manager) buildRequest(ctx context.Context, p Params) (pki.Request, error) {
	prof, ok := m.profile(p.Profile)
	if !ok {
		return pki.Request{}, errf(400, "unknown profile %q (server, client, server+client or a short-client-* profile)", p.Profile)
	}
	ttl := m.cfg.PKI.DefaultTTL.D()
	switch {
	case prof.ttl > 0 && p.TTL != "":
		return pki.Request{}, errf(400, "profile %s has a fixed lifetime of %s: leave ttl out", prof.Name, prof.TTL)
	case prof.ttl > 0:
		ttl = prof.ttl
	case p.TTL != "":
		d, err := config.ParseDuration(p.TTL)
		if err != nil || d < time.Hour {
			return pki.Request{}, errf(400, "ttl must be a duration of at least 1h, e.g. 90d")
		}
		ttl = d
	}
	dns, ips, err := pki.SplitSANs(p.SANs)
	if err != nil {
		return pki.Request{}, errf(400, "%v", err)
	}
	req := pki.Request{CommonName: p.CommonName, DNS: dns, IPs: ips, Profile: prof.Base, TTL: ttl, ShortLived: prof.ShortLived}
	if p.Host != "" {
		u, err := url.Parse(p.Host)
		if err != nil || u.Scheme != "ceci" || u.Host != "host" {
			return pki.Request{}, errf(400, "invalid host identity %q", p.Host)
		}
		req.URIs = append(req.URIs, u)
	}
	if p.Service != "" {
		req.URIs = append(req.URIs, pki.ServiceURI(p.Service))
		if req.CommonName == "" && (prof.Base == pki.ProfileClient || len(dns) == 0) {
			req.CommonName = p.Service // server certificates default to their first DNS name (pki.Sign)
		}
	}
	if prof.Base == pki.ProfileClient && p.Service == "" && req.CommonName == "" {
		return pki.Request{}, errf(400, "a client certificate needs a service or a common name")
	}
	if prof.Base != pki.ProfileClient && len(dns) == 0 && len(ips) == 0 {
		return pki.Request{}, errf(400, "add at least one DNS name or IP address (SAN) for a server certificate")
	}
	if prof.Capabilities {
		if p.Service == "" {
			return pki.Request{}, errf(400, "profile %s identifies a service: choose one", prof.Name)
		}
		if m.capabilities == nil {
			return pki.Request{}, errf(503, "profile %s needs the running CECI server (it computes the certificate's capabilities)", prof.Name)
		}
		caps, err := m.capabilities(ctx, p.Service)
		if err != nil {
			return pki.Request{}, err
		}
		if p.Host != "" {
			if caps.Project != p.HostProject {
				caps.Environment = ""
			}
			caps.Host, caps.Project = p.Host, p.HostProject
			if p.HostEnv != "" {
				caps.Environment = p.HostEnv
			}
		}
		if _, err := caps.Extension(); err != nil {
			return pki.Request{}, errf(400, "the capabilities of %s do not fit in a certificate: %v", p.Service, err)
		}
		req.Capabilities = caps
	}
	return req, nil
}

func cleanSANs(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range in {
		for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
			if part != "" && !seen[part] {
				seen[part] = true
				out = append(out, part)
			}
		}
	}
	return out
}

// Issue creates a key and a certificate signed by the internal CA.
// The key is always stored at first so it can be downloaded; certificates
// with keep_key = false lose it after the download (see sweepKeys).
func (m *Manager) Issue(ctx context.Context, ev audit.Event, in IssueInput) (*Cert, error) {
	in.Name = strings.TrimSpace(in.Name)
	if !ValidName(in.Name) {
		return nil, errf(400, "invalid name (letters, digits, . _ -; up to 64)")
	}
	if strings.HasPrefix(in.Name, "ceci-") && ev.ActorKind != "system" {
		return nil, errf(400, `names starting with "ceci-" are reserved`)
	}
	if in.KeyType == "" {
		in.KeyType = pki.KeyECDSAP256
	}
	if !pki.ValidKeyType(in.KeyType) {
		return nil, errf(400, "key_type must be ecdsa-p256, ecdsa-p384, rsa-2048 or rsa-4096")
	}
	p := Params{Profile: in.Profile, Service: in.Service, CommonName: strings.TrimSpace(in.CommonName),
		SANs: cleanSANs(in.SANs), TTL: in.TTL, KeyType: in.KeyType}
	pid, err := servicePrincipal(ctx, m.st.R, in.Service)
	if err != nil {
		return nil, err
	}
	req, err := m.buildRequest(ctx, p)
	if err != nil {
		return nil, err
	}
	key, err := pki.GenerateKey(in.KeyType)
	if err != nil {
		return nil, err
	}
	_, inter := m.issuer()
	leaf, err := m.sign(inter, key.Public(), req)
	if err != nil {
		return nil, errf(400, "%v", err)
	}
	chain := m.chainFor()
	var id int64
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		id, err = m.insert(ctx, tx, record{Name: in.Name, Source: "issued", Profile: req.Profile, PrincipalID: pid,
			Leaf: leaf, Chain: chain, Key: key, KeepKey: in.KeepKey, AutoRenew: in.AutoRenew, Params: p,
			Notes: in.Notes, CreatedBy: ev.ActorName, TrackSerial: true})
		if err != nil {
			return err
		}
		ev.Action, ev.Resource = "cert.issue", "cert/"+in.Name
		ev.Detail = merge(ev.Detail, map[string]any{"serial": pki.SerialHex(leaf.SerialNumber), "profile": in.Profile,
			"service": in.Service, "sans": p.SANs, "not_after": leaf.NotAfter.UTC().Format(time.RFC3339)})
		return m.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	return m.Get(ctx, fmt.Sprint(id))
}

// chainFor returns the chain stored with certificates CECI issues now.
func (m *Manager) chainFor() []*x509.Certificate {
	root, inter := m.issuer()
	return []*x509.Certificate{inter.Cert, root.Cert}
}

// Renew issues a fresh key and certificate with the same parameters.
func (m *Manager) Renew(ctx context.Context, ev audit.Event, ref string) (*Cert, error) {
	c, err := m.Get(ctx, ref)
	if err != nil {
		return nil, err
	}
	if c.Source == "acme" {
		return nil, errf(400, "%s comes from an ACME CA: renew it with RenewACME", c.Name)
	}
	if c.Source != "issued" {
		return nil, errf(400, "only certificates issued by CECI can be renewed here; use Replace for imported ones")
	}
	if c.Params.Enrolled {
		return nil, errf(400, "this certificate's key lives on the service host: renew it there with `ceci renew`")
	}
	p := c.Params
	if c.Service != "" {
		p.Service = c.Service // follows a service rename
	}
	req, err := m.buildRequest(ctx, p)
	if err != nil {
		return nil, err
	}
	kt := p.KeyType
	if kt == "" {
		kt = pki.KeyECDSAP256
	}
	key, err := pki.GenerateKey(kt)
	if err != nil {
		return nil, err
	}
	_, inter := m.issuer()
	leaf, err := m.sign(inter, key.Public(), req)
	if err != nil {
		return nil, err
	}
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		if err := m.replaceLeaf(ctx, tx, c, leaf, m.chainFor(), key, "set", "", true); err != nil {
			return err
		}
		ev.Action, ev.Resource = "cert.renew", c.Resource()
		ev.Detail = merge(ev.Detail, map[string]any{"old_serial": c.Serial, "serial": pki.SerialHex(leaf.SerialNumber),
			"not_after": leaf.NotAfter.UTC().Format(time.RFC3339)})
		if err := m.audit.LogTx(ctx, tx, ev); err != nil {
			return err
		}
		tx.AfterCommit(func() { go m.ApplyCert(context.Background(), c.ID) })
		return nil
	})
	if err != nil {
		return nil, err
	}
	return m.Get(ctx, fmt.Sprint(c.ID))
}

// ---- import ----

type ImportInput struct {
	Name     string `json:"name"`
	PEM      string `json:"pem"`      // PEM text (certificates + optional key)
	P12      string `json:"p12"`      // base64 PKCS#12, alternative to pem
	Password string `json:"password"` // for p12
	Service  string `json:"service"`
	Notes    string `json:"notes"`
}

func (in ImportInput) data() ([]byte, error) {
	if in.P12 != "" {
		b, err := decodeBase64(in.P12)
		if err != nil {
			return nil, errf(400, "p12 must be base64")
		}
		return b, nil
	}
	if strings.TrimSpace(in.PEM) == "" {
		return nil, errf(400, "paste a PEM certificate or upload a file")
	}
	return []byte(in.PEM), nil
}

func (m *Manager) parseImport(in ImportInput) (*pki.Bundle, string, error) {
	data, err := in.data()
	if err != nil {
		return nil, "", err
	}
	b, err := pki.ParseBundle(data, in.Password)
	if err != nil {
		return nil, "", errf(400, "%v", err)
	}
	m.mu.RLock()
	extra := append([]*x509.Certificate{}, m.cas...)
	m.mu.RUnlock()
	return b, pki.VerifyChain(b.Leaf, b.Chain, extra), nil
}

// Import stores an existing certificate (with or without its key) for tracking and injection.
func (m *Manager) Import(ctx context.Context, ev audit.Event, in ImportInput) (*Cert, error) {
	in.Name = strings.TrimSpace(in.Name)
	b, status, err := m.parseImport(in)
	if err != nil {
		return nil, err
	}
	if in.Name == "" {
		in.Name = suggestName(b.Leaf)
	}
	if !ValidName(in.Name) || strings.HasPrefix(in.Name, "ceci-") {
		return nil, errf(400, "invalid name (letters, digits, . _ -; up to 64; not starting with ceci-)")
	}
	pid, err := servicePrincipal(ctx, m.st.R, in.Service)
	if err != nil {
		return nil, err
	}
	var id int64
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		id, err = m.insert(ctx, tx, record{Name: in.Name, Source: "imported", Profile: pki.ProfileOf(b.Leaf), PrincipalID: pid,
			Leaf: b.Leaf, Chain: b.Chain, Key: b.Key, KeepKey: true, ChainStatus: status, Notes: in.Notes, CreatedBy: ev.ActorName,
			Params: Params{Service: in.Service}})
		if err != nil {
			return err
		}
		ev.Action, ev.Resource = "cert.import", "cert/"+in.Name
		ev.Detail = merge(ev.Detail, map[string]any{"serial": pki.SerialHex(b.Leaf.SerialNumber), "subject": b.Leaf.Subject.String(),
			"with_key": b.Key != nil, "not_after": b.Leaf.NotAfter.UTC().Format(time.RFC3339)})
		return m.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	return m.Get(ctx, fmt.Sprint(id))
}

func suggestName(c *x509.Certificate) string {
	n := c.Subject.CommonName
	if n == "" && len(c.DNSNames) > 0 {
		n = c.DNSNames[0]
	}
	n = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, strings.TrimPrefix(n, "*."))
	n = strings.Trim(n, "-.")
	if len(n) > 64 {
		n = n[:64]
	}
	if n == "" {
		n = "cert-" + pki.SerialHex(c.SerialNumber)[:8]
	}
	return n
}

// Replace swaps an imported certificate for a newer one (e.g. after an
// external renewal). If no key is uploaded the stored key is kept, as long
// as it still matches.
func (m *Manager) Replace(ctx context.Context, ev audit.Event, ref string, in ImportInput) (*Cert, error) {
	c, err := m.Get(ctx, ref)
	if err != nil {
		return nil, err
	}
	if c.Source != "imported" {
		return nil, errf(400, "only imported certificates can be replaced; renew issued ones instead")
	}
	b, status, err := m.parseImport(in)
	if err != nil {
		return nil, err
	}
	keyMode := "set"
	if b.Key == nil {
		keyMode = "clear"
		if c.HasKey {
			kp, err := m.KeyPEM(c)
			if err != nil {
				return nil, err
			}
			if old, err := pki.ParseKey(kp); err == nil && pki.KeyMatches(b.Leaf, old) {
				keyMode = "keep"
			}
		}
	}
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		if err := m.replaceLeaf(ctx, tx, c, b.Leaf, b.Chain, b.Key, keyMode, status, false); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE certificates SET profile = ? WHERE id = ?", pki.ProfileOf(b.Leaf), c.ID); err != nil {
			return err
		}
		ev.Action, ev.Resource = "cert.replace", c.Resource()
		ev.Detail = merge(ev.Detail, map[string]any{"old_serial": c.Serial, "serial": pki.SerialHex(b.Leaf.SerialNumber),
			"key": keyMode, "not_after": b.Leaf.NotAfter.UTC().Format(time.RFC3339)})
		if err := m.audit.LogTx(ctx, tx, ev); err != nil {
			return err
		}
		tx.AfterCommit(func() { go m.ApplyCert(context.Background(), c.ID) })
		return nil
	})
	if err != nil {
		return nil, err
	}
	return m.Get(ctx, fmt.Sprint(c.ID))
}

// ---- update / revoke / delete ----

type UpdateInput struct {
	Notes     *string `json:"notes"`
	AutoRenew *bool   `json:"auto_renew"`
	KeepKey   *bool   `json:"keep_key"`
}

func (m *Manager) Update(ctx context.Context, ev audit.Event, ref string, in UpdateInput) (*Cert, error) {
	c, err := m.Get(ctx, ref)
	if err != nil {
		return nil, err
	}
	if c.Source == "ca" {
		return nil, errf(400, "the CA certificates cannot be edited")
	}
	changes := map[string]any{}
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		if in.Notes != nil {
			changes["notes"] = true
			if _, err := tx.ExecContext(ctx, "UPDATE certificates SET notes = ? WHERE id = ?", *in.Notes, c.ID); err != nil {
				return err
			}
		}
		if in.AutoRenew != nil {
			if *in.AutoRenew && !((c.Source == "issued" && !c.Params.Enrolled) || c.Source == "acme") {
				return errf(400, "auto-renew is only available for certificates issued with a key stored on CECI, or ordered through ACME")
			}
			if !*in.AutoRenew && m.isACMEServerCert(c.Name) {
				return errf(400, "%s is CECI's own HTTPS certificate (tls.acme) and always renews", c.Name)
			}
			changes["auto_renew"] = *in.AutoRenew
			if _, err := tx.ExecContext(ctx, "UPDATE certificates SET auto_renew = ? WHERE id = ?", *in.AutoRenew, c.ID); err != nil {
				return err
			}
		}
		if in.KeepKey != nil {
			changes["keep_key"] = *in.KeepKey
			if _, err := tx.ExecContext(ctx, "UPDATE certificates SET keep_key = ? WHERE id = ?", *in.KeepKey, c.ID); err != nil {
				return err
			}
		}
		if len(changes) == 0 {
			return nil
		}
		ev.Action, ev.Resource, ev.Detail = "cert.update", c.Resource(), merge(ev.Detail, changes)
		return m.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	if in.KeepKey != nil && !*in.KeepKey {
		m.sweepKeys(ctx)
	}
	return m.Get(ctx, fmt.Sprint(c.ID))
}

// Revoke marks a certificate (and every serial CECI issued for it) revoked.
func (m *Manager) Revoke(ctx context.Context, ev audit.Event, ref, reason string) (*Cert, error) {
	return m.RevokeWith(ctx, ev, ref, reason, false)
}

// RevokeWith revokes a certificate. An ACME certificate is revoked at its CA
// first (RFC-007 section 4.4); if the CA refuses or cannot be reached nothing
// changes here, unless localOnly is set (for a CA that is gone for good).
func (m *Manager) RevokeWith(ctx context.Context, ev audit.Event, ref, reason string, localOnly bool) (*Cert, error) {
	c, err := m.Get(ctx, ref)
	if err != nil {
		return nil, err
	}
	if c.Source == "ca" {
		return nil, errf(400, "the CA cannot be revoked; rotate the intermediate instead")
	}
	if c.RevokedAt != nil {
		return nil, errf(409, "already revoked")
	}
	if c.Name == ServerName {
		return nil, errf(400, "renew CECI's server certificate instead of revoking it")
	}
	action, detail := "cert.revoke", map[string]any{"serial": c.Serial}
	if c.Source == "acme" {
		ca, err := m.revokeAtCA(ctx, c, reason, localOnly)
		if err != nil {
			return nil, err
		}
		action, detail["ca"] = "cert.acme.revoke", ca
	}
	if err := m.st.Tx(ctx, func(tx *store.Tx) error {
		// The CA was asked outside the transaction: make sure the certificate
		// is still the one it revoked.
		if cur, err := m.get(ctx, tx, fmt.Sprint(c.ID)); err != nil {
			return err
		} else if cur.Serial != c.Serial || cur.RevokedAt != nil {
			return errf(409, "%s changed while it was being revoked: look at it and revoke again", c.Name)
		}
		if err := m.revokeTx(ctx, tx, c, reason); err != nil {
			return err
		}
		ev.Action, ev.Resource, ev.Reason = action, c.Resource(), reason
		ev.Detail = merge(ev.Detail, detail)
		return m.audit.LogTx(ctx, tx, ev)
	}); err != nil {
		return nil, err
	}
	if c.Name == ServerACMEName {
		m.serverACME.Store(nil) // the internal certificate takes over until a new one is ordered
	}
	return m.Get(ctx, fmt.Sprint(c.ID))
}

func (m *Manager) revokeTx(ctx context.Context, tx *store.Tx, c *Cert, reason string) error {
	return m.revokeManyTx(ctx, tx, []*Cert{c}, reason)
}

// revokeManyTx revokes certificates in one transaction: their rows, their
// serials (one cert.revoked each), the fleet hosts they identify (one
// host.revoked each), and one crl.updated per CRL that changes.
func (m *Manager) revokeManyTx(ctx context.Context, tx *store.Tx, cs []*Cert, reason string) error {
	now := store.Now()
	ids := make([]int64, 0, len(cs))
	subs := map[int64]string{}
	for _, c := range cs {
		if _, err := tx.ExecContext(ctx, "UPDATE certificates SET revoked_at = ?, revoke_reason = ?, auto_renew = 0, updated_at = ? WHERE id = ?",
			now, reason, now, c.ID); err != nil {
			return err
		}
		if err := m.markHostsTx(ctx, tx, "cert_id", c.ID, reason, now); err != nil {
			return err
		}
		ids = append(ids, c.ID)
		if c.Params.Service != "" {
			subs[c.ID] = pki.ServiceURI(c.Params.Service).String()
		}
	}
	return m.revokeSerialsTx(ctx, tx, ids, subs, reason, now)
}

// markHostsTx marks the active hosts where col = v revoked and emits
// host.revoked for each (RFC-005 section 8.2).
func (m *Manager) markHostsTx(ctx context.Context, tx *store.Tx, col string, v int64, reason string, now int64) error {
	rows, err := tx.QueryContext(ctx, `UPDATE hosts SET revoked_at = ?, revoke_reason = ? WHERE `+col+` = ? AND revoked_at IS NULL
		RETURNING id, serial, cert_id, (SELECT name FROM projects WHERE id = hosts.project_id)`, now, reason, v)
	if err != nil {
		return err
	}
	type host struct {
		id     int64
		serial string
		cert   sql.NullInt64
		proj   string
	}
	var hs []host
	for rows.Next() {
		var h host
		if err := rows.Scan(&h.id, &h.serial, &h.cert, &h.proj); err != nil {
			rows.Close()
			return err
		}
		hs = append(hs, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	at := time.UnixMilli(now).UTC().Format(time.RFC3339)
	for _, h := range hs {
		if err := trust.Emit(ctx, m.trust, tx, trust.HostRevoked, map[string]any{"host": pki.HostURI(h.id).String(), "host_id": h.id,
			"project": h.proj, "serial": h.serial, "reason": reason, "at": at}); err != nil {
			return err
		}
	}
	return nil
}

// revokeSerialsTx revokes every active serial of the certificates ids.
func (m *Manager) revokeSerialsTx(ctx context.Context, tx *store.Tx, ids []int64, subs map[int64]string, reason string, now int64) error {
	type rev struct {
		serial, issuer, purpose string
		cert                    int64
	}
	var revs []rev
	for _, id := range ids {
		rows, err := tx.QueryContext(ctx, `UPDATE cert_serials SET revoked_at = ?, reason = ? WHERE cert_id = ? AND revoked_at IS NULL
			RETURNING serial, issuer_fp, purpose`, now, reason, id)
		if err != nil {
			return err
		}
		for rows.Next() {
			r := rev{cert: id}
			if err := rows.Scan(&r.serial, &r.issuer, &r.purpose); err != nil {
				rows.Close()
				return err
			}
			revs = append(revs, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	// Trust events: one per serial, then one per CRL that changes.
	at := time.UnixMilli(now).UTC().Format(time.RFC3339)
	crls := map[string]bool{}
	for _, r := range revs {
		kid := kidOf(r.issuer)
		data := map[string]any{"serial": r.serial, "issuer_kid": kid, "purpose": r.purpose, "reason": reason, "at": at}
		if sub := subs[r.cert]; sub != "" {
			data["sub"] = sub
		}
		if err := trust.Emit(ctx, m.trust, tx, trust.CertRevoked, data); err != nil {
			return err
		}
		crls[kid] = true
	}
	_, cur := m.issuer()
	curKID := pki.IssuerKID(cur.Cert)
	for _, kid := range sortedKeys(crls) {
		data := map[string]any{"issuer_kid": kid, "url": m.crlURL(kid)}
		if kid == "" { // legacy rows are only on /pki/crl.pem, signed by the current intermediate
			data = map[string]any{"issuer_kid": curKID, "url": m.publicPath("/pki/crl.pem"), "legacy": true}
		}
		if err := trust.Emit(ctx, m.trust, tx, trust.CRLUpdated, data); err != nil {
			return err
		}
	}
	if len(revs) == 0 {
		return nil
	}
	tx.AfterCommit(func() {
		m.mu.Lock()
		for _, r := range revs {
			m.revoked[r.serial] = struct{}{}
		}
		m.mu.Unlock()
		m.crlMu.Lock()
		m.crls = nil
		m.crlMu.Unlock()
	})
	return nil
}

func kidOf(issuerFP string) string {
	if len(issuerFP) < 16 {
		return ""
	}
	return issuerFP[:16]
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Delete removes a certificate. Certificates CECI issued are revoked first so
// they can no longer be used against CECI.
func (m *Manager) Delete(ctx context.Context, ev audit.Event, ref string) error {
	return m.DeleteWith(ctx, ev, ref, false)
}

// DeleteWith deletes a certificate. An ACME certificate that is still valid
// is revoked at its CA first (see RevokeWith for localOnly).
func (m *Manager) DeleteWith(ctx context.Context, ev audit.Event, ref string, localOnly bool) error {
	c, err := m.Get(ctx, ref)
	if err != nil {
		return err
	}
	if c.Source == "ca" || c.Name == ServerName {
		return errf(400, "%s is managed by CECI and cannot be deleted", c.Name)
	}
	if m.isACMEServerCert(c.Name) {
		return errf(400, "%s is CECI's own HTTPS certificate: remove tls.acme from ceci.yaml first", c.Name)
	}
	detail := map[string]any{"serial": c.Serial, "source": c.Source}
	if c.Source == "acme" && c.RevokedAt == nil {
		ca, err := m.revokeAtCA(ctx, c, "cessationOfOperation", localOnly)
		if err != nil {
			return err
		}
		detail["ca"] = ca
	}
	return m.st.Tx(ctx, func(tx *store.Tx) error {
		if c.Source == "issued" && c.RevokedAt == nil {
			if err := m.revokeTx(ctx, tx, c, "deleted"); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM certificates WHERE id = ?", c.ID); err != nil {
			return err
		}
		// A later certificate with this name starts with a clean order history.
		if _, err := tx.ExecContext(ctx, "DELETE FROM acme_orders WHERE cert_name = ? AND status NOT IN ('pending','awaiting_csr')", c.Name); err != nil {
			return err
		}
		ev.Action, ev.Resource = "cert.delete", c.Resource()
		ev.Detail = merge(ev.Detail, detail)
		return m.audit.LogTx(ctx, tx, ev)
	})
}

// CRL is /pki/crl.pem: signed by the current intermediate, listing the
// revoked serials it issued plus legacy rows whose issuer is unknown
// (RFC-005 section 7.4). Cached for an hour, rebuilt after a revocation.
func (m *Manager) CRL(ctx context.Context) ([]byte, error) {
	_, inter := m.issuer()
	return m.buildCRL(ctx, "", inter, purposeMTLS, true)
}

// IssuerCRL is /pki/crl/<kid>.pem: the CRL of one intermediate CA, current
// or previous, listing only the serials it issued. Unknown kid: 404.
func (m *Manager) IssuerCRL(ctx context.Context, kid string) ([]byte, error) {
	m.mu.RLock()
	cas := m.cas
	m.mu.RUnlock()
	for _, c := range cas[1:] { // cas[0] is the root
		if pki.IssuerKID(c) != kid {
			continue
		}
		ca, err := m.intermediateCA(ctx, c)
		if err != nil {
			return nil, err
		}
		return m.buildCRL(ctx, kid, ca, purposeMTLS, false)
	}
	for _, c := range m.codesignCerts() {
		if pki.IssuerKID(c) != kid {
			continue
		}
		ca, err := m.intermediateCA(ctx, c)
		if err != nil {
			return nil, err
		}
		return m.buildCRL(ctx, kid, ca, purposeCodesign, false)
	}
	return nil, errf(404, "no CA with id %q", kid)
}

// intermediateCA returns an intermediate with its private key (kept for
// every intermediate so it can keep signing its CRL).
func (m *Manager) intermediateCA(ctx context.Context, cert *x509.Certificate) (*pki.CA, error) {
	if _, cur := m.issuer(); cur.Cert.Equal(cert) {
		return cur, nil
	}
	if cur := m.currentCodesign(); cur != nil && cur.Cert.Equal(cert) {
		return cur, nil
	}
	var id int64
	if err := m.st.R.QueryRowContext(ctx, `SELECT id FROM certificates WHERE source = 'ca'
		AND profile IN ('intermediate', 'codesign-intermediate') AND fingerprint = ?`,
		pki.Fingerprint(cert)).Scan(&id); err != nil {
		return nil, err
	}
	c, err := m.Get(ctx, fmt.Sprint(id))
	if err != nil {
		return nil, err
	}
	kp, err := m.KeyPEM(c)
	if err != nil {
		return nil, err
	}
	key, err := pki.ParseKey(kp)
	if err != nil {
		return nil, err
	}
	return &pki.CA{Cert: cert, Key: key}, nil
}

// buildCRL signs ca's CRL of revoked serials of one purpose (mtls or
// codesign): a CA lists only what it issued for that purpose.
func (m *Manager) buildCRL(ctx context.Context, cacheKey string, ca *pki.CA, purpose string, withLegacy bool) ([]byte, error) {
	m.crlMu.Lock()
	defer m.crlMu.Unlock()
	if c, ok := m.crls[cacheKey]; ok && time.Now().Before(c.until) {
		return c.pem, nil
	}
	q := "SELECT serial, revoked_at FROM cert_serials WHERE revoked_at IS NOT NULL AND not_after > ? AND purpose = ? AND issuer_fp = ?"
	if withLegacy {
		q = "SELECT serial, revoked_at FROM cert_serials WHERE revoked_at IS NOT NULL AND not_after > ? AND purpose = ? AND issuer_fp IN (?, '')"
	}
	rows, err := m.st.R.QueryContext(ctx, q, store.Now(), purpose, pki.Fingerprint(ca.Cert))
	if err != nil {
		return nil, err
	}
	var entries []pki.Revoked
	for rows.Next() {
		var s string
		var at int64
		if err := rows.Scan(&s, &at); err != nil {
			rows.Close()
			return nil, err
		}
		entries = append(entries, pki.Revoked{Serial: s, RevokedAt: time.UnixMilli(at)})
	}
	rows.Close()
	crl, err := pki.CRL(ca, time.Now().Unix(), entries, 7*day)
	if err != nil {
		return nil, err
	}
	if m.crls == nil {
		m.crls = map[string]cachedCRL{}
	}
	m.crls[cacheKey] = cachedCRL{pem: crl, until: time.Now().Add(time.Hour)}
	return crl, nil
}

// crlURL is where the CRL of the intermediate kid is published, or "" without public_url.
func (m *Manager) crlURL(kid string) string {
	if kid == "" {
		return ""
	}
	return m.publicPath("/pki/crl/" + kid + ".pem")
}

// publicPath is path under public_url, or path alone without one.
func (m *Manager) publicPath(path string) string {
	if m.cfg.PublicURL == "" {
		return path
	}
	return strings.TrimRight(m.cfg.PublicURL, "/") + path
}

// sign issues a leaf with the current intermediate's CRL in its CRL
// Distribution Points (when public_url is set and pki.crl_distribution_points is on).
func (m *Manager) sign(ca *pki.CA, pub crypto.PublicKey, req pki.Request) (*x509.Certificate, error) {
	if m.cfg.PublicURL != "" && m.cfg.PKI.CRLDPEnabled() {
		req.CRLDistributionPoints = []string{m.crlURL(pki.IssuerKID(ca.Cert))}
	}
	return pki.Sign(ca, pub, req)
}
