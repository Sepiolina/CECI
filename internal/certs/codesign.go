package certs

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"ceci/internal/audit"
	"ceci/internal/config"
	"ceci/internal/pki"
	"ceci/internal/store"
	"ceci/internal/trust"
)

// Code signing, path A (RFC-005 section 7.2): a code-signing intermediate
// under the root issues short-lived signer certificates for keys that stay
// with the signer; signers then report what they signed (signed_artifacts).
// The code-signing CA is never part of the mTLS trust (m.cas).

const (
	purposeMTLS     = "mtls"
	purposeCodesign = "codesign"

	codesignName    = "ceci-codesign-ca"
	codesignSetting = "pki_codesign_id"
)

// loadCodesign reads the code-signing CAs, if one was created.
func (m *Manager) loadCodesign(ctx context.Context) error {
	cur, err := m.loadCA(ctx, codesignSetting)
	if errors.Is(err, store.ErrNotFound) {
		m.mu.Lock()
		m.codesign, m.codesignCAs = nil, nil
		m.mu.Unlock()
		return nil
	} else if err != nil {
		return err
	}
	all := []*x509.Certificate{cur.Cert}
	rows, err := m.st.R.QueryContext(ctx, "SELECT cert_pem FROM certificates WHERE source = 'ca' AND profile = ? ORDER BY id DESC",
		pki.ProfileCodesignIntermediate)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return err
		}
		if c, err := pki.ParseCert(p); err == nil && !c.Equal(cur.Cert) {
			all = append(all, c)
		}
	}
	m.mu.Lock()
	m.codesign, m.codesignCAs = cur, all
	m.mu.Unlock()
	return rows.Err()
}

func (m *Manager) currentCodesign() *pki.CA {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.codesign
}

func (m *Manager) codesignCerts() []*x509.Certificate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.codesignCAs
}

// CodesignCAPEM is /pki/codesign-ca.pem: every code-signing CA, current
// first (older ones still verify the signers they issued). 404 before the
// first signer certificate.
func (m *Manager) CodesignCAPEM() ([]byte, error) {
	cas := m.codesignCerts()
	if len(cas) == 0 {
		return nil, errf(404, "no code-signing CA yet: it is created with the first signer certificate")
	}
	return pki.EncodeCerts(cas...), nil
}

// CodesignCRL is /pki/codesign-crl.pem: the current code-signing CA's CRL.
func (m *Manager) CodesignCRL(ctx context.Context) ([]byte, error) {
	cur := m.currentCodesign()
	if cur == nil {
		return nil, errf(404, "no code-signing CA yet")
	}
	return m.buildCRL(ctx, pki.IssuerKID(cur.Cert), cur, purposeCodesign, false)
}

// CodesignInfo describes the code-signing CA (nil when none exists yet).
func (m *Manager) CodesignInfo() *pki.Info {
	cur := m.currentCodesign()
	if cur == nil {
		return nil
	}
	in := pki.Describe(cur.Cert)
	return &in
}

// ensureCodesign returns the code-signing CA, creating it on first use.
func (m *Manager) ensureCodesign(ctx context.Context) (*pki.CA, error) {
	if cur := m.currentCodesign(); cur != nil {
		return cur, nil
	}
	m.codesignMu.Lock()
	defer m.codesignMu.Unlock()
	if cur := m.currentCodesign(); cur != nil {
		return cur, nil
	}
	if err := m.createCodesign(ctx, audit.Event{ActorName: "system", ActorKind: "system"}, false); err != nil {
		return nil, err
	}
	return m.currentCodesign(), nil
}

// createCodesign creates a code-signing CA (codesignMu held): the first, or
// with rotate a new current one; the old ones stay for verification and
// keep signing their CRLs.
func (m *Manager) createCodesign(ctx context.Context, ev audit.Event, rotate bool) error {
	root, _ := m.issuer()
	old := m.currentCodesign()
	ca, err := pki.NewCodesignIntermediate(root, "CECI Code Signing CA"+m.caNameSuffix(), 5*365*day)
	if err != nil {
		return err
	}
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM certificates WHERE source = 'ca' AND profile = ?",
			pki.ProfileCodesignIntermediate).Scan(&n); err != nil {
			return err
		}
		if n > 0 && !rotate {
			return errf(409, "a code-signing CA already exists")
		}
		name := codesignName
		if n > 0 {
			name = fmt.Sprintf("%s-%d", codesignName, n+1)
		}
		id, err := m.insert(ctx, tx, record{Name: name, Source: "ca", Profile: pki.ProfileCodesignIntermediate, Leaf: ca.Cert,
			Chain: []*x509.Certificate{root.Cert}, Key: ca.Key, KeepKey: true, CreatedBy: ev.ActorName})
		if err != nil {
			return err
		}
		if err := store.SetSetting(ctx, tx, codesignSetting, fmt.Sprint(id)); err != nil {
			return err
		}
		ev.Resource = "ca/codesign"
		if rotate {
			ev.Action = "ca.rotate"
			ev.Detail = merge(ev.Detail, map[string]any{"purpose": purposeCodesign, "old": pki.Fingerprint(old.Cert), "new": pki.Fingerprint(ca.Cert)})
			if err := trust.Emit(ctx, m.trust, tx, trust.CARotated, map[string]any{"purpose": purposeCodesign,
				"old_kid": pki.IssuerKID(old.Cert), "new_kid": pki.IssuerKID(ca.Cert)}); err != nil {
				return err
			}
		} else {
			ev.Action = "ca.create"
			ev.Detail = merge(ev.Detail, map[string]any{"purpose": purposeCodesign, "fingerprint": pki.Fingerprint(ca.Cert)})
		}
		return m.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return err
	}
	return m.loadCodesign(ctx)
}

// RotateCodesign replaces the code-signing CA. Signer certificates of the
// old one stay valid until they expire (minutes to hours).
func (m *Manager) RotateCodesign(ctx context.Context, ev audit.Event) (pki.Info, error) {
	m.codesignMu.Lock()
	defer m.codesignMu.Unlock()
	if m.currentCodesign() == nil {
		return pki.Info{}, errf(409, "there is no code-signing CA to rotate yet")
	}
	if err := m.createCodesign(ctx, ev, true); err != nil {
		return pki.Info{}, err
	}
	m.crlMu.Lock()
	m.crls = nil
	m.crlMu.Unlock()
	return pki.Describe(m.currentCodesign().Cert), nil
}

// ---- signing policy ----

// SigningPolicy is a project's code-signing policy (projects.signing_policy).
// The zero value (stored as '{}') means signing is disabled.
type SigningPolicy struct {
	Enabled bool `json:"enabled"`
	// FourEyes: every signer certificate and digest signature waits for a
	// second person (a user with sign, not the requester) to approve it.
	FourEyes bool   `json:"four_eyes"`
	MaxTTL   string `json:"max_ttl,omitempty"` // cap for signer certificates; "" = 24h
}

func (p *SigningPolicy) maxTTL() time.Duration {
	if p.MaxTTL == "" {
		return pki.CodesignMaxTTL
	}
	d, _ := config.ParseDuration(p.MaxTTL)
	return time.Duration(d)
}

// Validate checks max_ttl.
func (p *SigningPolicy) Validate() error {
	if p.MaxTTL == "" {
		return nil
	}
	d, err := config.ParseDuration(p.MaxTTL)
	if err != nil || time.Duration(d) < pki.CodesignMinTTL || time.Duration(d) > pki.CodesignMaxTTL {
		return errf(400, "max_ttl must be a duration between 15m and 24h")
	}
	return nil
}

func projectPolicy(ctx context.Context, q store.Querier, project string) (int64, SigningPolicy, error) {
	var id int64
	var raw string
	err := q.QueryRowContext(ctx, "SELECT id, signing_policy FROM projects WHERE name = ?", project).Scan(&id, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, SigningPolicy{}, errf(404, "project %q not found", project)
	} else if err != nil {
		return 0, SigningPolicy{}, err
	}
	var p SigningPolicy
	if err := json.Unmarshal([]byte(raw), &p); err != nil || p.Validate() != nil {
		// A policy that does not parse disables signing rather than guessing.
		return id, SigningPolicy{}, nil
	}
	return id, p, nil
}

// SigningPolicyOf returns a project's policy.
func (m *Manager) SigningPolicyOf(ctx context.Context, project string) (SigningPolicy, error) {
	_, p, err := projectPolicy(ctx, m.st.R, project)
	return p, err
}

// SetSigningPolicy stores a project's policy (audited).
func (m *Manager) SetSigningPolicy(ctx context.Context, ev audit.Event, project string, p SigningPolicy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	b, _ := json.Marshal(p)
	return m.st.Tx(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE projects SET signing_policy = ? WHERE name = ?", string(b), project)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errf(404, "project %q not found", project)
		}
		ev.Action, ev.Resource = "codesign.policy.update", "proj/"+project+"/signing"
		ev.Detail = merge(ev.Detail, map[string]any{"enabled": p.Enabled, "four_eyes": p.FourEyes, "max_ttl": p.MaxTTL})
		return m.audit.LogTx(ctx, tx, ev)
	})
}

// ---- signer certificates (path A) ----

// SignerInput is a request for a signer certificate. The identity comes
// from the authenticated caller, never from the CSR.
type SignerInput struct {
	Project       string
	PrincipalID   int64
	PrincipalName string
	PrincipalKind string // user | service
	CSR           string
	TTL           string // "" = 1h
	// License is copied into the capabilities extension (informational).
	License *pki.LicenseClaim
}

// Signer is an issued signer certificate (the key stays with the caller).
type Signer struct {
	Serial      string `json:"serial"`
	Subject     string `json:"subject"`
	Project     string `json:"project"`
	NotBefore   int64  `json:"not_before"`
	NotAfter    int64  `json:"not_after"`
	Certificate string `json:"certificate,omitempty"` // PEM
	Chain       string `json:"chain,omitempty"`       // code-signing CA, then root
	IssuerKID   string `json:"issuer_kid,omitempty"`
	RevokedAt   *int64 `json:"revoked_at"`
	Reason      string `json:"revoke_reason,omitempty"`
	CreatedAt   int64  `json:"created_at,omitempty"`
}

// signerURI is the identity a signer certificate names.
func signerURI(kind, name string) (string, error) {
	switch kind {
	case "service":
		return pki.ServiceURI(name).String(), nil
	case "user":
		return pki.UserURI(name).String(), nil
	}
	return "", errf(403, "only users and services can get signer certificates")
}

// signerPlan is a checked signer certificate request.
type signerPlan struct {
	pid int64
	pol SigningPolicy
	key any // the CSR's public key
	ttl time.Duration
	sub string
	csr string
}

// planSigner checks a signer certificate request against the project's
// policy (q: the store, or the transaction that issues it).
func planSigner(ctx context.Context, q store.Querier, project string, who Actor, csrPEM, ttlText string) (*signerPlan, error) {
	csr, err := pki.ParseCSR(csrPEM)
	if err != nil {
		return nil, errf(400, "%v", err)
	}
	if err := pki.CheckSignerKey(csr.PublicKey); err != nil {
		return nil, errf(400, "%v", err)
	}
	pid, pol, err := projectPolicy(ctx, q, project)
	if err != nil {
		return nil, err
	}
	if !pol.Enabled {
		return nil, errf(409, "code signing is disabled for project %s: an admin enables it in its signing policy", project)
	}
	ttl := pki.CodesignDefaultTTL
	if ttlText != "" {
		d, err := config.ParseDuration(ttlText)
		if err != nil {
			return nil, errf(400, "ttl must be a duration such as 30m or 1h")
		}
		ttl = time.Duration(d)
	}
	if ttl < pki.CodesignMinTTL || ttl > pki.CodesignMaxTTL {
		return nil, errf(400, "ttl must be between 15m and 24h")
	}
	if maxTTL := pol.maxTTL(); ttl > maxTTL {
		return nil, errf(400, "project %s allows signer certificates of at most %s", project, pol.MaxTTL)
	}
	sub, err := who.uri()
	if err != nil {
		return nil, err
	}
	return &signerPlan{pid: pid, pol: pol, key: csr.PublicKey, ttl: ttl, sub: sub, csr: csrPEM}, nil
}

// IssueSigner issues a short-lived signer certificate for in.CSR's key.
// The caller has `sign` on proj/<p>/signing and the license allows
// feature:codesign (the server checks both first). With four-eyes on, it
// returns a pending request instead, which a second person approves.
func (m *Manager) IssueSigner(ctx context.Context, ev audit.Event, in SignerInput) (*Signer, *SigningRequest, error) {
	who := Actor{ID: in.PrincipalID, Name: in.PrincipalName, Kind: in.PrincipalKind}
	plan, err := planSigner(ctx, m.st.R, in.Project, who, in.CSR, in.TTL)
	if err != nil {
		return nil, nil, err
	}
	if plan.pol.FourEyes {
		req, err := m.createRequest(ctx, ev, plan.pid, in.Project, kindCert,
			certRequest{CSR: in.CSR, TTL: plan.ttl.String()}, who)
		return nil, req, err
	}
	ca, err := m.ensureCodesign(ctx)
	if err != nil {
		return nil, nil, err
	}
	var sg *Signer
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		sg, err = m.issueSignerTx(ctx, tx, ev, ca, plan, in.Project, who, in.License, "")
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return sg, nil, nil
}

// issueSignerTx signs and records a signer certificate in tx (pure
// computation: the code-signing CA already exists).
func (m *Manager) issueSignerTx(ctx context.Context, tx *store.Tx, ev audit.Event, ca *pki.CA, plan *signerPlan, project string,
	who Actor, license *pki.LicenseClaim, approvedBy string) (*Signer, error) {
	u := pki.ServiceURI(who.Name)
	if who.Kind == "user" {
		u = pki.UserURI(who.Name)
	}
	req := pki.SignerRequest{Subject: u, CommonName: who.Name, TTL: plan.ttl,
		Capabilities: &pki.Capabilities{Subject: plan.sub, Project: project, License: license}}
	kid := pki.IssuerKID(ca.Cert)
	if m.cfg.PublicURL != "" && m.cfg.PKI.CRLDPEnabled() {
		req.CRLDistributionPoints = []string{m.crlURL(kid)}
	}
	leaf, err := pki.SignCodesign(ca, plan.key, req)
	if err != nil {
		return nil, errf(400, "%v", err)
	}
	serial := pki.SerialHex(leaf.SerialNumber)
	if _, err := tx.ExecContext(ctx, `INSERT INTO cert_serials(serial, cert_id, principal_id, not_after, created_at, issuer_fp, purpose, project_id)
		VALUES(?, NULL, ?, ?, ?, ?, 'codesign', ?)`, serial, who.ID, leaf.NotAfter.UnixMilli(), store.Now(),
		pki.Fingerprint(ca.Cert), plan.pid); err != nil {
		return nil, err
	}
	ev.Action, ev.Resource = "codesign.cert.issue", "proj/"+project+"/signing"
	detail := map[string]any{"serial": serial, "subject": plan.sub, "ttl": plan.ttl.String(),
		"not_after": leaf.NotAfter.UTC().Format(time.RFC3339), "issuer_kid": kid}
	if approvedBy != "" {
		detail["approved_by"] = approvedBy
	}
	ev.Detail = merge(ev.Detail, detail)
	if err := m.audit.LogTx(ctx, tx, ev); err != nil {
		return nil, err
	}
	root, _ := m.issuer()
	return &Signer{Serial: serial, Subject: plan.sub, Project: project, NotBefore: leaf.NotBefore.UnixMilli(),
		NotAfter: leaf.NotAfter.UnixMilli(), Certificate: string(pki.EncodeCerts(leaf)),
		Chain: string(pki.EncodeCerts(ca.Cert, root.Cert)), IssuerKID: kid}, nil
}

// ListSigners lists a project's signer certificates, newest first (at most 500).
func (m *Manager) ListSigners(ctx context.Context, project string) ([]Signer, error) {
	rows, err := m.st.R.QueryContext(ctx, `SELECT s.serial, IFNULL(pr.kind, ''), IFNULL(pr.name, ''), s.not_after, s.revoked_at, s.reason,
		s.created_at, s.issuer_fp FROM cert_serials s JOIN projects p ON p.id = s.project_id LEFT JOIN principals pr ON pr.id = s.principal_id
		WHERE p.name = ? AND s.purpose = 'codesign' ORDER BY s.created_at DESC, s.serial LIMIT 500`, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Signer{}
	for rows.Next() {
		var s Signer
		var kind, name, fp string
		if err := rows.Scan(&s.Serial, &kind, &name, &s.NotAfter, &s.RevokedAt, &s.Reason, &s.CreatedAt, &fp); err != nil {
			return nil, err
		}
		s.Subject, _ = signerURI(kind, name)
		s.Project, s.IssuerKID = project, kidOf(fp)
		out = append(out, s)
	}
	return out, rows.Err()
}

// RevokeSigner revokes a project's signer certificate: it is listed on its
// CA's CRL and announced on the trust stream (purpose codesign).
func (m *Manager) RevokeSigner(ctx context.Context, ev audit.Event, project, serial, reason string) error {
	serial = strings.ToLower(strings.TrimSpace(serial))
	if strings.TrimSpace(reason) == "" {
		return errf(400, "say why the signer certificate is revoked (reason)")
	}
	var revs []string
	err := m.st.Tx(ctx, func(tx *store.Tx) error {
		var fp string
		var revoked sql.NullInt64
		var kind, name string
		err := tx.QueryRowContext(ctx, `SELECT s.issuer_fp, s.revoked_at, IFNULL(pr.kind, ''), IFNULL(pr.name, '') FROM cert_serials s
			JOIN projects p ON p.id = s.project_id LEFT JOIN principals pr ON pr.id = s.principal_id
			WHERE s.serial = ? AND s.purpose = 'codesign' AND p.name = ?`, serial, project).Scan(&fp, &revoked, &kind, &name)
		if errors.Is(err, sql.ErrNoRows) {
			return errf(404, "project %s has no signer certificate %s", project, serial)
		} else if err != nil {
			return err
		}
		if revoked.Valid {
			return errf(409, "signer certificate %s is already revoked", serial)
		}
		now := store.Now()
		if _, err := tx.ExecContext(ctx, "UPDATE cert_serials SET revoked_at = ?, reason = ? WHERE serial = ?", now, reason, serial); err != nil {
			return err
		}
		kid := kidOf(fp)
		data := map[string]any{"serial": serial, "issuer_kid": kid, "purpose": purposeCodesign, "reason": reason,
			"at": time.UnixMilli(now).UTC().Format(time.RFC3339), "project": project}
		if sub, err := signerURI(kind, name); err == nil {
			data["sub"] = sub
		}
		if err := trust.Emit(ctx, m.trust, tx, trust.CertRevoked, data); err != nil {
			return err
		}
		if err := trust.Emit(ctx, m.trust, tx, trust.CRLUpdated, map[string]any{"issuer_kid": kid, "url": m.crlURL(kid),
			"purpose": purposeCodesign}); err != nil {
			return err
		}
		revs = append(revs, serial)
		ev.Action, ev.Resource, ev.Reason = "codesign.cert.revoke", "proj/"+project+"/signing", reason
		ev.Detail = merge(ev.Detail, map[string]any{"serial": serial})
		return m.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return err
	}
	m.mu.Lock()
	for _, s := range revs {
		m.revoked[s] = struct{}{}
	}
	m.mu.Unlock()
	m.crlMu.Lock()
	m.crls = nil
	m.crlMu.Unlock()
	return nil
}

// ---- artifacts ----

// Artifact is a signing receipt (signed_artifacts).
type Artifact struct {
	ID         int64  `json:"id"`
	Project    string `json:"project"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	DigestAlg  string `json:"digest_alg"`
	Digest     string `json:"digest"`
	SignerName string `json:"signer"`
	CertSerial string `json:"cert_serial"`
	ApprovedBy string `json:"approved_by"`
	RequestID  string `json:"request_id,omitempty"`
	// Attested: CECI signed a release attestation for it (path B).
	Attested  bool   `json:"attested"`
	RevokedAt *int64 `json:"revoked_at"`
	Reason    string `json:"revoke_reason,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

// ArtifactInput reports an artifact the caller signed with a signer certificate.
type ArtifactInput struct {
	Project       string
	PrincipalID   int64
	PrincipalName string
	PrincipalKind string
	Name          string `json:"name"`
	Version       string `json:"version"`
	DigestAlg     string `json:"digest_alg"`
	Digest        string `json:"digest"`
	CertSerial    string `json:"cert_serial"`
}

// digestLen is the hex length of each digest algorithm CECI records. CECI
// never computes BLAKE3 (decision C5): the value is an opaque label.
var digestLen = map[string]int{"sha-256": 64, "sha-512": 128, "blake3-256": 64}

// CheckDigest validates an algorithm and lowercase hex digest.
func CheckDigest(alg, digest string) error {
	n, ok := digestLen[alg]
	if !ok {
		return errf(400, "digest_alg must be sha-256, sha-512 or blake3-256")
	}
	if len(digest) != n || strings.ToLower(digest) != digest {
		return errf(400, "digest must be %d lowercase hex digits for %s", n, alg)
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return errf(400, "digest must be lowercase hex")
	}
	return nil
}

func validArtifactName(s string) bool {
	if s == "" || len(s) > 256 || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// RecordArtifact stores the receipt of an artifact the caller signed with
// one of its own signer certificates in this project, still valid now.
// Reporting the same digest with the same certificate again returns the
// first receipt (created = false).
func (m *Manager) RecordArtifact(ctx context.Context, ev audit.Event, in ArtifactInput) (*Artifact, bool, error) {
	in.CertSerial = strings.ToLower(strings.TrimSpace(in.CertSerial))
	if !validArtifactName(in.Name) {
		return nil, false, errf(400, "name is required (up to 256 characters, no control characters)")
	}
	if len(in.Version) > 64 || (in.Version != "" && !validArtifactName(in.Version)) {
		return nil, false, errf(400, "version is up to 64 characters, no control characters")
	}
	if err := CheckDigest(in.DigestAlg, in.Digest); err != nil {
		return nil, false, err
	}
	if in.CertSerial == "" {
		return nil, false, errf(400, "cert_serial names the signer certificate that signed it")
	}
	var a *Artifact
	created := false
	err := m.st.Tx(ctx, func(tx *store.Tx) error {
		var pid int64
		var owner sql.NullInt64
		var notAfter int64
		var revoked sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT p.id, s.principal_id, s.not_after, s.revoked_at FROM cert_serials s
			JOIN projects p ON p.id = s.project_id WHERE s.serial = ? AND s.purpose = 'codesign' AND p.name = ?`,
			in.CertSerial, in.Project).Scan(&pid, &owner, &notAfter, &revoked)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return errf(403, "%s is not a signer certificate of project %s", in.CertSerial, in.Project)
		case err != nil:
			return err
		case !owner.Valid || owner.Int64 != in.PrincipalID:
			return errf(403, "signer certificate %s belongs to someone else", in.CertSerial)
		case revoked.Valid:
			return errf(403, "signer certificate %s is revoked", in.CertSerial)
		case notAfter <= store.Now():
			return errf(403, "signer certificate %s has expired", in.CertSerial)
		}
		var id int64
		err = tx.QueryRowContext(ctx, `SELECT id FROM signed_artifacts WHERE project_id = ? AND digest_alg = ? AND digest = ?
			AND cert_serial = ? AND name = ? AND version = ?`, pid, in.DigestAlg, in.Digest, in.CertSerial, in.Name, in.Version).Scan(&id)
		if err == nil {
			a, err = getArtifact(ctx, tx, in.Project, id)
			return err
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO signed_artifacts(project_id, name, version, digest_alg, digest, signer_id, signer_name,
			cert_serial, created_at) VALUES(?,?,?,?,?,?,?,?,?)`, pid, in.Name, in.Version, in.DigestAlg, in.Digest, in.PrincipalID,
			in.PrincipalName, in.CertSerial, store.Now())
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		created = true
		ev.Action, ev.Resource = "codesign.artifact.record", "proj/"+in.Project+"/signing"
		ev.Detail = merge(ev.Detail, map[string]any{"receipt": id, "name": in.Name, "version": in.Version,
			"digest": in.DigestAlg + ":" + in.Digest, "serial": in.CertSerial})
		if err := m.audit.LogTx(ctx, tx, ev); err != nil {
			return err
		}
		a, err = getArtifact(ctx, tx, in.Project, id)
		return err
	})
	return a, created, err
}

const artifactCols = `a.id, p.name, a.name, a.version, a.digest_alg, a.digest, a.signer_name, a.cert_serial, a.approved_by,
	a.request_id, a.attestation IS NOT NULL, a.revoked_at, a.revoke_reason, a.created_at`

func scanArtifact(sc interface{ Scan(...any) error }) (*Artifact, error) {
	a := &Artifact{}
	err := sc.Scan(&a.ID, &a.Project, &a.Name, &a.Version, &a.DigestAlg, &a.Digest, &a.SignerName, &a.CertSerial, &a.ApprovedBy,
		&a.RequestID, &a.Attested, &a.RevokedAt, &a.Reason, &a.CreatedAt)
	return a, err
}

func getArtifact(ctx context.Context, q store.Querier, project string, id int64) (*Artifact, error) {
	a, err := scanArtifact(q.QueryRowContext(ctx, `SELECT `+artifactCols+` FROM signed_artifacts a JOIN projects p ON p.id = a.project_id
		WHERE a.id = ? AND p.name = ?`, id, project))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errf(404, "project %s has no artifact receipt %d", project, id)
	}
	return a, err
}

// GetArtifact returns one receipt of project.
func (m *Manager) GetArtifact(ctx context.Context, project string, id int64) (*Artifact, error) {
	return getArtifact(ctx, m.st.R, project, id)
}

// ListArtifacts lists a project's receipts, newest first (at most 500),
// optionally only those of one digest.
func (m *Manager) ListArtifacts(ctx context.Context, project, alg, digest string) ([]Artifact, error) {
	q := `SELECT ` + artifactCols + ` FROM signed_artifacts a JOIN projects p ON p.id = a.project_id WHERE p.name = ?`
	args := []any{project}
	if alg != "" || digest != "" {
		if err := CheckDigest(alg, digest); err != nil {
			return nil, err
		}
		q += " AND a.digest_alg = ? AND a.digest = ?"
		args = append(args, alg, digest)
	}
	rows, err := m.st.R.QueryContext(ctx, q+" ORDER BY a.id DESC LIMIT 500", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Artifact{}
	for rows.Next() {
		a, err := scanArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// RevokeArtifact marks a receipt revoked and announces artifact.revoked, so
// verifiers stop loading it.
func (m *Manager) RevokeArtifact(ctx context.Context, ev audit.Event, project string, id int64, reason string) (*Artifact, error) {
	if strings.TrimSpace(reason) == "" {
		return nil, errf(400, "say why the artifact is revoked (reason)")
	}
	var a *Artifact
	err := m.st.Tx(ctx, func(tx *store.Tx) error {
		cur, err := getArtifact(ctx, tx, project, id)
		if err != nil {
			return err
		}
		if cur.RevokedAt != nil {
			return errf(409, "artifact receipt %d is already revoked", id)
		}
		now := store.Now()
		if _, err := tx.ExecContext(ctx, "UPDATE signed_artifacts SET revoked_at = ?, revoke_reason = ? WHERE id = ?", now, reason, id); err != nil {
			return err
		}
		if err := trust.Emit(ctx, m.trust, tx, trust.ArtifactRevoked, map[string]any{"receipt": id, "project": project,
			"name": cur.Name, "version": cur.Version, "digest_alg": cur.DigestAlg, "digest": cur.Digest, "reason": reason,
			"at": time.UnixMilli(now).UTC().Format(time.RFC3339)}); err != nil {
			return err
		}
		ev.Action, ev.Resource, ev.Reason = "codesign.artifact.revoke", "proj/"+project+"/signing", reason
		ev.Detail = merge(ev.Detail, map[string]any{"receipt": id, "digest": cur.DigestAlg + ":" + cur.Digest})
		if err := m.audit.LogTx(ctx, tx, ev); err != nil {
			return err
		}
		a, err = getArtifact(ctx, tx, project, id)
		return err
	})
	return a, err
}
