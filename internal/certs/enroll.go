package certs

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"ceci/internal/audit"
	"ceci/internal/config"
	ccrypto "ceci/internal/crypto"
	"ceci/internal/pki"
	"ceci/internal/store"
)

const EnrollPrefix = "ceci_enr_"

func decodeBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, ","); strings.HasPrefix(s, "data:") && i > 0 {
		s = s[i+1:]
	}
	return base64.StdEncoding.DecodeString(s)
}

// EnrollToken is the public view of an enrollment token.
type EnrollToken struct {
	ID        string `json:"id"`
	Service   string `json:"service"`
	CertName  string `json:"cert_name"`
	Params    Params `json:"params"`
	AllowCIDR string `json:"allow_cidr"`
	ExpiresAt int64  `json:"expires_at"`
	UsedAt    *int64 `json:"used_at"`
	UsedIP    string `json:"used_ip"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
}

type EnrollTokenInput struct {
	Service   string   `json:"service"`
	CertName  string   `json:"cert_name"`
	Profile   string   `json:"profile"`
	SANs      []string `json:"sans"`
	TTL       string   `json:"ttl"`       // certificate lifetime
	TokenTTL  string   `json:"token_ttl"` // how long the token can be used (default 15m)
	AllowCIDR string   `json:"allow_cidr"`
}

// CreateEnrollToken returns a single-use token that lets a service host get
// a certificate for its own key.
func (m *Manager) CreateEnrollToken(ctx context.Context, ev audit.Event, in EnrollTokenInput) (string, *EnrollToken, error) {
	if in.Service == "" {
		return "", nil, errf(400, "choose the service the certificate is for")
	}
	pid, err := servicePrincipal(ctx, m.st.R, in.Service)
	if err != nil {
		return "", nil, err
	}
	if in.CertName == "" {
		in.CertName = in.Service
	}
	if !ValidName(in.CertName) || strings.HasPrefix(in.CertName, "ceci-") {
		return "", nil, errf(400, "invalid certificate name")
	}
	if in.Profile == "" {
		in.Profile = pki.ProfileClient
	}
	p := Params{Profile: in.Profile, Service: in.Service, SANs: cleanSANs(in.SANs), TTL: in.TTL, Enrolled: true}
	if _, err := m.buildRequest(ctx, p); err != nil {
		return "", nil, err
	}
	if existing, err := m.Get(ctx, in.CertName); err == nil {
		if existing.Source != "issued" || existing.PrincipalID == nil || *existing.PrincipalID != *pid {
			return "", nil, errf(409, "a different certificate is already named %q", in.CertName)
		}
	}
	tokTTL := 15 * time.Minute
	if in.TokenTTL != "" {
		d, err := config.ParseDuration(in.TokenTTL)
		if err != nil || d < time.Minute || d > 7*day {
			return "", nil, errf(400, "token_ttl must be between 1m and 7d")
		}
		tokTTL = d
	}
	if in.AllowCIDR != "" {
		if _, err := netip.ParsePrefix(in.AllowCIDR); err != nil {
			if a, err2 := netip.ParseAddr(in.AllowCIDR); err2 == nil {
				in.AllowCIDR = netip.PrefixFrom(a, a.BitLen()).String()
			} else {
				return "", nil, errf(400, "allow_cidr must be a CIDR such as 10.0.0.0/24")
			}
		}
	}
	id := strings.ToLower(strings.NewReplacer("-", "x", "_", "y").Replace(ccrypto.RandomToken(9)))
	secret := ccrypto.RandomToken(24)
	now := store.Now()
	pj, _ := json.Marshal(p)
	t := &EnrollToken{ID: id, Service: in.Service, CertName: in.CertName, Params: p, AllowCIDR: in.AllowCIDR,
		ExpiresAt: now + tokTTL.Milliseconds(), CreatedBy: ev.ActorName, CreatedAt: now}
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO enroll_tokens(id, secret_hash, principal_id, cert_name, params, allow_cidr,
			expires_at, created_by, created_at) VALUES(?,?,?,?,?,?,?,?,?)`, id, ccrypto.SHA256Hex([]byte(secret)), *pid,
			in.CertName, string(pj), in.AllowCIDR, t.ExpiresAt, ev.ActorName, now); err != nil {
			return err
		}
		ev.Action, ev.Resource = "cert.enroll_token.create", "cert/"+in.CertName
		ev.Detail = merge(ev.Detail, map[string]any{"token_id": id, "service": in.Service, "expires_in": config.FormatDuration(tokTTL),
			"allow_cidr": in.AllowCIDR})
		return m.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return "", nil, err
	}
	return EnrollPrefix + id + "_" + secret, t, nil
}

func (m *Manager) ListEnrollTokens(ctx context.Context) ([]EnrollToken, error) {
	rows, err := m.st.R.QueryContext(ctx, `SELECT t.id, p.name, t.cert_name, t.params, t.allow_cidr, t.expires_at, t.used_at,
		t.used_ip, t.created_by, t.created_at FROM enroll_tokens t JOIN principals p ON p.id = t.principal_id
		WHERE t.used_at IS NULL OR t.used_at > ? ORDER BY t.created_at DESC`, store.Now()-7*day.Milliseconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EnrollToken{}
	for rows.Next() {
		var t EnrollToken
		var pj string
		var used sql.NullInt64
		if err := rows.Scan(&t.ID, &t.Service, &t.CertName, &pj, &t.AllowCIDR, &t.ExpiresAt, &used, &t.UsedIP, &t.CreatedBy, &t.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(pj), &t.Params)
		if used.Valid {
			t.UsedAt = &used.Int64
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (m *Manager) DeleteEnrollToken(ctx context.Context, ev audit.Event, id string) error {
	return m.st.Tx(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM enroll_tokens WHERE id = ?", id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return store.ErrNotFound
		}
		ev.Action, ev.Resource = "cert.enroll_token.delete", "enroll/"+id
		return m.audit.LogTx(ctx, tx, ev)
	})
}

// EnrollResult is what a service receives after enrolling or renewing.
type EnrollResult struct {
	Name        string `json:"name"`
	Certificate string `json:"certificate"` // leaf PEM
	Chain       string `json:"chain"`       // intermediate(s) PEM
	CA          string `json:"ca"`          // root PEM
	NotAfter    int64  `json:"not_after"`
	Serial      string `json:"serial"`
}

func (m *Manager) result(name string, leaf *x509.Certificate) *EnrollResult {
	root, inter := m.issuer()
	return &EnrollResult{Name: name, Certificate: string(pki.EncodeCerts(leaf)), Chain: string(pki.EncodeCerts(inter.Cert)),
		CA: string(pki.EncodeCerts(root.Cert)), NotAfter: leaf.NotAfter.UnixMilli(), Serial: pki.SerialHex(leaf.SerialNumber)}
}

var errBadToken = errf(401, "invalid, used or expired enrollment token")

// Enroll redeems a token: CECI signs the CSR's public key with the
// parameters fixed when the token was created (names in the CSR are ignored).
func (m *Manager) Enroll(ctx context.Context, ev audit.Event, token, csrPEM string) (*EnrollResult, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(token), EnrollPrefix)
	id, secret, ok2 := strings.Cut(rest, "_")
	if !ok || !ok2 {
		return nil, errBadToken
	}
	csr, err := pki.ParseCSR(csrPEM)
	if err != nil {
		return nil, errf(400, "%v", err)
	}
	var res *EnrollResult
	var certID int64
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		var hash, certName, pj, cidr string
		var pid, exp int64
		var used sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT secret_hash, principal_id, cert_name, params, allow_cidr, expires_at, used_at
			FROM enroll_tokens WHERE id = ?`, id).Scan(&hash, &pid, &certName, &pj, &cidr, &exp, &used)
		if err != nil || hash != ccrypto.SHA256Hex([]byte(secret)) || used.Valid || exp < store.Now() {
			return errBadToken
		}
		if cidr != "" {
			pfx, _ := netip.ParsePrefix(cidr)
			addr, err := netip.ParseAddr(ev.IP)
			if err != nil || !pfx.Contains(addr.Unmap()) {
				return errf(403, "this token may only be used from %s", cidr)
			}
		}
		var p Params
		_ = json.Unmarshal([]byte(pj), &p)
		var svcName string
		if err := tx.QueryRowContext(ctx, "SELECT name FROM principals WHERE id = ? AND disabled = 0", pid).Scan(&svcName); err != nil {
			return errf(403, "the service for this token is disabled or deleted")
		}
		p.Service = svcName
		req, err := m.buildRequest(ctx, p)
		if err != nil {
			return err
		}
		_, inter := m.issuer()
		leaf, err := m.sign(inter, csr.PublicKey, req)
		if err != nil {
			return err
		}
		existing, err := m.get(ctx, tx, certName)
		switch {
		case err == nil:
			if existing.Source != "issued" || existing.PrincipalID == nil || *existing.PrincipalID != pid {
				return errf(409, "a different certificate is already named %q", certName)
			}
			if err := m.replaceLeaf(ctx, tx, existing, leaf, m.chainFor(), nil, "clear", "", true); err != nil {
				return err
			}
			pj2, _ := json.Marshal(p)
			if _, err := tx.ExecContext(ctx, "UPDATE certificates SET params = ?, keep_key = 0, auto_renew = 0 WHERE id = ?", string(pj2), existing.ID); err != nil {
				return err
			}
			certID = existing.ID
		case errors.Is(err, store.ErrNotFound):
			certID, err = m.insert(ctx, tx, record{Name: certName, Source: "issued", Profile: req.Profile, PrincipalID: &pid,
				Leaf: leaf, Chain: m.chainFor(), Params: p, CreatedBy: "enroll:" + id, TrackSerial: true})
			if err != nil {
				return err
			}
		default:
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE enroll_tokens SET used_at = ?, used_ip = ?, cert_id = ? WHERE id = ?",
			store.Now(), ev.IP, certID, id); err != nil {
			return err
		}
		ev.Action, ev.Resource, ev.ActorName, ev.ActorKind, ev.AuthMethod = "cert.enroll", "cert/"+certName, svcName, "service", "enroll"
		ev.ActorID = pid
		ev.Detail = merge(ev.Detail, map[string]any{"token_id": id, "serial": pki.SerialHex(leaf.SerialNumber),
			"not_after": leaf.NotAfter.UTC().Format(time.RFC3339)})
		if err := m.audit.LogTx(ctx, tx, ev); err != nil {
			return err
		}
		res = m.result(certName, leaf)
		return nil
	})
	if err != nil {
		var ce *Error
		if errors.As(err, &ce) && (ce.Code == 401 || ce.Code == 403) {
			fe := ev
			fe.Action, fe.Resource, fe.Outcome, fe.Reason = "cert.enroll", "enroll/"+id, audit.OutcomeDeny, ce.Msg
			m.audit.Log(ctx, fe)
		}
		return nil, err
	}
	return res, nil
}

// RenewWithCSR lets a service renew the certificate it is presenting (over
// mTLS) for a new key it generated itself.
func (m *Manager) RenewWithCSR(ctx context.Context, ev audit.Event, presented *x509.Certificate, principalID int64, csrPEM string) (*EnrollResult, error) {
	csr, err := pki.ParseCSR(csrPEM)
	if err != nil {
		return nil, errf(400, "%v", err)
	}
	serial := pki.SerialHex(presented.SerialNumber)
	var certID sql.NullInt64
	if err := m.st.R.QueryRowContext(ctx, "SELECT cert_id FROM cert_serials WHERE serial = ? AND revoked_at IS NULL AND purpose = 'mtls'", serial).Scan(&certID); err != nil || !certID.Valid {
		return nil, errf(403, "the presented certificate is unknown or revoked")
	}
	c, err := m.Get(ctx, fmt.Sprint(certID.Int64))
	if err != nil {
		return nil, err
	}
	if c.PrincipalID == nil || *c.PrincipalID != principalID || c.RevokedAt != nil {
		return nil, errf(403, "this certificate cannot be renewed by the caller")
	}
	if c.Serial != serial {
		return nil, errf(409, "a newer certificate already replaced this one (serial %s)", c.Serial)
	}
	p := c.Params
	p.Service = c.Service
	req, err := m.buildRequest(ctx, p)
	if err != nil {
		return nil, err
	}
	_, inter := m.issuer()
	leaf, err := m.sign(inter, csr.PublicKey, req)
	if err != nil {
		return nil, err
	}
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		if err := m.replaceLeaf(ctx, tx, c, leaf, m.chainFor(), nil, "clear", "", true); err != nil {
			return err
		}
		p.Enrolled = true
		pj, _ := json.Marshal(p)
		if _, err := tx.ExecContext(ctx, "UPDATE certificates SET params = ?, keep_key = 0, auto_renew = 0 WHERE id = ?", string(pj), c.ID); err != nil {
			return err
		}
		ev.Action, ev.Resource = "cert.renew", c.Resource()
		if c.Params.Host != "" {
			// Fleet hosts renew every few hours: the read chain (RFC-005 section 12, C19).
			ev.Class = audit.ClassRead
		}
		ev.Detail = merge(ev.Detail, map[string]any{"old_serial": serial, "serial": pki.SerialHex(leaf.SerialNumber), "via": "csr",
			"not_after": leaf.NotAfter.UTC().Format(time.RFC3339)})
		return m.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	return m.result(c.Name, leaf), nil
}
