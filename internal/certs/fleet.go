package certs

import (
	"context"
	"crypto"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"ceci/internal/pki"
	"ceci/internal/store"
)

// Fleet hosts (RFC-005 section 9): the certificate primitives that
// internal/fleet uses inside its own transactions.

// HostCertName is the certificate row of fleet host id.
func HostCertName(id int64) string { return fmt.Sprintf("host-%d", id) }

// LookupProfile returns a certificate profile by name.
func (m *Manager) LookupProfile(name string) (Profile, bool) {
	p, ok := m.profile(name)
	if !ok {
		return Profile{}, false
	}
	return *p, true
}

// HostIssue describes the certificate of a fleet host.
type HostIssue struct {
	HostID      int64
	Project     string
	Env         string
	PrincipalID int64
	Service     string
	Profile     string
	CreatedBy   string
}

// IssueHostTx signs pub as fleet host in.HostID, inside tx. The certificate
// is named host-<id>, carries ceci://svc/<service> and ceci://host/<id>,
// and replaces the host's previous certificate, whose serials are revoked
// (a reinstalled machine). It returns the result and the certificate id.
func (m *Manager) IssueHostTx(ctx context.Context, tx *store.Tx, pub crypto.PublicKey, in HostIssue) (*EnrollResult, int64, error) {
	p := Params{Profile: in.Profile, Service: in.Service, Enrolled: true, Host: pki.HostURI(in.HostID).String(),
		HostProject: in.Project, HostEnv: in.Env}
	req, err := m.buildRequest(ctx, p)
	if err != nil {
		return nil, 0, err
	}
	_, inter := m.issuer()
	leaf, err := m.sign(inter, pub, req)
	if err != nil {
		return nil, 0, err
	}
	name := HostCertName(in.HostID)
	pid := in.PrincipalID
	existing, err := m.get(ctx, tx, name)
	switch {
	case err == nil:
		if existing.Source != "issued" || existing.PrincipalID == nil || *existing.PrincipalID != pid {
			return nil, 0, errf(409, "a different certificate is already named %q", name)
		}
		if err := m.revokeSerialsTx(ctx, tx, []int64{existing.ID}, map[int64]string{existing.ID: pki.ServiceURI(in.Service).String()},
			"superseded", store.Now()); err != nil {
			return nil, 0, err
		}
		if err := m.replaceLeaf(ctx, tx, existing, leaf, m.chainFor(), nil, "clear", "", true); err != nil {
			return nil, 0, err
		}
		pj, _ := json.Marshal(p)
		if _, err := tx.ExecContext(ctx, "UPDATE certificates SET params = ?, profile = ?, keep_key = 0, auto_renew = 0 WHERE id = ?",
			string(pj), req.Profile, existing.ID); err != nil {
			return nil, 0, err
		}
		return m.result(name, leaf), existing.ID, nil
	case errors.Is(err, store.ErrNotFound):
		id, err := m.insert(ctx, tx, record{Name: name, Source: "issued", Profile: req.Profile, PrincipalID: &pid, Leaf: leaf,
			Chain: m.chainFor(), Params: p, CreatedBy: in.CreatedBy, TrackSerial: true,
			Notes: "Fleet host identity. Renewed by the host with `ceci agent`."})
		if err != nil {
			return nil, 0, err
		}
		return m.result(name, leaf), id, nil
	default:
		return nil, 0, err
	}
}

// RevokeHostsTx revokes fleet hosts inside tx: each host is marked
// (host.revoked), then their certificates are revoked (cert.revoked per
// serial, one crl.updated per CRL). It returns how many hosts changed.
func (m *Manager) RevokeHostsTx(ctx context.Context, tx *store.Tx, hostIDs []int64, reason string) (int, error) {
	now := store.Now()
	var certIDs []int64
	n := 0
	for _, id := range hostIDs {
		var cert sql.NullInt64
		err := tx.QueryRowContext(ctx, "SELECT cert_id FROM hosts WHERE id = ? AND revoked_at IS NULL", id).Scan(&cert)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if err := m.markHostsTx(ctx, tx, "id", id, reason, now); err != nil {
			return 0, err
		}
		n++
		if cert.Valid {
			certIDs = append(certIDs, cert.Int64)
		}
	}
	var cs []*Cert
	for _, id := range certIDs {
		c, err := m.get(ctx, tx, fmt.Sprint(id))
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if c.RevokedAt == nil {
			cs = append(cs, c)
		}
	}
	if err := m.revokeManyTx(ctx, tx, cs, reason); err != nil {
		return 0, err
	}
	return n, nil
}
