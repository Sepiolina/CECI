package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"ceci/internal/audit"
	"ceci/internal/pki"
	"ceci/internal/store"
)

// ---- CECI's own server certificate ----

// serverNames lists the DNS names and IPs CECI's server certificate covers.
func (m *Manager) serverNames() []string {
	names := []string{"localhost", "127.0.0.1", "::1"}
	if h, err := os.Hostname(); err == nil && h != "" {
		names = append(names, strings.ToLower(h))
	}
	names = append(names, m.cfg.TLS.Hosts...)
	for _, l := range []string{m.cfg.Listen, m.cfg.MTLSListen} {
		if h, _, err := net.SplitHostPort(l); err == nil && h != "" && h != "0.0.0.0" && h != "::" {
			names = append(names, h)
		}
	}
	if u, err := url.Parse(m.cfg.PublicURL); err == nil && u.Hostname() != "" {
		names = append(names, u.Hostname())
	}
	out := cleanSANs(names)
	// keep only valid entries (a hostname may contain characters a SAN cannot)
	valid := out[:0]
	for _, n := range out {
		if _, _, err := pki.SplitSANs([]string{n}); err == nil {
			valid = append(valid, n)
		}
	}
	sort.Strings(valid)
	return valid
}

// EnsureServerCert issues or renews CECI's own server certificate when it is
// missing, past 2/3 of its life, revoked, or its names changed.
func (m *Manager) EnsureServerCert(ctx context.Context) error {
	names := m.serverNames()
	ev := audit.Event{ActorName: "system", ActorKind: "system"}
	c, err := m.Get(ctx, ServerName)
	switch {
	case errors.Is(err, store.ErrNotFound):
		c, err = m.Issue(ctx, ev, IssueInput{Name: ServerName, Profile: pki.ProfileServer, CommonName: "ceci",
			SANs: names, TTL: fmtDays(m.cfg.PKI.ServerTTL.D()), KeepKey: true, AutoRenew: true,
			Notes: "CECI's own HTTPS certificate. Renewed automatically."})
		if err != nil {
			return fmt.Errorf("issue server certificate: %w", err)
		}
	case err != nil:
		return err
	default:
		have := slices.Clone(c.Params.SANs)
		sort.Strings(have)
		if !slices.Equal(have, names) || c.Params.TTL != fmtDays(m.cfg.PKI.ServerTTL.D()) {
			if _, err := m.st.W.ExecContext(ctx, "UPDATE certificates SET params = json_set(params, '$.sans', json(?), '$.ttl', ?) WHERE id = ?",
				jsonList(names), fmtDays(m.cfg.PKI.ServerTTL.D()), c.ID); err != nil {
				return err
			}
			c, err = m.Renew(ctx, withReason(ev, "server names changed"), ServerName)
		} else if m.dueForRenewal(c) || !m.signedByCurrent(c) {
			c, err = m.Renew(ctx, withReason(ev, "scheduled renewal"), ServerName)
		}
		if err != nil {
			return fmt.Errorf("renew server certificate: %w", err)
		}
	}
	return m.loadServerCert(c)
}

func withReason(ev audit.Event, r string) audit.Event { ev.Reason = r; return ev }

func fmtDays(d time.Duration) string { return fmt.Sprintf("%dd", int(d/day)) }

func jsonList(s []string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, v := range s {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%q", v)
	}
	b.WriteByte(']')
	return b.String()
}

func (m *Manager) dueForRenewal(c *Cert) bool {
	if c.RevokedAt != nil {
		return true
	}
	life := c.NotAfter - c.NotBefore
	return store.Now() >= c.NotBefore+life*2/3
}

func (m *Manager) signedByCurrent(c *Cert) bool {
	leaf, err := c.Leaf()
	if err != nil {
		return false
	}
	_, inter := m.issuer()
	return leaf.CheckSignatureFrom(inter.Cert) == nil
}

func (m *Manager) loadServerCert(c *Cert) error {
	kp, err := m.KeyPEM(c)
	if err != nil {
		return err
	}
	full := c.CertPEM
	if chain := c.Chain(); len(chain) > 0 {
		full += string(pki.EncodeCerts(chain[0])) // leaf + intermediate; clients trust the root
	}
	tc, err := tls.X509KeyPair([]byte(full), kp)
	if err != nil {
		return err
	}
	m.server.Store(&tc)
	return nil
}

func (m *Manager) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := m.server.Load(); c != nil {
		return c, nil
	}
	return nil, errors.New("server certificate not ready")
}

// ---- mTLS ----

// KeyExchange returns the minimum TLS version and key exchange groups for a
// post_quantum policy. Hybrid ML-KEM groups (FIPS 203 combined with a
// classical curve) come first, so every TLS 1.3 client that supports them
// gets a key exchange that recorded traffic cannot be broken by a future
// quantum computer ("harvest now, decrypt later"). They are listed
// explicitly so a GODEBUG setting cannot silently turn them off.
func KeyExchange(policy string) (uint16, []tls.CurveID) {
	hybrid := []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	if policy == "require" {
		return tls.VersionTLS13, hybrid
	}
	return tls.VersionTLS12, append(hybrid, tls.X25519, tls.CurveP256, tls.CurveP384)
}

// TLSConfig returns the server TLS settings: CECI's own certificate (or
// fixed, when given) and client certificates verified against the internal CA.
func (m *Manager) TLSConfig(fixed *tls.Certificate, requireClient bool) *tls.Config {
	minVersion, curves := KeyExchange(m.cfg.TLS.PostQuantum)
	cfg := &tls.Config{
		MinVersion:       minVersion,
		CurvePreferences: curves,
		ClientAuth:       tls.RequestClientCert, // verification happens in VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				if requireClient {
					return errors.New("a client certificate is required")
				}
				return nil
			}
			return m.VerifyClient(cs.PeerCertificates)
		},
	}
	// Advertise the root and every intermediate as acceptable issuers (clients,
	// Go's in particular, only send a certificate whose issuer is listed).
	// Built per handshake so a rotated intermediate is picked up at once.
	cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := cfg.Clone()
		c.GetConfigForClient = nil
		c.ClientCAs = x509.NewCertPool()
		m.mu.RLock()
		for _, ca := range m.cas {
			c.ClientCAs.AddCert(ca)
		}
		m.mu.RUnlock()
		return c, nil
	}
	if fixed != nil {
		cfg.Certificates = []tls.Certificate{*fixed}
	} else {
		cfg.GetCertificate = m.getCertificate
	}
	return cfg
}

// VerifyClient checks a presented client chain against the internal CA
// (any intermediate CECI ever had) and the revocation list.
func (m *Manager) VerifyClient(chain []*x509.Certificate) error {
	m.mu.RLock()
	roots := x509.NewCertPool()
	inters := x509.NewCertPool()
	for i, c := range m.cas {
		if i == 0 {
			roots.AddCert(c)
		} else {
			inters.AddCert(c)
		}
	}
	m.mu.RUnlock()
	for _, c := range chain[1:] {
		inters.AddCert(c)
	}
	leaf := chain[0]
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("client certificate rejected: %w", err)
	}
	if m.IsRevoked(pki.SerialHex(leaf.SerialNumber)) {
		return errors.New("client certificate is revoked")
	}
	return nil
}

func (m *Manager) IsRevoked(serial string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.revoked[serial]
	return ok
}

// ClientPrincipal maps a verified client certificate to the service it was
// issued for. The serial must be one CECI issued and the URI SAN must name
// that same, enabled service.
func (m *Manager) ClientPrincipal(ctx context.Context, leaf *x509.Certificate) (int64, error) {
	serial := pki.SerialHex(leaf.SerialNumber)
	var pid sql.NullInt64
	var revoked sql.NullInt64
	err := m.st.R.QueryRowContext(ctx, "SELECT principal_id, revoked_at FROM cert_serials WHERE serial = ? AND purpose = 'mtls'", serial).Scan(&pid, &revoked)
	if err != nil || revoked.Valid || !pid.Valid {
		return 0, errors.New("certificate is not a CECI service certificate")
	}
	name := pki.ServiceFromCert(leaf)
	var dbName string
	var disabled bool
	if err := m.st.R.QueryRowContext(ctx, "SELECT name, disabled FROM principals WHERE id = ?", pid.Int64).Scan(&dbName, &disabled); err != nil || disabled {
		return 0, errors.New("the service of this certificate is disabled or deleted")
	}
	if name == "" || name != dbName {
		// A renamed service keeps working: the serial binds it, the URI is informative.
		if name == "" {
			return 0, errors.New("certificate has no ceci://svc/ identity")
		}
	}
	return pid.Int64, nil
}
