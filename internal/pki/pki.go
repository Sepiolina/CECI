// Package pki holds CECI's X.509 primitives: key generation, the internal CA,
// issuing and CSR signing, parsing imported bundles, PKCS#12 and CRLs.
// It does no storage; see internal/certs for that.
package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// Key types offered when CECI generates a key.
const (
	KeyECDSAP256 = "ecdsa-p256"
	KeyECDSAP384 = "ecdsa-p384"
	KeyRSA2048   = "rsa-2048"
	KeyRSA4096   = "rsa-4096"
)

// Profiles decide the key usages of an issued certificate.
const (
	ProfileServer       = "server"
	ProfileClient       = "client"
	ProfileServerClient = "server+client"
	ProfileRoot         = "root"
	ProfileIntermediate = "intermediate"
)

func ValidProfile(p string) bool {
	return p == ProfileServer || p == ProfileClient || p == ProfileServerClient
}

func ValidKeyType(k string) bool {
	switch k {
	case KeyECDSAP256, KeyECDSAP384, KeyRSA2048, KeyRSA4096:
		return true
	}
	return false
}

// GenerateKey creates a private key of the given type.
func GenerateKey(kt string) (crypto.Signer, error) {
	switch kt {
	case "", KeyECDSAP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case KeyECDSAP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case KeyRSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case KeyRSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	}
	return nil, fmt.Errorf("unknown key type %q", kt)
}

// KeyType describes a public key, e.g. "ecdsa-p256" or "rsa-2048".
func KeyType(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return "ecdsa-" + strings.ToLower(strings.ReplaceAll(k.Curve.Params().Name, "-", ""))
	case *rsa.PublicKey:
		return fmt.Sprintf("rsa-%d", k.N.BitLen())
	case ed25519.PublicKey:
		return "ed25519"
	}
	return "unknown"
}

// EncodeKey returns the key as a PKCS#8 PEM block.
func EncodeKey(k crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseKey reads a PEM private key (PKCS#8, PKCS#1 or SEC1).
func ParseKey(b []byte) (crypto.Signer, error) {
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return nil, errors.New("no private key found")
		}
		if k, err := parseKeyBlock(blk); k != nil || err != nil {
			return k, err
		}
	}
}

func parseKeyBlock(blk *pem.Block) (crypto.Signer, error) {
	switch blk.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("private key: %w", err)
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, errors.New("unsupported private key type")
		}
		return s, nil
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(blk.Bytes)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(blk.Bytes)
	case "ENCRYPTED PRIVATE KEY":
		return nil, errors.New("the private key is password protected; decrypt it first (openssl pkey -in key.pem -out plain.pem) or upload a .p12/.pfx with its password")
	}
	return nil, nil
}

// EncodeCerts returns certificates as concatenated PEM blocks.
func EncodeCerts(certs ...*x509.Certificate) []byte {
	var b bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return b.Bytes()
}

// ParseCerts reads every CERTIFICATE block in b.
func ParseCerts(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// ParseCert reads the first certificate in a PEM string.
func ParseCert(pemText string) (*x509.Certificate, error) {
	cs, err := ParseCerts([]byte(pemText))
	if err != nil {
		return nil, err
	}
	if len(cs) == 0 {
		return nil, errors.New("no certificate found")
	}
	return cs[0], nil
}

func Fingerprint(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return hex.EncodeToString(s[:])
}

// FormatFingerprint prints "sha256:AB:CD:…" style fingerprints used by `ceci enroll`.
func FormatFingerprint(fp string) string { return "sha256:" + fp }

func SerialHex(n *big.Int) string { return strings.ToLower(n.Text(16)) }

func randomSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n.Add(n, big.NewInt(1))
}

// CA is an issuing certificate with its key.
type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

func subjectKeyID(pub crypto.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	s := sha256.Sum256(der)
	return s[:20]
}

// NewRoot creates a self-signed root CA (path length 1).
func NewRoot(cn string, ttl time.Duration) (*CA, error) {
	key, err := GenerateKey(KeyECDSAP384)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: randomSerial(), Subject: pkix.Name{CommonName: cn, Organization: []string{"CECI"}},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: 1,
		SubjectKeyId: subjectKeyID(key.Public()),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(der)
	return &CA{Cert: c, Key: key}, err
}

// NewIntermediate creates an intermediate CA signed by root (path length 0).
func NewIntermediate(root *CA, cn string, ttl time.Duration) (*CA, error) {
	key, err := GenerateKey(KeyECDSAP256)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	notAfter := now.Add(ttl)
	if notAfter.After(root.Cert.NotAfter) {
		notAfter = root.Cert.NotAfter
	}
	tpl := &x509.Certificate{
		SerialNumber: randomSerial(), Subject: pkix.Name{CommonName: cn, Organization: []string{"CECI"}},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: 0, MaxPathLenZero: true,
		SubjectKeyId: subjectKeyID(key.Public()),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, root.Cert, key.Public(), root.Key)
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(der)
	return &CA{Cert: c, Key: key}, err
}

// Request describes a leaf certificate to issue.
type Request struct {
	CommonName string
	DNS        []string
	IPs        []net.IP
	URIs       []*url.URL
	Profile    string
	TTL        time.Duration
	// CRLDistributionPoints are put in the leaf's CRL Distribution Points
	// extension (RFC 5280 4.2.1.13), e.g. public_url + /pki/crl/<kid>.pem.
	CRLDistributionPoints []string
	// Capabilities, when set, adds the non-critical id-ceci-ce-capabilities
	// extension (RFC-005 section 6.1).
	Capabilities *Capabilities
	// ShortLived asserts the id-ceci-cp-shortLived-v1 certificate policy.
	ShortLived bool
}

// IssuerKID names a CA in URLs and trust events: the first 16 hex digits of
// the SHA-256 fingerprint of its certificate.
func IssuerKID(ca *x509.Certificate) string { return Fingerprint(ca)[:16] }

// ServiceURI is the identity CECI puts in a service's client certificate.
func ServiceURI(name string) *url.URL { return &url.URL{Scheme: "ceci", Host: "svc", Path: "/" + name} }

// HostURI is the identity of a fleet host: ceci://host/<id> (RFC-005 section 9.1).
func HostURI(id int64) *url.URL {
	return &url.URL{Scheme: "ceci", Host: "host", Path: "/" + strconv.FormatInt(id, 10)}
}

// HostFromCert returns the host id in a ceci://host/<id> URI SAN, or 0.
func HostFromCert(c *x509.Certificate) int64 {
	for _, u := range c.URIs {
		if u.Scheme == "ceci" && u.Host == "host" {
			if id, err := strconv.ParseInt(strings.TrimPrefix(u.Path, "/"), 10, 64); err == nil && id > 0 {
				return id
			}
		}
	}
	return 0
}

// ServiceFromCert returns the service name in a ceci://svc/<name> URI SAN, if any.
func ServiceFromCert(c *x509.Certificate) string {
	for _, u := range c.URIs {
		if u.Scheme == "ceci" && u.Host == "svc" {
			return strings.TrimPrefix(u.Path, "/")
		}
	}
	return ""
}

// SplitSANs sorts free-form SAN entries into DNS names and IP addresses.
func SplitSANs(sans []string) (dns []string, ips []net.IP, err error) {
	for _, s := range sans {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			ips = append(ips, ip)
			continue
		}
		if !validDNS(s) {
			return nil, nil, fmt.Errorf("invalid DNS name or IP %q", s)
		}
		dns = append(dns, strings.ToLower(s))
	}
	return dns, ips, nil
}

func validDNS(s string) bool {
	if len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for i, l := range labels {
		if l == "*" && i == 0 && len(labels) > 1 {
			continue
		}
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// Sign issues a leaf certificate for pub, signed by ca.
func Sign(ca *CA, pub crypto.PublicKey, req Request) (*x509.Certificate, error) {
	if !ValidProfile(req.Profile) {
		return nil, fmt.Errorf("unknown profile %q (server, client or server+client)", req.Profile)
	}
	if req.TTL <= 0 {
		return nil, errors.New("ttl must be positive")
	}
	if req.Profile != ProfileClient && len(req.DNS) == 0 && len(req.IPs) == 0 {
		return nil, errors.New("a server certificate needs at least one DNS name or IP address")
	}
	now := time.Now()
	notAfter := now.Add(req.TTL)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	ku := x509.KeyUsageDigitalSignature
	if _, isRSA := pub.(*rsa.PublicKey); isRSA {
		ku |= x509.KeyUsageKeyEncipherment
	}
	var eku []x509.ExtKeyUsage
	switch req.Profile {
	case ProfileServer:
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case ProfileClient:
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	default:
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	cn := req.CommonName
	if cn == "" && len(req.DNS) > 0 {
		cn = req.DNS[0]
	}
	tpl := &x509.Certificate{
		SerialNumber: randomSerial(), Subject: pkix.Name{CommonName: cn},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: notAfter,
		KeyUsage: ku, ExtKeyUsage: eku, BasicConstraintsValid: true,
		DNSNames: req.DNS, IPAddresses: req.IPs, URIs: req.URIs,
		SubjectKeyId: subjectKeyID(pub), CRLDistributionPoints: req.CRLDistributionPoints,
	}
	if req.Capabilities != nil {
		ext, err := req.Capabilities.Extension()
		if err != nil {
			return nil, err
		}
		tpl.ExtraExtensions = append(tpl.ExtraExtensions, ext)
	}
	if req.ShortLived {
		tpl.Policies = []x509.OID{policyOID(OIDPolicyShortLivedV1)}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// ParseCSR reads and checks the signature of a PEM certificate request.
func ParseCSR(pemText string) (*x509.CertificateRequest, error) {
	blk, _ := pem.Decode([]byte(pemText))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" && blk.Type != "NEW CERTIFICATE REQUEST" {
		return nil, errors.New("csr must be a PEM CERTIFICATE REQUEST")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("csr signature: %w", err)
	}
	return csr, nil
}

// NewCSR creates a certificate request for key (used by `ceci enroll`).
func NewCSR(key crypto.Signer, cn string) ([]byte, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// KeyMatches reports whether key is the private key for cert.
func KeyMatches(c *x509.Certificate, key crypto.Signer) bool {
	type eq interface{ Equal(crypto.PublicKey) bool }
	p, ok := key.Public().(eq)
	return ok && p.Equal(c.PublicKey)
}

// Info is the stored, displayable description of a certificate.
type Info struct {
	Subject     string   `json:"subject"`
	CommonName  string   `json:"common_name"`
	Issuer      string   `json:"issuer"`
	Serial      string   `json:"serial"`
	Fingerprint string   `json:"fingerprint"`
	KeyType     string   `json:"key_type"`
	NotBefore   int64    `json:"not_before"`
	NotAfter    int64    `json:"not_after"`
	DNS         []string `json:"dns"`
	IPs         []string `json:"ips"`
	URIs        []string `json:"uris"`
	Emails      []string `json:"emails"`
	Usages      []string `json:"usages"`
	IsCA        bool     `json:"is_ca"`
	SelfSigned  bool     `json:"self_signed"`
	// ShortLived: the certificate asserts id-ceci-cp-shortLived-v1.
	ShortLived bool `json:"short_lived,omitempty"`
	// Capabilities: the id-ceci-ce-capabilities extension, when present.
	Capabilities *Capabilities `json:"capabilities,omitempty"`
}

func Describe(c *x509.Certificate) Info {
	in := Info{
		Subject: c.Subject.String(), CommonName: c.Subject.CommonName, Issuer: c.Issuer.String(),
		Serial: SerialHex(c.SerialNumber), Fingerprint: Fingerprint(c), KeyType: KeyType(c.PublicKey),
		NotBefore: c.NotBefore.UnixMilli(), NotAfter: c.NotAfter.UnixMilli(),
		DNS: nonNil(c.DNSNames), IPs: []string{}, URIs: []string{}, Emails: nonNil(c.EmailAddresses), Usages: []string{},
		IsCA: c.IsCA, SelfSigned: bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil,
		ShortLived: IsShortLived(c),
	}
	if caps, ok, err := ParseCapabilities(c); ok && err == nil {
		in.Capabilities = caps
	}
	for _, ip := range c.IPAddresses {
		in.IPs = append(in.IPs, ip.String())
	}
	for _, u := range c.URIs {
		in.URIs = append(in.URIs, u.String())
	}
	for _, u := range c.ExtKeyUsage {
		switch u {
		case x509.ExtKeyUsageServerAuth:
			in.Usages = append(in.Usages, "server")
		case x509.ExtKeyUsageClientAuth:
			in.Usages = append(in.Usages, "client")
		case x509.ExtKeyUsageCodeSigning:
			in.Usages = append(in.Usages, "code signing")
		case x509.ExtKeyUsageEmailProtection:
			in.Usages = append(in.Usages, "email")
		}
	}
	if c.IsCA {
		in.Usages = append(in.Usages, "ca")
	}
	return in
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ProfileOf guesses the profile of an existing certificate from its usages.
func ProfileOf(c *x509.Certificate) string {
	selfSigned := bytes.Equal(c.RawIssuer, c.RawSubject)
	// `openssl req -x509` marks its output CA:TRUE by default; a self-signed
	// certificate that names hosts is a server certificate, not a root.
	hostCert := selfSigned && (len(c.DNSNames) > 0 || len(c.IPAddresses) > 0)
	if c.IsCA && !hostCert {
		if selfSigned {
			return ProfileRoot
		}
		return ProfileIntermediate
	}
	srv, cli := false, false
	for _, u := range c.ExtKeyUsage {
		srv = srv || u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny
		cli = cli || u == x509.ExtKeyUsageClientAuth || u == x509.ExtKeyUsageAny
	}
	switch {
	case srv && cli:
		return ProfileServerClient
	case cli:
		return ProfileClient
	case srv || len(c.ExtKeyUsage) == 0:
		return ProfileServer
	}
	return ""
}

// Bundle is the result of parsing an uploaded certificate file.
type Bundle struct {
	Leaf  *x509.Certificate
	Chain []*x509.Certificate // issuer first, root (if present) last
	Key   crypto.Signer       // nil when no key was uploaded
}

// ParseBundle reads a PEM file (certificates and an optional key, in any
// order) or a PKCS#12/PFX file.
func ParseBundle(data []byte, password string) (*Bundle, error) {
	var certs []*x509.Certificate
	var key crypto.Signer
	if bytes.Contains(data, []byte("-----BEGIN")) {
		rest := data
		for {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if blk.Type == "CERTIFICATE" {
				c, err := x509.ParseCertificate(blk.Bytes)
				if err != nil {
					return nil, fmt.Errorf("certificate: %w", err)
				}
				certs = append(certs, c)
				continue
			}
			k, err := parseKeyBlock(blk)
			if err != nil {
				return nil, err
			}
			if k != nil {
				if key != nil {
					return nil, errors.New("more than one private key in the file")
				}
				key = k
			}
		}
	} else {
		k, leaf, chain, err := pkcs12.DecodeChain(data, password)
		if err != nil {
			if errors.Is(err, pkcs12.ErrIncorrectPassword) {
				return nil, errors.New("wrong password for the PKCS#12 file")
			}
			return nil, fmt.Errorf("not a PEM or PKCS#12 file: %w", err)
		}
		if s, ok := k.(crypto.Signer); ok && k != nil {
			key = s
		}
		certs = append([]*x509.Certificate{leaf}, chain...)
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate found")
	}
	b := &Bundle{Key: key}
	// Leaf: the certificate matching the key, else the first non-CA, else the first.
	idx := -1
	if key != nil {
		for i, c := range certs {
			if KeyMatches(c, key) {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, errors.New("the private key does not match any certificate in the file")
		}
	} else {
		for i, c := range certs {
			if !c.IsCA {
				idx = i
				break
			}
		}
		if idx < 0 {
			idx = 0
		}
	}
	b.Leaf = certs[idx]
	rest := append(append([]*x509.Certificate{}, certs[:idx]...), certs[idx+1:]...)
	b.Chain = orderChain(b.Leaf, rest)
	return b, nil
}

// orderChain sorts certs so each one issued the previous, starting from leaf.
// Certificates that are not part of the path are dropped.
func orderChain(leaf *x509.Certificate, certs []*x509.Certificate) []*x509.Certificate {
	var out []*x509.Certificate
	cur := leaf
	used := make([]bool, len(certs))
	for {
		if bytes.Equal(cur.RawIssuer, cur.RawSubject) {
			return out
		}
		found := false
		for i, c := range certs {
			if !used[i] && bytes.Equal(c.RawSubject, cur.RawIssuer) && cur.CheckSignatureFrom(c) == nil {
				used[i], found, cur = true, true, c
				out = append(out, c)
				break
			}
		}
		if !found {
			return out
		}
	}
}

// VerifyChain checks that leaf chains to a trusted root, using the system
// roots plus extra (e.g. the internal CA). It returns "" when valid.
func VerifyChain(leaf *x509.Certificate, chain []*x509.Certificate, extra []*x509.Certificate) string {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	inter := x509.NewCertPool()
	for _, c := range chain {
		if bytes.Equal(c.RawIssuer, c.RawSubject) {
			roots.AddCert(c) // a root supplied by the user is trusted for this check
		} else {
			inter.AddCert(c)
		}
	}
	for _, c := range extra {
		roots.AddCert(c)
	}
	if bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		if leaf.CheckSignatureFrom(leaf) == nil {
			return "self-signed"
		}
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime: leaf.NotBefore.Add(time.Second)})
	if err != nil {
		var ua x509.UnknownAuthorityError
		if errors.As(err, &ua) {
			return "issuer not trusted (missing intermediate or unknown CA)"
		}
		return err.Error()
	}
	return ""
}

// PKCS12 encodes key, leaf and chain with the given password.
func PKCS12(key crypto.Signer, leaf *x509.Certificate, chain []*x509.Certificate, password string) ([]byte, error) {
	return pkcs12.Modern2023.Encode(key, leaf, chain, password)
}

// Revoked is a CRL entry.
type Revoked struct {
	Serial    string
	RevokedAt time.Time
}

// CRL builds a PEM certificate revocation list signed by ca.
func CRL(ca *CA, number int64, entries []Revoked, validity time.Duration) ([]byte, error) {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Serial < entries[j].Serial })
	tpl := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: time.Now().Add(-time.Minute),
		NextUpdate: time.Now().Add(validity)}
	for _, e := range entries {
		n, ok := new(big.Int).SetString(e.Serial, 16)
		if !ok {
			continue
		}
		tpl.RevokedCertificateEntries = append(tpl.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: n, RevocationTime: e.RevokedAt})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tpl, ca.Cert, ca.Key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), nil
}
