package pki

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testCA(t *testing.T) (*CA, *CA) {
	t.Helper()
	root, err := NewRoot("Test Root", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	inter, err := NewIntermediate(root, "Test Intermediate", 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return root, inter
}

func TestIssueAndVerify(t *testing.T) {
	root, inter := testCA(t)
	key, _ := GenerateKey(KeyECDSAP256)
	dns, ips, err := SplitSANs([]string{"api.local", "127.0.0.1", "*.svc.local"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := Sign(inter, key.Public(), Request{DNS: dns, IPs: ips, URIs: []*url.URL{ServiceURI("billing")}, Profile: ProfileServerClient, TTL: 48 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if !leaf.NotAfter.Equal(inter.Cert.NotAfter) {
		t.Errorf("leaf lifetime should be clamped to the intermediate")
	}
	if ServiceFromCert(leaf) != "billing" {
		t.Errorf("service uri: %v", leaf.URIs)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root.Cert)
	inters := x509.NewCertPool()
	inters.AddCert(inter.Cert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: "api.local",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	if ProfileOf(leaf) != ProfileServerClient || ProfileOf(inter.Cert) != ProfileIntermediate || ProfileOf(root.Cert) != ProfileRoot {
		t.Error("ProfileOf")
	}
	if _, err := Sign(inter, key.Public(), Request{Profile: ProfileServer, TTL: time.Hour}); err == nil {
		t.Error("server cert without names should fail")
	}
	if _, _, err := SplitSANs([]string{"bad name"}); err == nil {
		t.Error("invalid SAN accepted")
	}
}

func TestParseBundle(t *testing.T) {
	root, inter := testCA(t)
	key, _ := GenerateKey(KeyRSA2048)
	leaf, err := Sign(inter, key.Public(), Request{DNS: []string{"x.local"}, Profile: ProfileServer, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := EncodeKey(key)
	// Mixed order: root, key, leaf, intermediate.
	pemData := append(append(append(EncodeCerts(root.Cert), kp...), EncodeCerts(leaf)...), EncodeCerts(inter.Cert)...)
	b, err := ParseBundle(pemData, "")
	if err != nil {
		t.Fatal(err)
	}
	if b.Leaf.SerialNumber.Cmp(leaf.SerialNumber) != 0 || len(b.Chain) != 2 || b.Chain[0].Subject.CommonName != "Test Intermediate" {
		t.Fatalf("bad bundle order: %+v", b.Chain)
	}
	if msg := VerifyChain(b.Leaf, b.Chain, nil); msg != "" {
		t.Errorf("chain: %s", msg)
	}
	if msg := VerifyChain(b.Leaf, nil, nil); !strings.Contains(msg, "not trusted") {
		t.Errorf("expected untrusted, got %q", msg)
	}

	p12, err := PKCS12(key, leaf, []*x509.Certificate{inter.Cert, root.Cert}, "pw")
	if err != nil {
		t.Fatal(err)
	}
	b2, err := ParseBundle(p12, "pw")
	if err != nil || b2.Key == nil || len(b2.Chain) != 2 {
		t.Fatalf("p12: %v %+v", err, b2)
	}
	if _, err := ParseBundle(p12, "nope"); err == nil || !strings.Contains(err.Error(), "password") {
		t.Errorf("wrong password: %v", err)
	}

	other, _ := GenerateKey(KeyECDSAP256)
	op, _ := EncodeKey(other)
	if _, err := ParseBundle(append(EncodeCerts(leaf), op...), ""); err == nil {
		t.Error("mismatched key accepted")
	}
	// Certificate only (tracking).
	b3, err := ParseBundle(EncodeCerts(leaf), "")
	if err != nil || b3.Key != nil {
		t.Fatal(err)
	}
}

func TestCSRAndCRL(t *testing.T) {
	_, inter := testCA(t)
	key, _ := GenerateKey(KeyECDSAP256)
	csrPEM, err := NewCSR(key, "billing")
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSR(string(csrPEM))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := Sign(inter, csr.PublicKey, Request{CommonName: "billing", Profile: ProfileClient, TTL: time.Hour})
	if err != nil || !KeyMatches(leaf, key) {
		t.Fatal("csr signing", err)
	}
	crl, err := CRL(inter, 1, []Revoked{{Serial: SerialHex(leaf.SerialNumber), RevokedAt: time.Now()}}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(crl), "X509 CRL") {
		t.Error("crl pem")
	}
}

func TestProfileOfSelfSignedHost(t *testing.T) {
	key, err := GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "www.example.com"},
		DNSNames:              []string{"www.example.com"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	if p := ProfileOf(c); p != ProfileServer {
		t.Fatalf("profile = %q, want server", p)
	}
	tmpl.DNSNames = nil
	der, _ = x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	c, _ = x509.ParseCertificate(der)
	if p := ProfileOf(c); p != ProfileRoot {
		t.Fatalf("profile = %q, want root", p)
	}
}
