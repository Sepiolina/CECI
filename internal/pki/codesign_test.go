package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func codesignCAs(t *testing.T) (root, mtls, cs *CA) {
	t.Helper()
	root, mtls = testCAs(t)
	cs, err := NewCodesignIntermediate(root, "Test Code Signing", 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return root, mtls, cs
}

func signerReq(ttl time.Duration) SignerRequest {
	return SignerRequest{Subject: ServiceURI("ci"), CommonName: "ci", TTL: ttl,
		Capabilities: &Capabilities{Subject: "ceci://svc/ci", Project: "plant2"}}
}

func pools(cas ...*CA) (*x509.CertPool, *x509.CertPool) {
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	for i, c := range cas {
		if i == 0 {
			roots.AddCert(c.Cert)
		} else {
			inters.AddCert(c.Cert)
		}
	}
	return roots, inters
}

// A signer certificate verifies for code signing only: Go's EKU nesting
// refuses it (and anything else the code-signing CA could sign) for TLS.
func TestCodesignEKUNesting(t *testing.T) {
	root, mtls, cs := codesignCAs(t)
	if !cs.Cert.IsCA || !cs.Cert.MaxPathLenZero || !IsArtifactSigner(cs.Cert) || !HasCodeSigningPolicy(cs.Cert) {
		t.Fatalf("code-signing CA: %+v", cs.Cert)
	}
	key, _ := GenerateKey(KeyECDSAP256)
	leaf, err := SignCodesign(cs, key.Public(), signerReq(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !IsArtifactSigner(leaf) || !HasCodeSigningPolicy(leaf) || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("signer: %+v", leaf)
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "ceci://svc/ci" {
		t.Fatalf("subject %v", leaf.URIs)
	}
	caps, ok, err := ParseCapabilities(leaf)
	if !ok || err != nil || caps.Project != "plant2" || caps.Subject != "ceci://svc/ci" {
		t.Fatalf("capabilities %+v %v %v", caps, ok, err)
	}
	roots, inters := pools(root, cs)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		t.Fatalf("code signing: %v", err)
	}
	for _, ku := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, KeyUsages: []x509.ExtKeyUsage{ku}}); err == nil {
			t.Fatalf("a signer certificate verified for %v", ku)
		}
	}
	// Even a TLS leaf mistakenly signed by the code-signing CA does not verify for TLS.
	tlsLeaf := signWith(t, cs, key, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if _, err := tlsLeaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("EKU nesting did not stop a clientAuth leaf under the code-signing CA")
	}
	// The mTLS intermediate cannot issue signer certificates.
	if _, err := SignCodesign(mtls, key.Public(), signerReq(time.Hour)); err == nil || !strings.Contains(err.Error(), "code-signing CA") {
		t.Fatalf("signed by the mTLS intermediate: %v", err)
	}
	// And the root does not vouch for signers through the mTLS intermediate.
	r2, i2 := pools(root, mtls)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: r2, Intermediates: i2,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err == nil {
		t.Fatal("verified without the code-signing CA")
	}
}

func signWith(t *testing.T, ca *CA, key crypto.Signer, eku []x509.ExtKeyUsage) *x509.Certificate {
	t.Helper()
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: randomSerial(), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: eku}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, key.Public(), ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestSignCodesignBounds(t *testing.T) {
	_, _, cs := codesignCAs(t)
	key, _ := GenerateKey(KeyECDSAP256)
	for _, tc := range []struct {
		ttl time.Duration
		ok  bool
	}{
		{CodesignMinTTL - time.Second, false}, {CodesignMinTTL, true}, {CodesignMaxTTL, true}, {CodesignMaxTTL + time.Second, false}, {0, false},
	} {
		_, err := SignCodesign(cs, key.Public(), signerReq(tc.ttl))
		if (err == nil) != tc.ok {
			t.Errorf("ttl %v: %v", tc.ttl, err)
		}
	}
	// The lifetime never outlives the CA.
	leaf, _ := SignCodesign(cs, key.Public(), signerReq(CodesignMaxTTL))
	if leaf.NotAfter.After(cs.Cert.NotAfter) {
		t.Error("signer outlives its CA")
	}
	if got := leaf.NotAfter.Sub(time.Now()); got > 12*time.Hour {
		t.Errorf("capped lifetime %v", got)
	}
	bad := signerReq(time.Hour)
	bad.Subject = nil
	if _, err := SignCodesign(cs, key.Public(), bad); err == nil {
		t.Error("no subject")
	}
	bad.Subject = ServiceURI("ci")
	bad.Subject.Scheme = "https"
	if _, err := SignCodesign(cs, key.Public(), bad); err == nil {
		t.Error("non-ceci subject")
	}
}

func TestCheckSignerKey(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	for _, tc := range []struct {
		pub crypto.PublicKey
		ok  bool
	}{{p256.Public(), true}, {p384.Public(), true}, {edPub, true}, {p521.Public(), false}, {rsaKey.Public(), false}} {
		if err := CheckSignerKey(tc.pub); (err == nil) != tc.ok {
			t.Errorf("%T: %v", tc.pub, err)
		}
	}
	_, _, cs := codesignCAs(t)
	if _, err := SignCodesign(cs, rsaKey.Public(), signerReq(time.Hour)); err == nil {
		t.Error("RSA signer key accepted")
	}
	if leaf, err := SignCodesign(cs, edPub, signerReq(time.Hour)); err != nil || leaf.PublicKeyAlgorithm != x509.Ed25519 {
		t.Errorf("ed25519 signer: %v", err)
	}
}
