package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func testCaps() *Capabilities {
	return &Capabilities{Subject: "ceci://svc/gigi", Project: "plant2", Environment: "prod",
		Roles:        []string{"service", "service"},
		Scopes:       []string{"proj/plant2/env/prod/**:write", "proj/plant2/env/prod/**:read", "feature/gigi/**:use"},
		Entitlements: []string{"feature:gigi:runtime"},
		License: &LicenseClaim{ID: "LIC-1", State: "grace", NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
			GraceUntil: time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)}}
}

func testCAs(t *testing.T) (*CA, *CA) {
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

func signCaps(t *testing.T, inter *CA, caps *Capabilities, short bool) *x509.Certificate {
	t.Helper()
	key, _ := GenerateKey(KeyECDSAP256)
	leaf, err := Sign(inter, key.Public(), Request{CommonName: "gigi", URIs: nil, Profile: ProfileClient, TTL: 8 * time.Hour,
		Capabilities: caps, ShortLived: short})
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestCapabilitiesRoundTrip(t *testing.T) {
	root, inter := testCAs(t)
	leaf := signCaps(t, inter, testCaps(), true)
	var ext *pkix.Extension
	for i := range leaf.Extensions {
		if leaf.Extensions[i].Id.Equal(OIDExtCapabilities) {
			ext = &leaf.Extensions[i]
		}
	}
	if ext == nil || ext.Critical {
		t.Fatalf("extension missing or critical: %+v", ext)
	}
	got, ok, err := ParseCapabilities(leaf)
	if err != nil || !ok {
		t.Fatalf("parse: %v %v", ok, err)
	}
	want := &Capabilities{Subject: "ceci://svc/gigi", Project: "plant2", Environment: "prod", Roles: []string{"service"},
		Scopes:       []string{"feature/gigi/**:use", "proj/plant2/env/prod/**:read", "proj/plant2/env/prod/**:write"},
		Entitlements: []string{"feature:gigi:runtime"}, License: testCaps().License}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", got, want)
	}
	// The DER is the same every time for the same content (sorted, deduplicated).
	e1, _ := testCaps().Extension()
	e2, _ := testCaps().Extension()
	if string(e1.Value) != string(e2.Value) {
		t.Fatal("encoding is not deterministic")
	}
	if !IsShortLived(leaf) || !Describe(leaf).ShortLived || Describe(leaf).Capabilities == nil {
		t.Fatal("short-lived policy or description missing")
	}
	// Go's verifier, as CECI's mTLS listener uses it, still accepts the leaf.
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root.Cert)
	inters.AddCert(inter.Cert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("x509.Verify: %v", err)
	}
}

func TestCapabilitiesAbsentFields(t *testing.T) {
	_, inter := testCAs(t)
	leaf := signCaps(t, inter, &Capabilities{Subject: "ceci://svc/a"}, false)
	got, ok, err := ParseCapabilities(leaf)
	if err != nil || !ok || got.Project != "" || got.Roles != nil || got.Scopes != nil || got.License != nil {
		t.Fatalf("minimal: %+v %v %v", got, ok, err)
	}
	if IsShortLived(leaf) {
		t.Fatal("policy asserted without ShortLived")
	}
	// No capabilities requested: no extension.
	plain := signCaps(t, inter, nil, false)
	if _, ok, err := ParseCapabilities(plain); ok || err != nil {
		t.Fatal("plain certificates have no capabilities")
	}
}

func TestCapabilitiesLimits(t *testing.T) {
	many := make([]string, CapabilitiesMaxEntries+1)
	for i := range many {
		many[i] = fmt.Sprintf("proj/p/env/e%03d/**:read", i)
	}
	if _, err := (&Capabilities{Subject: "ceci://svc/a", Scopes: many}).Extension(); !errors.Is(err, ErrCapabilitiesTooLarge) {
		t.Fatalf("65 scopes: %v", err)
	}
	// 64 entries of 200 bytes each: within the count, over 4 KiB.
	big := make([]string, CapabilitiesMaxEntries)
	for i := range big {
		big[i] = fmt.Sprintf("%03d-%0197d", i, 0)
	}
	if _, err := (&Capabilities{Subject: "ceci://svc/a", Scopes: big}).Extension(); !errors.Is(err, ErrCapabilitiesTooLarge) {
		t.Fatalf("over 4 KiB: %v", err)
	}
	for _, c := range []Capabilities{
		{},
		{Subject: "ceci://svc/a", Roles: []string{""}},
		{Subject: "ceci://svc/a", License: &LicenseClaim{ID: "x", State: "pending"}},
	} {
		if _, err := c.Extension(); err == nil {
			t.Errorf("%+v should be refused", c)
		}
	}
	// Sign refuses too, so an oversized certificate is never issued.
	_, inter := testCAs(t)
	key, _ := GenerateKey(KeyECDSAP256)
	if _, err := Sign(inter, key.Public(), Request{CommonName: "a", Profile: ProfileClient, TTL: time.Hour,
		Capabilities: &Capabilities{Subject: "ceci://svc/a", Scopes: many}}); err == nil {
		t.Fatal("Sign issued an oversized extension")
	}
}

func TestCapabilitiesUnknownVersionIgnored(t *testing.T) {
	_, inter := testCAs(t)
	key, _ := GenerateKey(KeyECDSAP256)
	for _, tc := range []struct {
		name  string
		value any
		ok    bool
		err   bool
	}{
		{"v2 with another layout", struct {
			V int
			X []int
		}{2, []int{1, 2}}, false, false},
		{"v1 malformed", struct {
			V int
			X int
		}{1, 5}, false, true},
	} {
		der, _ := asn1.Marshal(tc.value)
		leaf := signRaw(t, inter, key, der)
		_, ok, err := ParseCapabilities(leaf)
		if ok != tc.ok || (err != nil) != tc.err {
			t.Errorf("%s: ok=%v err=%v", tc.name, ok, err)
		}
	}
	leaf := signRaw(t, inter, key, []byte{0x04, 0x01, 0x00}) // an OCTET STRING, not a SEQUENCE
	if _, _, err := ParseCapabilities(leaf); err == nil {
		t.Error("not a SEQUENCE must be an error")
	}
}

func signRaw(t *testing.T, inter *CA, key crypto.Signer, value []byte) *x509.Certificate {
	t.Helper()
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: randomSerial(), Subject: pkix.Name{CommonName: "raw"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{{Id: OIDExtCapabilities, Value: value}}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, inter.Cert, key.Public(), inter.Key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestCapabilitiesOpenSSL: OpenSSL accepts the chain and the non-critical
// extension (when the openssl tool is installed; CI's Linux runner has it).
func TestCapabilitiesOpenSSL(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	root, inter := testCAs(t)
	leaf := signCaps(t, inter, testCaps(), true)
	dir := t.TempDir()
	write := func(name string, c ...*x509.Certificate) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, EncodeCerts(c...), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	out, err := exec.Command(bin, "verify", "-purpose", "sslclient", "-CAfile", write("root.pem", root.Cert),
		"-untrusted", write("inter.pem", inter.Cert), write("leaf.pem", leaf)).CombinedOutput()
	if err != nil {
		t.Fatalf("openssl verify: %v\n%s", err, out)
	}
}
