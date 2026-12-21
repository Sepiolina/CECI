package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math"
	"slices"
	"testing"
	"time"
)

// Every sub-identifier must fit in int32: Go's asn1.ObjectIdentifier is []int
// and other verifiers use 32-bit arcs. A UUID arc (2.25.<uuid>) fails here,
// which is why CECI has a PEN.
func TestOIDsFitInt32(t *testing.T) {
	for name, oid := range RegisteredOIDs() {
		if len(oid) <= len(oidRoot) || !slices.Equal(oid[:len(oidRoot)], oidRoot) {
			t.Errorf("%s = %s is not under id-ceci %s", name, oid, oidRoot)
		}
		for _, n := range oid {
			if n < 0 || n > math.MaxInt32 {
				t.Errorf("%s = %s: sub-identifier %d does not fit in int32", name, oid, n)
			}
		}
	}
}

// The registry's OIDs, spelled out: they are in issued certificates, so a
// change here breaks deployed verifiers (docs/rfc/OID-REGISTRY.md).
func TestOIDValues(t *testing.T) {
	want := map[string]string{
		"id-ceci-ce-capabilities":       "1.3.6.1.4.1.68178.1.1",
		"id-ceci-kp-artifactSigner":     "1.3.6.1.4.1.68178.2.1",
		"id-ceci-kp-fleetAgent":         "1.3.6.1.4.1.68178.2.2",
		"id-ceci-cp-shortLived-v1":      "1.3.6.1.4.1.68178.3.1",
		"id-ceci-cp-codeSigning-v1":     "1.3.6.1.4.1.68178.3.2",
		"id-ceci-cp-fleetEnrollment-v1": "1.3.6.1.4.1.68178.3.3",
	}
	got := RegisteredOIDs()
	if len(got) != len(want) {
		t.Errorf("%d registered OIDs, want %d", len(got), len(want))
	}
	for name, oid := range got {
		if oid.String() != want[name] {
			t.Errorf("%s = %s, want %q", name, oid, want[name])
		}
	}
}

func TestOIDsUnique(t *testing.T) {
	seen := map[string]string{}
	for name, oid := range RegisteredOIDs() {
		if other, ok := seen[oid.String()]; ok {
			t.Errorf("%s and %s share %s", name, other, oid)
		}
		seen[oid.String()] = name
	}
}

// A certificate carrying every CECI OID (extension, key purposes, policies)
// must survive x509.CreateCertificate and x509.ParseCertificate.
func TestOIDsRoundTripThroughCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	extValue, err := asn1.MarshalWithParams("test", "utf8")
	if err != nil {
		t.Fatal(err)
	}
	var policies []x509.OID
	for _, o := range []asn1.ObjectIdentifier{OIDPolicyShortLivedV1, OIDPolicyCodeSigningV1, OIDPolicyFleetEnrollmentV1} {
		p, err := x509.OIDFromInts(toUint64(o))
		if err != nil {
			t.Fatal(err)
		}
		policies = append(policies, p)
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: randomSerial(), Subject: pkix.Name{CommonName: "oid-round-trip"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageCodeSigning},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{OIDKeyPurposeArtifactSigner, OIDKeyPurposeFleetAgent},
		ExtraExtensions:    []pkix.Extension{{Id: OIDExtCapabilities, Critical: false, Value: extValue}},
		Policies:           policies,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	var ext *pkix.Extension
	for i := range c.Extensions {
		if c.Extensions[i].Id.Equal(OIDExtCapabilities) {
			ext = &c.Extensions[i]
		}
	}
	switch {
	case ext == nil:
		t.Error("the capabilities extension was lost in the round trip")
	case ext.Critical:
		t.Error("the capabilities extension must be non-critical")
	case !slices.Equal(ext.Value, extValue):
		t.Error("the capabilities extension value changed in the round trip")
	}
	for _, want := range tpl.UnknownExtKeyUsage {
		if !slices.ContainsFunc(c.UnknownExtKeyUsage, want.Equal) {
			t.Errorf("key purpose %s was lost in the round trip", want)
		}
	}
	for _, want := range policies {
		if !slices.ContainsFunc(c.Policies, want.Equal) {
			t.Errorf("policy %s was lost in the round trip", want)
		}
	}
	// A non-critical unknown extension must not stop chain verification.
	roots := x509.NewCertPool()
	roots.AddCert(c)
	if _, err := c.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("Verify: %v", err)
	}
}

func toUint64(o asn1.ObjectIdentifier) []uint64 {
	out := make([]uint64, len(o))
	for i, n := range o {
		out[i] = uint64(n)
	}
	return out
}
