package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"
)

// Code signing (RFC-005 section 7). A separate intermediate under the same
// root signs short-lived signer certificates. Both carry the codeSigning
// extended key usage, so Go's EKU nesting (and every other RFC 5280
// verifier that checks it) refuses them for TLS, and CECI never puts this
// CA in its mTLS pool.

// ProfileCodesignIntermediate marks the code-signing CA in certificates.profile.
const ProfileCodesignIntermediate = "codesign-intermediate"

// Lifetime bounds of signer certificates (RFC-005 section 7.2, decision C11).
const (
	CodesignMinTTL     = 15 * time.Minute
	CodesignMaxTTL     = 24 * time.Hour
	CodesignDefaultTTL = time.Hour
)

func asn1OID(o asn1.ObjectIdentifier) asn1.ObjectIdentifier { return slices.Clone(o) }

// NewCodesignIntermediate creates the code-signing CA: P-256, signed by
// root, path length 0, EKU codeSigning + id-ceci-kp-artifactSigner, policy
// id-ceci-cp-codeSigning-v1.
func NewCodesignIntermediate(root *CA, cn string, ttl time.Duration) (*CA, error) {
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
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{asn1OID(OIDKeyPurposeArtifactSigner)},
		Policies:           []x509.OID{policyOID(OIDPolicyCodeSigningV1)},
		SubjectKeyId:       subjectKeyID(key.Public()),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, root.Cert, key.Public(), root.Key)
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(der)
	return &CA{Cert: c, Key: key}, err
}

// SignerRequest describes a signer certificate (path A).
type SignerRequest struct {
	Subject      *url.URL // ceci://svc/<name> or ceci://user/<name>
	CommonName   string
	TTL          time.Duration // CodesignMinTTL..CodesignMaxTTL
	Capabilities *Capabilities // Subject and Project at least
	// CRLDistributionPoints: public_url + /pki/crl/<kid>.pem of ca.
	CRLDistributionPoints []string
}

// ErrSignerKey is returned for public keys a signer certificate may not carry.
var ErrSignerKey = errors.New("a signer key must be ECDSA P-256 or P-384, or Ed25519")

// CheckSignerKey accepts the key types artifact signers use.
func CheckSignerKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() || k.Curve == elliptic.P384() {
			return nil
		}
	case ed25519.PublicKey:
		return nil
	}
	return ErrSignerKey
}

// SignCodesign issues a signer certificate under the code-signing CA.
func SignCodesign(ca *CA, pub crypto.PublicKey, req SignerRequest) (*x509.Certificate, error) {
	if req.TTL < CodesignMinTTL || req.TTL > CodesignMaxTTL {
		return nil, fmt.Errorf("a signer certificate lives between %s and %s", CodesignMinTTL, CodesignMaxTTL)
	}
	if req.Subject == nil || req.Subject.Scheme != "ceci" {
		return nil, errors.New("a signer certificate needs a ceci:// subject")
	}
	if err := CheckSignerKey(pub); err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(ca.Cert.ExtKeyUsage, func(u x509.ExtKeyUsage) bool { return u == x509.ExtKeyUsageCodeSigning }) {
		return nil, errors.New("not a code-signing CA")
	}
	now := time.Now()
	notAfter := now.Add(req.TTL)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	tpl := &x509.Certificate{
		SerialNumber: randomSerial(), Subject: pkix.Name{CommonName: req.CommonName},
		// One minute of clock skew, not five: these certificates live minutes.
		NotBefore: now.Add(-time.Minute), NotAfter: notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{asn1OID(OIDKeyPurposeArtifactSigner)},
		Policies:              []x509.OID{policyOID(OIDPolicyCodeSigningV1)},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{req.Subject},
		SubjectKeyId:          subjectKeyID(pub),
		CRLDistributionPoints: req.CRLDistributionPoints,
	}
	if req.Capabilities != nil {
		ext, err := req.Capabilities.Extension()
		if err != nil {
			return nil, err
		}
		tpl.ExtraExtensions = append(tpl.ExtraExtensions, ext)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// IsArtifactSigner reports whether cert asserts both codeSigning and
// id-ceci-kp-artifactSigner, as artifact verifiers require (OID-REGISTRY §4).
func IsArtifactSigner(cert *x509.Certificate) bool {
	return slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) &&
		slices.ContainsFunc(cert.UnknownExtKeyUsage, OIDKeyPurposeArtifactSigner.Equal)
}

// HasCodeSigningPolicy reports whether cert asserts id-ceci-cp-codeSigning-v1.
func HasCodeSigningPolicy(cert *x509.Certificate) bool {
	want := policyOID(OIDPolicyCodeSigningV1)
	return slices.ContainsFunc(cert.Policies, want.Equal)
}

// UserURI is a user's identity in signer certificates: ceci://user/<name>.
func UserURI(name string) *url.URL { return &url.URL{Scheme: "ceci", Host: "user", Path: "/" + name} }
