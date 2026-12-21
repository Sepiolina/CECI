package verify

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"ceci/internal/pki"
	"ceci/internal/sigenv"
)

// Release attestations and signer signatures (RFC-005 section 7). Both
// can be checked offline: path B with only /pki/release-keys.json, path A
// with /pki/codesign-ca.pem, the root and (for revocation) the CRL.

// ReleaseKeysFormat is the format of /pki/release-keys.json.
const ReleaseKeysFormat = "ceci-release-keys/v1"

// ReleaseKeys is /pki/release-keys.json: CECI's release key sets. Keys
// that sign together (Ed25519 and ML-DSA-65) form a set; an attestation
// must carry a valid signature by every key of one published set. A rotated
// set stays published ("retiring") so older attestations keep verifying; a
// withdrawn set is removed, and its attestations stop verifying.
type ReleaseKeys struct {
	Format  string          `json:"format"`
	Context string          `json:"context"`
	Sets    []ReleaseKeySet `json:"sets"`
}

// ReleaseKeySet is one set of release keys.
type ReleaseKeySet struct {
	SetID     string                `json:"set_id"`
	State     string                `json:"state"` // active | retiring
	CreatedAt string                `json:"created_at"`
	Keys      []sigenv.TrustFileKey `json:"keys"`
}

// Attestation is the signed payload of a release attestation
// (application/vnd.ceci.attestation+json; v=1).
type Attestation struct {
	V          int               `json:"v"`
	Project    string            `json:"project"`
	Name       string            `json:"name"`
	Version    string            `json:"version"`
	Digest     AttestationDigest `json:"digest"`
	Signer     string            `json:"signer"`
	ApprovedBy string            `json:"approved_by"`
	SignedAt   string            `json:"signed_at"`
	Receipt    int64             `json:"receipt"`
	AuditHash  string            `json:"audit_hash"`

	// Algs is filled in by VerifyAttestation: the algorithms of the
	// signatures that verified. It is not part of the payload.
	Algs []string `json:"-"`
}

// AttestationDigest is the digest an attestation vouches for.
type AttestationDigest struct {
	Alg   string `json:"alg"`
	Value string `json:"value"`
}

// ParseReleaseKeys reads /pki/release-keys.json strictly.
func ParseReleaseKeys(b []byte) (*ReleaseKeys, error) {
	var rk ReleaseKeys
	if err := sigenv.DecodeStrict(b, &rk); err != nil {
		return nil, fmt.Errorf("release keys: %w", err)
	}
	if rk.Format != ReleaseKeysFormat || rk.Context != sigenv.ContextArtifact {
		return nil, fmt.Errorf("release keys: format %q, context %q: not a CECI release key file", rk.Format, rk.Context)
	}
	return &rk, nil
}

func (s ReleaseKeySet) trustSet() (sigenv.TrustSet, error) {
	b, _ := json.Marshal(sigenv.TrustFile{Format: sigenv.TrustFormat, Context: sigenv.ContextArtifact, Keys: s.Keys})
	return sigenv.ParseTrustSet(b)
}

// VerifyAttestation checks a release attestation envelope against the
// release key file and, when digestAlg is set, that it vouches for that
// digest. It returns the payload and the set that verified it.
func VerifyAttestation(env, releaseKeys []byte, digestAlg, digest string) (*Attestation, string, error) {
	rk, err := ParseReleaseKeys(releaseKeys)
	if err != nil {
		return nil, "", err
	}
	e, _, err := sigenv.ParseUnverified(env)
	if err != nil {
		return nil, "", err
	}
	signedBy := map[string]bool{}
	for _, s := range e.Signatures {
		signedBy[s.KeyID] = true
	}
	var lastErr error = errors.New("not signed by any published CECI release key (withdrawn, or another instance)")
	for _, set := range rk.Sets {
		match := false
		for _, k := range set.Keys {
			match = match || signedBy[k.KeyID]
		}
		if !match {
			continue
		}
		ts, err := set.trustSet()
		if err != nil {
			lastErr = err
			continue
		}
		payload, kids, err := sigenv.OpenVerified(env, sigenv.ContextArtifact, sigenv.TypeAttestation, ts)
		if err != nil {
			lastErr = err
			continue
		}
		var a Attestation
		if err := sigenv.DecodeStrict(payload, &a); err != nil {
			return nil, "", fmt.Errorf("attestation payload: %w", err)
		}
		if a.V != 1 {
			return nil, "", fmt.Errorf("attestation version %d is not supported", a.V)
		}
		if digestAlg != "" && (a.Digest.Alg != digestAlg || a.Digest.Value != digest) {
			return nil, "", fmt.Errorf("the attestation is for %s:%s, not %s:%s", a.Digest.Alg, a.Digest.Value, digestAlg, digest)
		}
		for _, k := range set.Keys {
			if slices.Contains(kids, k.KeyID) {
				a.Algs = append(a.Algs, k.Alg)
			}
		}
		return &a, set.SetID, nil
	}
	return nil, "", lastErr
}

// SignerCheck is what VerifySignerSignature needs (path A).
type SignerCheck struct {
	Signature     []byte              // over the raw digest bytes (SignDigest)
	Leaf          *x509.Certificate   // the signer certificate
	Intermediates []*x509.Certificate // /pki/codesign-ca.pem
	Roots         *x509.CertPool      // /pki/ca.pem
	// CRLs, when given, must include one signed by the leaf's issuer; the
	// leaf's serial must not be on it.
	CRLs      []*x509.RevocationList
	DigestAlg string // sha-256 | sha-512 | blake3-256
	Digest    string // lowercase hex
}

// digestBytes checks the hex length for alg (CECI never computes BLAKE3:
// the value is opaque, decision C5).
func digestBytes(alg, digest string) ([]byte, error) {
	n := map[string]int{"sha-256": 32, "sha-512": 64, "blake3-256": 32}[alg]
	b, err := hex.DecodeString(digest)
	if n == 0 || err != nil || len(b) != n || hex.EncodeToString(b) != digest {
		return nil, fmt.Errorf("digest must be %s as lowercase hex", alg)
	}
	return b, nil
}

// SignDigest signs the raw digest bytes the way path A signatures are
// made: ECDSA over the digest as the hash (ASN.1), Ed25519 over the bytes.
func SignDigest(key crypto.Signer, digestAlg, digest string) ([]byte, error) {
	b, err := digestBytes(digestAlg, digest)
	if err != nil {
		return nil, err
	}
	switch key.Public().(type) {
	case ed25519.PublicKey:
		return key.Sign(rand.Reader, b, crypto.Hash(0)) // the bytes are the message
	case *ecdsa.PublicKey:
		// The hash only states the digest's length: ECDSA signs any 32-byte
		// digest alike, so SHA-256 stands for blake3-256 too.
		h := crypto.SHA256
		if len(b) == crypto.SHA512.Size() {
			h = crypto.SHA512
		}
		return key.Sign(rand.Reader, b, h)
	}
	return nil, errors.New("the signing key must be ECDSA or Ed25519")
}

// VerifySignerSignature checks a path A signature: the certificate chains
// to the code-signing CA for codeSigning, carries id-ceci-kp-artifactSigner
// and the code-signing policy, is not revoked, and its key signed the
// digest. The chain is checked at the certificate's issue time: signer
// certificates live minutes to hours, and when the signature was made is
// shown by the receipt (online check), not by the signature.
func VerifySignerSignature(c SignerCheck) error {
	if c.Leaf == nil || c.Roots == nil {
		return errors.New("signer certificate and root are required")
	}
	b, err := digestBytes(c.DigestAlg, c.Digest)
	if err != nil {
		return err
	}
	inters := x509.NewCertPool()
	for _, i := range c.Intermediates {
		inters.AddCert(i)
	}
	at := c.Leaf.NotBefore.Add(time.Minute)
	if at.After(c.Leaf.NotAfter) {
		at = c.Leaf.NotAfter
	}
	chains, err := c.Leaf.Verify(x509.VerifyOptions{Roots: c.Roots, Intermediates: inters, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
	if err != nil {
		return fmt.Errorf("signer certificate: %w", err)
	}
	if !pki.IsArtifactSigner(c.Leaf) || !pki.HasCodeSigningPolicy(c.Leaf) {
		return errors.New("signer certificate: not a CECI artifact signer (EKU or policy missing)")
	}
	issuer := chains[0][1]
	if len(c.CRLs) > 0 {
		found := false
		for _, crl := range c.CRLs {
			if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) || crl.CheckSignatureFrom(issuer) != nil {
				continue
			}
			found = true
			for _, e := range crl.RevokedCertificateEntries {
				if e.SerialNumber.Cmp(c.Leaf.SerialNumber) == 0 {
					return fmt.Errorf("signer certificate %s is revoked", pki.SerialHex(c.Leaf.SerialNumber))
				}
			}
		}
		if !found {
			return errors.New("no CRL signed by the signer certificate's CA was given")
		}
	}
	switch pub := c.Leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(pub, b, c.Signature) {
			return nil
		}
	case ed25519.PublicKey:
		if ed25519.Verify(pub, b, c.Signature) {
			return nil
		}
	default:
		return errors.New("signer certificate: unsupported key type")
	}
	return errors.New("the signature does not match the digest and the signer certificate")
}
