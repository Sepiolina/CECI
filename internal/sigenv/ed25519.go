package sigenv

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

// AlgEd25519 is pure Ed25519 (RFC 8032) over the PAE bytes.
const AlgEd25519 = "Ed25519"

// KeyID is "<prefix>:" + the first 22 characters of base64url(SHA-256(raw public key)).
func KeyID(prefix string, rawPublicKey []byte) string {
	sum := sha256.Sum256(rawPublicKey)
	return prefix + ":" + base64.RawURLEncoding.EncodeToString(sum[:])[:22]
}

// Ed25519Signer signs with an Ed25519 private key.
type Ed25519Signer struct {
	key ed25519.PrivateKey
	id  string
}

func NewEd25519Signer(key ed25519.PrivateKey) (*Ed25519Signer, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("ed25519 private key must be 64 bytes")
	}
	return &Ed25519Signer{key: key, id: KeyID("ed25519", key.Public().(ed25519.PublicKey))}, nil
}

func (s *Ed25519Signer) Alg() string   { return AlgEd25519 }
func (s *Ed25519Signer) KeyID() string { return s.id }
func (s *Ed25519Signer) Public() ed25519.PublicKey {
	return s.key.Public().(ed25519.PublicKey)
}

// Sign ignores context: Ed25519 has no context parameter, and the PAE names it.
func (s *Ed25519Signer) Sign(_ string, pae []byte) ([]byte, error) {
	return ed25519.Sign(s.key, pae), nil
}

// Ed25519Verifier checks Ed25519 signatures. crypto/ed25519 rejects
// non-canonical S values, so signatures are not malleable.
type Ed25519Verifier struct {
	key ed25519.PublicKey
	id  string
}

func NewEd25519Verifier(pub []byte) (*Ed25519Verifier, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("ed25519 public key must be 32 bytes")
	}
	k := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(k, pub)
	return &Ed25519Verifier{key: k, id: KeyID("ed25519", k)}, nil
}

func (v *Ed25519Verifier) Alg() string   { return AlgEd25519 }
func (v *Ed25519Verifier) KeyID() string { return v.id }
func (v *Ed25519Verifier) Verify(_ string, pae, sig []byte) bool {
	return len(sig) == ed25519.SignatureSize && ed25519.Verify(v.key, pae, sig)
}
