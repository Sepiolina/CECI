package sigenv

import (
	"crypto/mldsa"
	"crypto/rand"
	"errors"
)

// AlgMLDSA65 is pure ML-DSA-65 (FIPS 204) over the PAE bytes, with the
// envelope's context as the FIPS 204 context string.
const AlgMLDSA65 = "ML-DSA-65"

const mldsaPrefix = "mldsa65"

// MLDSA65Signer signs with an ML-DSA-65 private key. Signatures are hedged
// (randomized), so signing the same bytes twice gives two signatures.
type MLDSA65Signer struct {
	key *mldsa.PrivateKey
	id  string
}

func NewMLDSA65Signer(key *mldsa.PrivateKey) (*MLDSA65Signer, error) {
	if key == nil || key.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("the private key is not an ML-DSA-65 key")
	}
	return &MLDSA65Signer{key: key, id: KeyID(mldsaPrefix, key.PublicKey().Bytes())}, nil
}

func (s *MLDSA65Signer) Alg() string    { return AlgMLDSA65 }
func (s *MLDSA65Signer) KeyID() string  { return s.id }
func (s *MLDSA65Signer) Public() []byte { return s.key.PublicKey().Bytes() }
func (s *MLDSA65Signer) Sign(context string, pae []byte) ([]byte, error) {
	return s.key.Sign(rand.Reader, pae, &mldsa.Options{Context: context})
}

// MLDSA65Verifier checks ML-DSA-65 signatures.
type MLDSA65Verifier struct {
	key *mldsa.PublicKey
	id  string
}

func NewMLDSA65Verifier(pub []byte) (*MLDSA65Verifier, error) {
	k, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub)
	if err != nil {
		return nil, errors.New("not an ML-DSA-65 public key (1952 bytes)")
	}
	return &MLDSA65Verifier{key: k, id: KeyID(mldsaPrefix, k.Bytes())}, nil
}

func (v *MLDSA65Verifier) Alg() string   { return AlgMLDSA65 }
func (v *MLDSA65Verifier) KeyID() string { return v.id }
func (v *MLDSA65Verifier) Verify(context string, pae, sig []byte) bool {
	return len(sig) == mldsa.MLDSA65SignatureSize && mldsa.Verify(v.key, pae, sig, &mldsa.Options{Context: context}) == nil
}
