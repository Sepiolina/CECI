package verify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"testing"
)

// TestSignDigest: every digest algorithm with every signer key type.
func TestSignDigest(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	for alg, n := range map[string]int{"sha-256": 32, "sha-512": 64, "blake3-256": 32} {
		digest := make([]byte, n)
		rand.Read(digest)
		for _, key := range []crypto.Signer{p256, p384, ed} {
			sig, err := SignDigest(key, alg, hex.EncodeToString(digest))
			if err != nil {
				t.Errorf("%s with %T: %v", alg, key, err)
				continue
			}
			ok := false
			switch pub := key.Public().(type) {
			case *ecdsa.PublicKey:
				ok = ecdsa.VerifyASN1(pub, digest, sig)
			case ed25519.PublicKey:
				ok = ed25519.Verify(pub, digest, sig)
			}
			if !ok {
				t.Errorf("%s with %T: the signature does not verify", alg, key)
			}
		}
	}
	if _, err := SignDigest(p256, "sha-512", hex.EncodeToString(make([]byte, 32))); err == nil {
		t.Error("a digest of the wrong length was signed")
	}
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := SignDigest(r, "sha-256", hex.EncodeToString(make([]byte, 32))); err == nil {
		t.Error("an RSA key was accepted, which VerifySignerSignature refuses")
	}
}
