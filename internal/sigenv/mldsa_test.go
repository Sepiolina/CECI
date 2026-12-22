package sigenv

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// testPQKey derives a fixed ML-DSA-65 key. TEST KEYS ONLY: the seed is public.
func testPQKey(t *testing.T, label string) *mldsa.PrivateKey {
	t.Helper()
	seed := sha256.Sum256([]byte("ceci sigenv ML-DSA test key " + label))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pqSigner(t *testing.T, label string) *MLDSA65Signer {
	t.Helper()
	s, err := NewMLDSA65Signer(testPQKey(t, label))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func fileKey(s Signer, pub []byte) TrustFileKey {
	return TrustFileKey{Alg: s.Alg(), KeyID: s.KeyID(), PublicKey: base64.RawURLEncoding.EncodeToString(pub), Required: true}
}

// hybridTrust is a parsed trust file that requires both keys.
func hybridTrust(t *testing.T, context string, ed *Ed25519Signer, pq *MLDSA65Signer) TrustSet {
	t.Helper()
	b, _ := json.Marshal(TrustFile{Format: TrustFormat, Context: context,
		Keys: []TrustFileKey{fileKey(ed, ed.Public()), fileKey(pq, pq.Public())}})
	ts, err := ParseTrustSet(b)
	if err != nil {
		t.Fatal(err)
	}
	return ts
}

func TestHybridNeedsBothSignatures(t *testing.T) {
	ed, pq, pq2 := testSigner(t, 1), pqSigner(t, "a"), pqSigner(t, "b")
	trust := hybridTrust(t, ContextLicense, ed, pq)
	env := sealed(t, ed, pq)
	open := func(b []byte) error {
		_, err := Open(b, ContextLicense, TypeLicense, trust)
		return err
	}
	if err := open(env); err != nil {
		t.Fatal(err)
	}
	mustInvalid(t, open(sealed(t, ed)))      // ML-DSA-65 missing
	mustInvalid(t, open(sealed(t, pq)))      // Ed25519 missing
	mustInvalid(t, open(sealed(t, ed, pq2))) // another ML-DSA-65 key

	mutate := map[string]func(*Envelope){
		"signatures swapped": func(e *Envelope) {
			e.Signatures[0].Sig, e.Signatures[1].Sig = e.Signatures[1].Sig, e.Signatures[0].Sig
		},
		"algorithms swapped": func(e *Envelope) {
			e.Signatures[0].Alg, e.Signatures[1].Alg = e.Signatures[1].Alg, e.Signatures[0].Alg
		},
		"another key's signature under this key id": func(e *Envelope) {
			sig, _ := pq2.Sign(ContextLicense, PAE(ContextLicense, TypeLicense, []byte(testPayload)))
			e.Signatures[1].Sig = base64.RawURLEncoding.EncodeToString(sig)
		},
		"payload changed": func(e *Envelope) {
			e.Payload = base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"license_id":"LIC-TEST-0002"}`))
		},
	}
	for name, f := range mutate {
		if err := open(reencode(t, env, f)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A changed bit anywhere in the ML-DSA-65 signature, sampled.
	for i := 0; i < mldsa.MLDSA65SignatureSize; i += 101 {
		bad := reencode(t, env, func(e *Envelope) {
			sig, _ := b64(e.Signatures[1].Sig)
			sig[i] ^= 1
			e.Signatures[1].Sig = base64.RawURLEncoding.EncodeToString(sig)
		})
		if open(bad) == nil {
			t.Fatalf("a change in signature byte %d was accepted", i)
		}
	}
}

// The FIPS 204 context string is the envelope's context: a signature over
// the same bytes made without it, or for the other context, is refused.
func TestMLDSAContextString(t *testing.T) {
	key := testPQKey(t, "a")
	v, err := NewMLDSA65Verifier(key.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	pae := PAE(ContextLicense, TypeLicense, []byte(testPayload))
	for ctx, want := range map[string]bool{ContextLicense: true, ContextArtifact: false, "": false} {
		sig, err := key.Sign(nil, pae, &mldsa.Options{Context: ctx})
		if err != nil {
			t.Fatal(err)
		}
		if got := v.Verify(ContextLicense, pae, sig); got != want {
			t.Errorf("signed with context %q: verified %v, want %v", ctx, got, want)
		}
	}
}

func TestMLDSAParameterSets(t *testing.T) {
	k44, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	if _, err := NewMLDSA65Signer(k44); err == nil {
		t.Error("an ML-DSA-44 key signs as ML-DSA-65")
	}
	if _, err := NewMLDSA65Signer(nil); err == nil {
		t.Error("a nil key was accepted")
	}
	if _, err := NewMLDSA65Verifier(k44.PublicKey().Bytes()); err == nil {
		t.Error("an ML-DSA-44 public key was accepted")
	}
}

// deterministicPQ signs without randomness, so the golden file has fixed bytes.
type deterministicPQ struct {
	*MLDSA65Signer
	key *mldsa.PrivateKey
}

func (d deterministicPQ) Sign(context string, pae []byte) ([]byte, error) {
	return d.key.SignDeterministic(pae, &mldsa.Options{Context: context})
}

// The two-signature golden file pins the format like TestGoldenEnvelope does.
func TestGoldenHybridEnvelope(t *testing.T) {
	ed, pq := testSigner(t, 1), pqSigner(t, "a")
	env := sealed(t, ed, deterministicPQ{pq, testPQKey(t, "a")})
	path := filepath.Join("testdata", "license-v1-hybrid.cecilic")
	if *update {
		if err := os.WriteFile(path, env, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test -update once to create it)", err)
	}
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(env, want) {
		t.Fatal("envelope bytes changed")
	}
	if _, err := Open(want, ContextLicense, TypeLicense, hybridTrust(t, ContextLicense, ed, pq)); err != nil {
		t.Fatal(err)
	}
	// A verifier that knows only the Ed25519 key ignores the other signature.
	if _, err := Open(want, ContextLicense, TypeLicense, trustOf(t, ContextLicense, TrustedKey{verifierOf(t, ed), true})); err != nil {
		t.Fatal(err)
	}
}
