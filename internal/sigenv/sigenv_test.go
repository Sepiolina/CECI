package sigenv

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata golden files")

// testSigner derives a fixed Ed25519 key from n. TEST KEYS ONLY: the seeds
// are public, so these keys sign nothing real.
func testSigner(t *testing.T, n int) *Ed25519Signer {
	t.Helper()
	seed := sha256.Sum256([]byte(fmt.Sprintf("ceci sigenv test key %d", n)))
	s, err := NewEd25519Signer(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func verifierOf(t *testing.T, s *Ed25519Signer) Verifier {
	t.Helper()
	v, err := NewEd25519Verifier(s.Public())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func trustOf(t *testing.T, context string, keys ...TrustedKey) TrustSet {
	t.Helper()
	return TrustSet{Context: context, Keys: keys}
}

const testPayload = `{"v":1,"license_id":"LIC-TEST-0001","customer":{"name":"Test"}}`

func sealed(t *testing.T, signers ...Signer) []byte {
	t.Helper()
	env, err := Seal(ContextLicense, TypeLicense, []byte(testPayload), signers...)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func mustInvalid(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected the envelope to be rejected")
	}
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	s := testSigner(t, 1)
	env := sealed(t, s)
	got, err := Open(env, ContextLicense, TypeLicense, trustOf(t, ContextLicense, TrustedKey{verifierOf(t, s), true}))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != testPayload {
		t.Fatalf("payload changed: %q", got)
	}
}

// Ed25519 is deterministic, so the envelope bytes are fixed. The golden file
// pins the PAE layout, JSON field names and encodings across releases.
func TestGoldenEnvelope(t *testing.T) {
	env := sealed(t, testSigner(t, 1))
	path := filepath.Join("testdata", "license-v1.cecilic")
	if *update {
		if err := os.WriteFile(path, env, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test -update once to create it)", err)
	}
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")) // a Windows checkout may convert line endings
	if !bytes.Equal(env, want) {
		t.Fatalf("envelope bytes changed:\n got: %s\nwant: %s", env, want)
	}
	if _, err := Open(want, ContextLicense, TypeLicense, trustOf(t, ContextLicense, TrustedKey{verifierOf(t, testSigner(t, 1)), true})); err != nil {
		t.Fatal(err)
	}
}

func TestPAELayout(t *testing.T) {
	got := string(PAE("ctx", "type/x", []byte("hello")))
	if want := "CECIENV1 3 ctx 6 type/x 5 hello"; got != want {
		t.Fatalf("PAE = %q, want %q", got, want)
	}
}

func TestWrongContextIsRejected(t *testing.T) {
	s := testSigner(t, 1)
	v := verifierOf(t, s)
	lic := sealed(t, s)
	// A valid license cannot be opened as an artifact attestation...
	_, err := Open(lic, ContextArtifact, TypeLicense, trustOf(t, ContextArtifact, TrustedKey{v, true}))
	mustInvalid(t, err)
	// ...and a valid attestation cannot be opened as a license.
	att, err := Seal(ContextArtifact, TypeAttestation, []byte(testPayload), s)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Open(att, ContextLicense, TypeAttestation, trustOf(t, ContextLicense, TrustedKey{v, true}))
	mustInvalid(t, err)
	// Rewriting the context field breaks the signature, since the context is inside the PAE.
	forged := bytes.Replace(att, []byte(ContextArtifact), []byte(ContextLicense), 1)
	_, err = Open(forged, ContextLicense, TypeAttestation, trustOf(t, ContextLicense, TrustedKey{v, true}))
	mustInvalid(t, err)
}

func TestWrongTypeIsRejected(t *testing.T) {
	s := testSigner(t, 1)
	_, err := Open(sealed(t, s), ContextLicense, TypeAttestation, trustOf(t, ContextLicense, TrustedKey{verifierOf(t, s), true}))
	mustInvalid(t, err)
}

func TestOpenRequiresContextAndType(t *testing.T) {
	s := testSigner(t, 1)
	env := sealed(t, s)
	ts := trustOf(t, ContextLicense, TrustedKey{verifierOf(t, s), true})
	for _, c := range []struct{ ctx, typ string }{{"", TypeLicense}, {"ceci-other-v1", TypeLicense}, {ContextLicense, ""}} {
		if _, err := Open(env, c.ctx, c.typ, ts); err == nil {
			t.Errorf("Open(%q, %q) accepted", c.ctx, c.typ)
		}
	}
}

func reencode(t *testing.T, env []byte, edit func(e *Envelope)) []byte {
	t.Helper()
	var e Envelope
	if err := json.Unmarshal(env, &e); err != nil {
		t.Fatal(err)
	}
	edit(&e)
	out, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTamperedPayloadOrSignature(t *testing.T) {
	s := testSigner(t, 1)
	env := sealed(t, s)
	ts := trustOf(t, ContextLicense, TrustedKey{verifierOf(t, s), true})
	payload := []byte(testPayload)
	for i := range payload {
		p := bytes.Clone(payload)
		p[i] ^= 0x01
		bad := reencode(t, env, func(e *Envelope) { e.Payload = base64.RawURLEncoding.EncodeToString(p) })
		if _, err := Open(bad, ContextLicense, TypeLicense, ts); err == nil {
			t.Fatalf("payload byte %d flipped: accepted", i)
		}
	}
	var e Envelope
	_ = json.Unmarshal(env, &e)
	sig, _ := base64.RawURLEncoding.DecodeString(e.Signatures[0].Sig)
	for i := range sig {
		sg := bytes.Clone(sig)
		sg[i] ^= 0x01
		bad := reencode(t, env, func(e *Envelope) { e.Signatures[0].Sig = base64.RawURLEncoding.EncodeToString(sg) })
		if _, err := Open(bad, ContextLicense, TypeLicense, ts); err == nil {
			t.Fatalf("signature byte %d flipped: accepted", i)
		}
	}
	bad := reencode(t, env, func(e *Envelope) { e.PayloadType = TypeLicense + " " })
	if _, err := Open(bad, ContextLicense, TypeLicense+" ", ts); err == nil {
		t.Fatal("changed payload type with matching expectation: accepted")
	}
}

// Any single-byte change to the file either fails or, if it only touched
// JSON whitespace, yields exactly the signed payload.
func TestEveryByteOfTheFile(t *testing.T) {
	s := testSigner(t, 1)
	env := sealed(t, s)
	ts := trustOf(t, ContextLicense, TrustedKey{verifierOf(t, s), true})
	for i := range env {
		for _, delta := range []byte{0x01, 0x20, 0x80} {
			bad := bytes.Clone(env)
			bad[i] ^= delta
			got, err := Open(bad, ContextLicense, TypeLicense, ts)
			if err == nil && string(got) != testPayload {
				t.Fatalf("byte %d ^ %#x: accepted with a different payload %q", i, delta, got)
			}
		}
	}
}

func TestRequiredAndOptionalKeys(t *testing.T) {
	a, b, c := testSigner(t, 1), testSigner(t, 2), testSigner(t, 3)
	va, vb := verifierOf(t, a), verifierOf(t, b)

	// Missing required signature.
	_, err := Open(sealed(t, a), ContextLicense, TypeLicense, trustOf(t, ContextLicense, TrustedKey{va, true}, TrustedKey{vb, true}))
	mustInvalid(t, err)

	// Optional key absent: fine.
	if _, err := Open(sealed(t, a), ContextLicense, TypeLicense, trustOf(t, ContextLicense, TrustedKey{va, true}, TrustedKey{vb, false})); err != nil {
		t.Fatalf("absent optional signature rejected: %v", err)
	}

	// Optional key present but invalid: rejected.
	env := sealed(t, a, b)
	var e Envelope
	_ = json.Unmarshal(env, &e)
	for i := range e.Signatures {
		if e.Signatures[i].KeyID == b.KeyID() {
			e.Signatures[i].Sig = e.Signatures[0].Sig // a's signature under b's key id
			if i == 0 {
				e.Signatures[i].Sig = e.Signatures[1].Sig
			}
		}
	}
	bad, _ := json.Marshal(e)
	_, err = Open(bad, ContextLicense, TypeLicense, trustOf(t, ContextLicense, TrustedKey{va, true}, TrustedKey{vb, false}))
	mustInvalid(t, err)

	// Unknown key (c) ignored, both known keys verified.
	if _, err := Open(sealed(t, a, b, c), ContextLicense, TypeLicense, trustOf(t, ContextLicense, TrustedKey{va, true}, TrustedKey{vb, true})); err != nil {
		t.Fatalf("unknown extra signer broke a valid envelope: %v", err)
	}

	// Signed only by an unknown key: rejected (the required key is missing).
	_, err = Open(sealed(t, c), ContextLicense, TypeLicense, trustOf(t, ContextLicense, TrustedKey{va, true}))
	mustInvalid(t, err)
}

func TestUnknownAlgorithmIsIgnored(t *testing.T) {
	a := testSigner(t, 1)
	env := reencode(t, sealed(t, a), func(e *Envelope) {
		e.Signatures = append(e.Signatures, Signature{Alg: "FUTURE-1", KeyID: "future1:AAAAAAAAAAAAAAAAAAAAAA", Sig: "AAAA"})
	})
	if _, err := Open(env, ContextLicense, TypeLicense, trustOf(t, ContextLicense, TrustedKey{verifierOf(t, a), true})); err != nil {
		t.Fatalf("a signature from an algorithm this build does not know broke the envelope: %v", err)
	}
}

func TestAlgorithmConfusionIsRejected(t *testing.T) {
	a := testSigner(t, 1)
	env := reencode(t, sealed(t, a), func(e *Envelope) { e.Signatures[0].Alg = "ML-DSA-65" })
	_, err := Open(env, ContextLicense, TypeLicense, trustOf(t, ContextLicense, TrustedKey{verifierOf(t, a), true}))
	mustInvalid(t, err)
}

func TestDuplicateKeyIDIsRejected(t *testing.T) {
	a := testSigner(t, 1)
	env := reencode(t, sealed(t, a), func(e *Envelope) { e.Signatures = append(e.Signatures, e.Signatures[0]) })
	_, err := Open(env, ContextLicense, TypeLicense, trustOf(t, ContextLicense, TrustedKey{verifierOf(t, a), true}))
	mustInvalid(t, err)
	if _, err := Seal(ContextLicense, TypeLicense, []byte("x"), a, a); err == nil {
		t.Fatal("Seal accepted the same signer twice")
	}
}

// crypto/ed25519 must reject S + L (a malleated signature).
func TestNonCanonicalSIsRejected(t *testing.T) {
	a := testSigner(t, 1)
	env := sealed(t, a)
	var e Envelope
	_ = json.Unmarshal(env, &e)
	sig, _ := base64.RawURLEncoding.DecodeString(e.Signatures[0].Sig)
	l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	sLE := bytes.Clone(sig[32:])
	for i, j := 0, len(sLE)-1; i < j; i, j = i+1, j-1 {
		sLE[i], sLE[j] = sLE[j], sLE[i]
	}
	s := new(big.Int).Add(new(big.Int).SetBytes(sLE), l)
	be := s.FillBytes(make([]byte, 32))
	for i, j := 0, len(be)-1; i < j; i, j = i+1, j-1 {
		be[i], be[j] = be[j], be[i]
	}
	mal := append(bytes.Clone(sig[:32]), be...)
	bad := reencode(t, env, func(e *Envelope) { e.Signatures[0].Sig = base64.RawURLEncoding.EncodeToString(mal) })
	_, err := Open(bad, ContextLicense, TypeLicense, trustOf(t, ContextLicense, TrustedKey{verifierOf(t, a), true}))
	mustInvalid(t, err)
}

func TestTrustSetChecks(t *testing.T) {
	a := testSigner(t, 1)
	env := sealed(t, a)
	va := verifierOf(t, a)
	cases := map[string]TrustSet{
		"no keys":            {Context: ContextLicense},
		"only optional keys": {Context: ContextLicense, Keys: []TrustedKey{{va, false}}},
		"other context":      {Context: ContextArtifact, Keys: []TrustedKey{{va, true}}},
		"duplicate key":      {Context: ContextLicense, Keys: []TrustedKey{{va, true}, {va, true}}},
		"nil verifier":       {Context: ContextLicense, Keys: []TrustedKey{{nil, true}}},
	}
	for name, ts := range cases {
		if _, err := Open(env, ContextLicense, TypeLicense, ts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStrictParsing(t *testing.T) {
	a := testSigner(t, 1)
	env := sealed(t, a)
	ts := trustOf(t, ContextLicense, TrustedKey{verifierOf(t, a), true})
	var e Envelope
	_ = json.Unmarshal(env, &e)
	sigField := `"sig": "` + e.Signatures[0].Sig + `"`
	pad := strings.Repeat("A", MaxEnvelopeSize)
	nine := reencode(t, env, func(e *Envelope) {
		for i := 0; i < 8; i++ {
			e.Signatures = append(e.Signatures, Signature{Alg: "X", KeyID: fmt.Sprintf("x:%d", i), Sig: "AAAA"})
		}
	})
	cases := map[string][]byte{
		"unknown field":          bytes.Replace(env, []byte(`"format"`), []byte(`"extra": 1, "format"`), 1),
		"duplicate field":        bytes.Replace(env, []byte(`"format"`), []byte(`"context": "ceci-license-v1", "format"`), 1),
		"case-variant duplicate": bytes.Replace(env, []byte(`"format"`), []byte(`"Context": "ceci-artifact-v1", "format"`), 1),
		"case-variant key":       bytes.Replace(env, []byte(`"format"`), []byte(`"Format"`), 1),
		"case-variant nested":    bytes.Replace(env, []byte(`"key_id"`), []byte(`"Key_ID"`), 1),
		"nested duplicate":       bytes.Replace(env, []byte(sigField), []byte(`"sig": "AAAA", `+sigField), 1),
		"trailing data":          append(bytes.Clone(env), []byte(`{}`)...),
		"byte order mark":        append([]byte("\xef\xbb\xbf"), env...),
		"padded base64":          reencode(t, env, func(e *Envelope) { e.Payload += "==" }),
		"std alphabet base64":    reencode(t, env, func(e *Envelope) { e.Payload = base64.StdEncoding.EncodeToString([]byte("a?>?")) }),
		"oversize":               append(bytes.Clone(env), []byte(pad)...),
		"nine signatures":        nine,
		"no signatures":          reencode(t, env, func(e *Envelope) { e.Signatures = nil }),
		"empty payload":          reencode(t, env, func(e *Envelope) { e.Payload = "" }),
		"empty key id":           reencode(t, env, func(e *Envelope) { e.Signatures[0].KeyID = "" }),
		"wrong format":           reencode(t, env, func(e *Envelope) { e.Format = "ceci-envelope/v2" }),
		"not json":               []byte("not json"),
		"json array":             []byte(`[1,2]`),
		"signature not base64":   reencode(t, env, func(e *Envelope) { e.Signatures[0].Sig = "!!!!" }),
		"non-zero padding bits":  reencode(t, env, func(e *Envelope) { e.Payload = "AB" }),
	}
	for name, b := range cases {
		if _, err := Open(b, ContextLicense, TypeLicense, ts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseTrustSet(t *testing.T) {
	a, b := testSigner(t, 1), testSigner(t, 2)
	key := func(s *Ed25519Signer, required bool) TrustFileKey {
		return TrustFileKey{Alg: AlgEd25519, KeyID: s.KeyID(), PublicKey: base64.RawURLEncoding.EncodeToString(s.Public()), Required: required}
	}
	file := func(keys ...TrustFileKey) []byte {
		out, _ := json.Marshal(TrustFile{Format: TrustFormat, Context: ContextLicense, Keys: keys})
		return out
	}
	ts, err := ParseTrustSet(file(key(a, true), key(b, false)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(sealed(t, a), ContextLicense, TypeLicense, ts); err != nil {
		t.Fatalf("parsed trust set rejected a valid envelope: %v", err)
	}

	mismatch := key(a, true)
	mismatch.KeyID = b.KeyID()
	futureOptional := TrustFileKey{Alg: "FUTURE-1", KeyID: "future1:x", PublicKey: "AAAA"}
	futureRequired := futureOptional
	futureRequired.Required = true
	if _, err := ParseTrustSet(file(key(a, true), futureOptional)); err != nil {
		t.Errorf("an optional key of an unknown algorithm should be skipped: %v", err)
	}
	bad := map[string][]byte{
		"key id mismatch":      file(mismatch),
		"unknown alg required": file(key(a, true), futureRequired),
		"only optional":        file(key(a, false)),
		"no keys":              file(),
		"short public key":     file(TrustFileKey{Alg: AlgEd25519, KeyID: "ed25519:x", PublicKey: "AAAA", Required: true}),
		"short ML-DSA key":     file(key(a, true), TrustFileKey{Alg: AlgMLDSA65, KeyID: "mldsa65:x", PublicKey: "AAAA", Required: true}),
		"wrong format":         bytes.Replace(file(key(a, true)), []byte(TrustFormat), []byte("ceci-trust/v9"), 1),
		"unknown context":      bytes.Replace(file(key(a, true)), []byte(ContextLicense), []byte("ceci-x-v1"), 1),
		"unknown field":        bytes.Replace(file(key(a, true)), []byte(`"format"`), []byte(`"x":1,"format"`), 1),
		"case-variant key":     bytes.Replace(file(key(a, true)), []byte(`"required"`), []byte(`"Required"`), 1),
	}
	for name, f := range bad {
		if _, err := ParseTrustSet(f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeyIDFormat(t *testing.T) {
	id := testSigner(t, 1).KeyID()
	if !strings.HasPrefix(id, "ed25519:") || len(id) != len("ed25519:")+22 {
		t.Fatalf("key id %q", id)
	}
}
