package crypto

import (
	"bytes"
	"testing"
)

func TestSealOpen(t *testing.T) {
	kr, err := NewKeyring(RandomBytes(32))
	if err != nil {
		t.Fatal(err)
	}
	ct, dek, err := kr.Seal([]byte("hello"), []byte("kv/1/a"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := kr.Open(ct, dek, []byte("kv/1/a"))
	if err != nil || !bytes.Equal(pt, []byte("hello")) {
		t.Fatalf("roundtrip failed: %q %v", pt, err)
	}
	if _, err := kr.Open(ct, dek, []byte("kv/1/b")); err == nil {
		t.Fatal("ciphertext must not open under a different AAD (moved between rows)")
	}
	other, _ := NewKeyring(RandomBytes(32))
	if _, err := other.Open(ct, dek, []byte("kv/1/a")); err == nil {
		t.Fatal("must not open with a different master key")
	}
}

func TestPassword(t *testing.T) {
	h := HashPassword("correct horse battery")
	if ok, _ := VerifyPassword(h, "correct horse battery"); !ok {
		t.Fatal("expected match")
	}
	if ok, _ := VerifyPassword(h, "wrong"); ok {
		t.Fatal("expected mismatch")
	}
}

// TestPostQuantumBaseline pins the at-rest crypto to 256-bit symmetric keys,
// which keep ~128-bit security against quantum attacks (Grover).
func TestPostQuantumBaseline(t *testing.T) {
	for _, n := range []int{16, 24, 31, 33} {
		if _, err := NewKeyring(RandomBytes(n)); err == nil {
			t.Errorf("a %d-byte master key was accepted", n)
		}
	}
	kr, _ := NewKeyring(RandomBytes(KEKSize))
	aad := []byte("kv/1/a")
	ct1, w1, _ := kr.Seal([]byte("same"), aad)
	ct2, w2, _ := kr.Seal([]byte("same"), aad)
	if bytes.Equal(ct1, ct2) || bytes.Equal(w1, w2) {
		t.Fatal("every record must get its own data key and nonce")
	}
	dek, err := openWith(kr.kek, w1[1:], append([]byte("dek:"), aad...))
	if err != nil || len(dek) != DEKSize {
		t.Fatalf("data key is %d bytes (%v), want %d", len(dek), err, DEKSize)
	}
	// A record whose data key is shorter than 256 bits must not be opened.
	weak := RandomBytes(16)
	a, _ := newGCM(weak)
	ct := sealWith(a, []byte("x"), aad)
	wrapped := append([]byte{wrapVersion}, sealWith(kr.kek, weak, append([]byte("dek:"), aad...))...)
	if _, err := kr.Open(ct, wrapped, aad); err == nil {
		t.Fatal("opened a record sealed with an AES-128 data key")
	}
}
