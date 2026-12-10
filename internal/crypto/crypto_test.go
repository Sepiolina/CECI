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
