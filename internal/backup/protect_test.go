package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestProtect(t *testing.T) {
	const pw = "a-long-backup-password"
	dir := t.TempDir()
	plain := bytes.Repeat([]byte("SQLite format 3\x00 some data "), 10_000) // several chunks
	if _, err := Protect(&bytes.Buffer{}, "short"); err == nil {
		t.Fatal("accepted a short password")
	}
	var buf bytes.Buffer
	w, err := Protect(&buf, pw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte("some data")) {
		t.Fatal("the protected file holds plaintext")
	}
	src, cut, raw := filepath.Join(dir, "a.db.age"), filepath.Join(dir, "cut.db.age"), filepath.Join(dir, "a.db")
	os.WriteFile(src, buf.Bytes(), 0o600)
	os.WriteFile(cut, buf.Bytes()[:buf.Len()-100], 0o600)
	os.WriteFile(raw, plain, 0o600)
	for path, want := range map[string]bool{src: true, raw: false} {
		if got, err := IsProtected(path); err != nil || got != want {
			t.Fatalf("IsProtected(%s) = %v, %v", path, got, err)
		}
	}

	dst := filepath.Join(dir, "out.db")
	for _, bad := range []string{"", "another-password"} {
		if err := Unprotect(src, dst, bad); !errors.Is(err, ErrPassword) {
			t.Fatalf("password %q: %v", bad, err)
		}
	}
	// An interrupted download is refused and leaves nothing behind.
	if err := Unprotect(cut, dst, pw); err == nil || errors.Is(err, ErrPassword) {
		t.Fatalf("cut file: %v", err)
	}
	if fileExists(dst) {
		t.Fatal("a failed decryption left a file")
	}
	if err := Unprotect(src, dst, pw); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, plain) {
		t.Fatal("decrypted content differs")
	}
}
