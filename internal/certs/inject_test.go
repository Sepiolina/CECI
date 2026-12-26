package certs

import (
	"os"
	"path/filepath"
	"testing"
)

// A failed write used to be dropped, and the empty file replaced the good one.
func TestWriteTempReportsErrors(t *testing.T) {
	name := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(name, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	readOnly, err := os.Open(name) // writing to it fails, as on a full disk
	if err != nil {
		t.Fatal(err)
	}
	if err := writeTemp(readOnly, []byte("x"), 0o644, -1, -1); err == nil {
		t.Fatal("a failed write was not reported")
	}
}
