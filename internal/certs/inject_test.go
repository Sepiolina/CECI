package certs

import (
	"os"
	"path/filepath"
	"testing"
	"time"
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

// A program that reads its certificate at that moment does not stop the
// update (Windows refuses to replace an open file).
func TestWriteFilesWhileRead(t *testing.T) {
	bc := BindingConfig{Dir: t.TempDir(), KeyMode: "0600"}
	if _, err := writeFiles(bc, []outFile{{name: "cert.pem", body: []byte("old")}}, false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(bc.Dir, "cert.pem")
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(300*time.Millisecond, func() { f.Close() })
	if _, err := writeFiles(bc, []outFile{{name: "cert.pem", body: []byte("new")}}, false); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Fatalf("file: %q", b)
	}
}
