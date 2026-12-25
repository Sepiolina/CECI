package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ceci/internal/backup"
	"ceci/internal/store"
)

// TestBackupRestore: back up, change the data, restore, and find the old
// data back, with the state before the restore kept as a copy.
func TestBackupRestore(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ceci.yaml")
	if err := cmdInit([]string{"--data-dir", filepath.Join(dir, "data"), "--config-out", cfgPath, "--password", "a-long-test-password"}); err != nil {
		t.Fatal(err)
	}
	// A free port, so restore sees CECI as stopped.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	b, _ := os.ReadFile(cfgPath)
	cfg := strings.Replace(string(b), "listen: 127.0.0.1:8080", "listen: "+addr, 1)
	os.WriteFile(cfgPath, []byte(cfg), 0o600)

	ctx := context.Background()
	marker := func(v string) {
		a, err := openApp(ctx, cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		if err := store.SetSetting(ctx, a.Store.W, "test.marker", v); err != nil {
			t.Fatal(err)
		}
	}
	read := func() string {
		a, err := openApp(ctx, cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		v, _ := store.GetSetting(ctx, a.Store.R, "test.marker")
		return v
	}
	marker("before")
	bk := filepath.Join(dir, "bk.db")
	if err := cmdBackup([]string{"--config", cfgPath, "--out", bk}); err != nil {
		t.Fatal(err)
	}
	marker("after")

	// Refused while the listen address is taken (CECI running).
	busy, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := cmdRestore([]string{"--config", cfgPath, "--yes", bk}); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("restore while running: %v", err)
	}
	busy.Close()

	// Refused for a file that is not a CECI backup.
	junk := filepath.Join(dir, "junk.db")
	os.WriteFile(junk, []byte("nope"), 0o600)
	if err := cmdRestore([]string{"--config", cfgPath, "--yes", junk}); err == nil {
		t.Fatal("restored junk")
	}

	if err := cmdRestore([]string{"--config", cfgPath, "--yes", bk}); err != nil {
		t.Fatal(err)
	}
	if v := read(); v != "before" {
		t.Fatalf("after restore the marker is %q, want before", v)
	}
	kept, _ := filepath.Glob(filepath.Join(dir, "data", "ceci.db.before-restore-*"))
	if len(kept) != 1 {
		t.Fatalf("previous database not kept: %v", kept)
	}

	// A password-protected copy, as the web app hands out.
	marker("later")
	plain, err := os.ReadFile(bk)
	if err != nil {
		t.Fatal(err)
	}
	enc := filepath.Join(dir, "bk.db.age")
	out, _ := os.Create(enc)
	w, err := backup.Protect(out, "a-long-backup-password")
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plain)
	if err := errors.Join(w.Close(), out.Close()); err != nil {
		t.Fatal(err)
	}
	restore := func(pw string) error {
		in := filepath.Join(dir, "stdin")
		os.WriteFile(in, []byte(pw+"\n"), 0o600)
		f, err := os.Open(in)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		old := os.Stdin
		os.Stdin = f
		defer func() { os.Stdin = old }()
		return cmdRestore([]string{"--config", cfgPath, "--yes", enc})
	}
	if err := restore("not-the-password"); !errors.Is(err, backup.ErrPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	if v := read(); v != "later" {
		t.Fatalf("a refused restore changed the data: %q", v)
	}
	if err := restore("a-long-backup-password"); err != nil {
		t.Fatal(err)
	}
	if v := read(); v != "before" {
		t.Fatalf("after the protected restore the marker is %q, want before", v)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "data", "*.decrypted*")); len(left) != 0 {
		t.Fatalf("decrypted copy left behind: %v", left)
	}
}
