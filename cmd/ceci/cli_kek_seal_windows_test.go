package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ceci/internal/config"
	"ceci/internal/crypto"
)

// TestKEKSealDPAPI: seal with real DPAPI (machine scope), load the result as
// dpapi:PATH, pass doctor, and unseal a plain copy back.
func TestKEKSealDPAPI(t *testing.T) {
	dir := t.TempDir()
	cfgPath, keyPath, _ := initInstall(t, dir)
	kr, err := crypto.LoadKEK("file:" + keyPath)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "master.dpapi")
	if err := cmdKEK([]string{"seal", "--to", "dpapi", "--config", cfgPath, "--out", out}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	if !strings.HasPrefix(string(b), "ceci-dpapi-v1:machine:") {
		t.Fatalf("sealed file: %.40q", b)
	}
	spec := "dpapi:" + out
	if got, err := crypto.LoadKEK(spec); err != nil || got.ID() != kr.ID() {
		t.Fatalf("load %s: %v", spec, err)
	}
	var buf bytes.Buffer
	d := newDoctor(&buf)
	if !d.checkKey(&config.Config{MasterKey: spec}, true) || d.problems+d.warnings != 0 {
		t.Fatalf("doctor:\n%s", buf.String())
	}
	back := filepath.Join(dir, "plain.key")
	if err := cmdKEK([]string{"unseal", "--key", spec, "--out", back}); err != nil {
		t.Fatal(err)
	}
	if again, err := crypto.LoadKEK("file:" + back); err != nil || again.ID() != kr.ID() {
		t.Fatalf("unsealed copy: %v", err)
	}
	// A plain key on a host that can seal gets the nudge.
	buf.Reset()
	d = newDoctor(&buf)
	if !d.checkKey(&config.Config{MasterKey: "file:" + keyPath}, true) || d.warnings != 1 || !strings.Contains(buf.String(), "kek seal --to dpapi") {
		t.Fatalf("doctor on a plain key:\n%s", buf.String())
	}
}
