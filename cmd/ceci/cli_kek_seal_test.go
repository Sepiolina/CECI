package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"ceci/internal/config"
	"ceci/internal/crypto"
)

// fakeCreds stands in for systemd-creds: "sealing" is a tagged base64 wrapper,
// so the test can check what went in and break the round trip on purpose.
func fakeCreds(t *testing.T, corrupt bool) *[][]string {
	t.Helper()
	var calls [][]string
	old := systemdCreds
	t.Cleanup(func() { systemdCreds = old })
	systemdCreds = func(stdin []byte, args ...string) ([]byte, error) {
		calls = append(calls, args)
		switch args[0] {
		case "encrypt":
			return []byte("FAKECRED:" + base64.StdEncoding.EncodeToString(stdin)), nil
		case "decrypt":
			b, ok := bytes.CutPrefix(stdin, []byte("FAKECRED:"))
			if !ok {
				return nil, errors.New("not a credential")
			}
			out, err := base64.StdEncoding.DecodeString(string(b))
			if corrupt {
				out = crypto.EncodeKEK(bytes.Repeat([]byte{7}, crypto.KEKSize))
			}
			return out, err
		}
		return nil, errors.New("unexpected call")
	}
	return &calls
}

// TestKEKSealSystemdCreds: seal through (fake) systemd-creds, check the
// arguments and the database, then load the result as cred:NAME the way
// systemd hands it to the service, and unseal a plain copy back.
func TestKEKSealSystemdCreds(t *testing.T) {
	dir := t.TempDir()
	cfgPath, keyPath, _ := initInstall(t, dir)
	kr, err := crypto.LoadKEK("file:" + keyPath)
	if err != nil {
		t.Fatal(err)
	}
	calls := fakeCreds(t, false)
	out := filepath.Join(dir, "master.cred")
	if err := cmdKEK([]string{"seal", "--to", "systemd-creds", "--config", cfgPath, "--out", out}); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 2 || strings.Join((*calls)[0], " ") != "encrypt --name=master.key --with-key=host+tpm2 - -" ||
		strings.Join((*calls)[1], " ") != "decrypt --name=master.key - -" {
		t.Fatalf("systemd-creds calls: %q", *calls)
	}
	sealed, _ := os.ReadFile(out)
	if !bytes.HasPrefix(sealed, []byte("FAKECRED:")) {
		t.Fatalf("sealed file: %q", sealed)
	}
	if st, _ := os.Stat(out); runtime.GOOS != "windows" && st.Mode().Perm() != 0o400 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	// Never overwrites.
	if err := cmdKEK([]string{"seal", "--to", "systemd-creds", "--config", cfgPath, "--out", out}); err == nil {
		t.Fatal("seal overwrote its output")
	}

	// What systemd does at service start: decrypt into $CREDENTIALS_DIRECTORY.
	credDir := filepath.Join(dir, "creds")
	os.Mkdir(credDir, 0o700)
	plain, _ := systemdCreds(sealed, "decrypt", "--name=master.key", "-", "-")
	os.WriteFile(filepath.Join(credDir, "master.key"), plain, 0o400)
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	got, err := crypto.LoadKEK("cred:master.key")
	if err != nil || got.ID() != kr.ID() {
		t.Fatalf("cred: load: %v", err)
	}
	back := filepath.Join(dir, "plain.key")
	if err := cmdKEK([]string{"unseal", "--key", "cred:master.key", "--out", back}); err != nil {
		t.Fatal(err)
	}
	if again, err := crypto.LoadKEK("file:" + back); err != nil || again.ID() != kr.ID() {
		t.Fatalf("unsealed copy: %v", err)
	}
	if err := cmdKEK([]string{"unseal", "--key", "cred:master.key", "--out", back}); err == nil {
		t.Fatal("unseal overwrote its output")
	}

	// Doctor from a shell (no $CREDENTIALS_DIRECTORY) warns and skips the
	// database; inside the unit it opens the key.
	var buf bytes.Buffer
	d := newDoctor(&buf)
	if !d.checkKey(&config.Config{MasterKey: "cred:master.key"}, true) || d.problems != 0 {
		t.Fatalf("doctor in unit:\n%s", buf.String())
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	buf.Reset()
	d = newDoctor(&buf)
	if d.checkKey(&config.Config{MasterKey: "cred:master.key"}, true) || d.warnings != 1 || !strings.Contains(buf.String(), "systemd-run") {
		t.Fatalf("doctor from shell:\n%s", buf.String())
	}
}

// TestKEKSealRefuses: a sealer that does not give the same key back, another
// installation's database, bad flags and bad credential names write nothing.
func TestKEKSealRefuses(t *testing.T) {
	dir := t.TempDir()
	cfgPath, keyPath, _ := initInstall(t, dir)
	_, _, otherDB := initInstall(t, filepath.Join(dir, "other"))

	out := filepath.Join(dir, "master.cred")
	fakeCreds(t, true)
	if err := cmdKEK([]string{"seal", "--to", "systemd-creds", "--config", cfgPath, "--out", out}); err == nil ||
		!strings.Contains(err.Error(), "same key") {
		t.Fatalf("corrupt round trip: %v", err)
	}
	fakeCreds(t, false)
	if err := cmdKEK([]string{"seal", "--to", "systemd-creds", "--key", "file:" + keyPath, "--check", otherDB, "--out", out}); err == nil {
		t.Fatal("sealed against another installation's database")
	}
	for _, args := range [][]string{
		{"--to", "tpm", "--out", out},
		{"--to", "systemd-creds"},
		{"--to", "systemd-creds", "--with-key", "pcr7", "--out", out},
		{"--to", "systemd-creds", "--name", "../x", "--out", out},
	} {
		if err := cmdKEK(append([]string{"seal", "--key", "file:" + keyPath}, args...)); err == nil {
			t.Fatalf("accepted %q", args)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a refused seal wrote its output")
	}
	if !crypto.DPAPIAvailable {
		if err := cmdKEK([]string{"seal", "--to", "dpapi", "--key", "file:" + keyPath, "--out", out}); err == nil {
			t.Fatal("dpapi sealed off Windows")
		}
	}
}
