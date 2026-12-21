package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func runOK(t *testing.T, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(args, &out, &errb); code != 0 {
		t.Fatalf("ceci-license %s: exit %d: %s", strings.Join(args, " "), code, errb.String())
	}
	return out.String()
}

func runFail(t *testing.T, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(args, &out, &errb); code == 0 {
		t.Fatalf("ceci-license %s: expected failure, got: %s", strings.Join(args, " "), out.String())
	}
	return errb.String()
}

func TestKeygenSignVerify(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	runOK(t, "keygen", "--out", keys)
	keyPath, pqPath := filepath.Join(keys, keyFile), filepath.Join(keys, pqKeyFile)
	trustPath := filepath.Join(keys, trustFile)

	if runtime.GOOS != "windows" { // Windows has no Unix file modes
		for _, p := range []string{keyPath, pqPath} {
			st, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode().Perm() != 0o600 {
				t.Fatalf("%s: mode %v, want 0600", p, st.Mode().Perm())
			}
		}
	}
	// keygen never overwrites a key.
	if msg := runFail(t, "keygen", "--out", keys); !strings.Contains(msg, "refusing to overwrite") {
		t.Fatalf("second keygen: %s", msg)
	}
	// Not even when only one of its files is there, and then it writes nothing.
	half := filepath.Join(dir, "half")
	_ = os.MkdirAll(half, 0o700)
	_ = os.WriteFile(filepath.Join(half, trustFile), []byte("x"), 0o644)
	runFail(t, "keygen", "--out", half)
	if l, _ := os.ReadDir(half); len(l) != 1 {
		t.Fatalf("a refused keygen left %d files", len(l))
	}

	payload := filepath.Join(dir, "payload.json")
	if err := os.WriteFile(payload, []byte(`{"v":1,"license_id":"LIC-CLI-1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	lic := filepath.Join(dir, "test.cecilic")
	runOK(t, "sign", "--key", keyPath, "--key", pqPath, "--out", lic, payload)
	runFail(t, "sign", "--key", keyPath, "--key", pqPath, "--out", lic, payload) // no overwrite
	runFail(t, "sign", "--key", keyPath, "--key", keyPath, payload)              // the same key twice

	// One signature is not enough.
	for i, k := range []string{keyPath, pqPath} {
		one := filepath.Join(dir, fmt.Sprintf("one-%d.cecilic", i))
		runOK(t, "sign", "--key", k, "--out", one, payload)
		if msg := runFail(t, "verify", "--keys", trustPath, one); !strings.Contains(msg, "missing the required signature") {
			t.Fatalf("signed only with %s: %s", k, msg)
		}
	}

	if out := runOK(t, "verify", "--keys", trustPath, lic); !strings.Contains(out, "LIC-CLI-1") {
		t.Fatalf("verify output: %s", out)
	}
	if out := runOK(t, "inspect", lic); !strings.Contains(out, "NOT VERIFIED") {
		t.Fatalf("inspect must say it did not verify: %s", out)
	}

	// The license cannot be verified as an artifact attestation (the trust file is for licenses, too).
	runFail(t, "verify", "--keys", trustPath, "--context", "ceci-artifact-v1", lic)

	// A key pair from another keygen does not verify it.
	other := filepath.Join(dir, "other")
	runOK(t, "keygen", "--out", other)
	runFail(t, "verify", "--keys", filepath.Join(other, trustFile), lic)

	// A tampered file fails.
	b, _ := os.ReadFile(lic)
	bad := filepath.Join(dir, "bad.cecilic")
	if err := os.WriteFile(bad, bytes.Replace(b, []byte(`"payload": "ey`), []byte(`"payload": "ez`), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	runFail(t, "verify", "--keys", trustPath, bad)
}

func TestSignRejectsNonJSON(t *testing.T) {
	dir := t.TempDir()
	runOK(t, "keygen", "--out", dir)
	p := filepath.Join(dir, "p.txt")
	_ = os.WriteFile(p, []byte("not json"), 0o644)
	runFail(t, "sign", "--key", filepath.Join(dir, keyFile), p)
}

func TestUsage(t *testing.T) {
	runFail(t)
	runFail(t, "nope")
	runFail(t, "verify", "x")
	runFail(t, "sign")
}
