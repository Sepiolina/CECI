package crypto

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCredKeySource(t *testing.T) {
	dir := t.TempDir()
	key := RandomBytes(KEKSize)
	if err := os.WriteFile(filepath.Join(dir, "master.key"), EncodeKEK(key), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if _, err := LoadKEKBytes("cred:master.key"); err == nil || !strings.Contains(err.Error(), "CREDENTIALS_DIRECTORY") {
		t.Fatalf("no credentials directory: %v", err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	got, err := LoadKEKBytes("cred:master.key")
	if err != nil || string(got) != string(key) {
		t.Fatalf("cred: %v", err)
	}
	for _, bad := range []string{"cred:", "cred:../master.key", "cred:a/b", `cred:a\b`, "cred:..", "cred:missing"} {
		if _, err := LoadKEKBytes(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	for spec, want := range map[string]string{"file:/x": "file", "env:X": "env", "cred:m": "cred", "dpapi:C:\\k": "dpapi", "x": "unknown"} {
		if KeySource(spec) != want {
			t.Errorf("KeySource(%s) = %s", spec, KeySource(spec))
		}
	}
	if _, err := LoadKEKBytes("vault:x"); err == nil {
		t.Error("unknown spec accepted")
	}
}

func TestDPAPIFileFormat(t *testing.T) {
	for _, bad := range []string{"", "hello", "ceci-dpapi-v1:", "ceci-dpapi-v1:user:AAAA", "ceci-dpapi-v1:machine:!!", "ceci-dpapi-v1:machine:"} {
		if _, err := UnsealDPAPI([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if s, err := DPAPIScope([]byte("ceci-dpapi-v1:service:AAAA\n")); err != nil || s != "service" {
		t.Fatalf("scope: %s %v", s, err)
	}
	if _, err := SealDPAPI([]byte("k"), "user"); err == nil {
		t.Error("unknown scope accepted")
	}
	if !DPAPIAvailable {
		if _, err := SealDPAPI([]byte("k"), DPAPIMachine); err == nil {
			t.Error("DPAPI sealed off Windows")
		}
	}
}
