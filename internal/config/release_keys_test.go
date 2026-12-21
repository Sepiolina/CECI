package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReleaseKeys(t *testing.T) {
	load := func(yaml string) (string, error) {
		p := filepath.Join(t.TempDir(), "ceci.yaml")
		if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		c, _, err := Load(p)
		if err != nil {
			return "", err
		}
		return c.PKI.ReleaseKeys, nil
	}
	for yaml, want := range map[string]string{
		"data_dir: ./d\n":                         "hybrid",
		"pki: {release_keys: \"\"}\n":             "hybrid",
		"pki: {release_keys: ed25519}\n":          "ed25519",
		"pki: {crl_distribution_points: false}\n": "hybrid",
	} {
		if got, err := load(yaml); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", yaml, got, err, want)
		}
	}
	if _, err := load("pki: {release_keys: rsa}\n"); err == nil {
		t.Error("an unknown value was accepted")
	}
	t.Setenv("CECI_PKI_RELEASE_KEYS", "ed25519")
	if got, _ := load("data_dir: ./d\n"); got != "ed25519" {
		t.Errorf("from the environment: %q", got)
	}
}
