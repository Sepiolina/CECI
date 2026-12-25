package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFeatures(t *testing.T) {
	load := func(yaml string) (*Config, error) {
		p := filepath.Join(t.TempDir(), "ceci.yaml")
		os.WriteFile(p, []byte(yaml), 0o600)
		c, _, err := Load(p)
		return c, err
	}
	if c, err := load("features:\n  # passkeys: false\n"); err != nil || len(c.Features) != 0 {
		t.Fatalf("nothing set: %v", err)
	}
	if _, err := load("features: {passkey: false}"); err == nil {
		t.Fatal("a misspelled feature was accepted")
	}
	t.Setenv("CECI_FEATURES_ACME", "false")
	t.Setenv("CECI_FEATURES_PASSKEYS", "true")
	c, err := load("features: {passkeys: false, fleet: false}")
	if err != nil || len(c.Features) != 3 || !c.Features["passkeys"] || c.Features["fleet"] || c.Features["acme"] {
		t.Fatalf("file and environment: %v", err)
	}
	t.Setenv("CECI_FEATURES_FLEET", "off")
	if _, err := load(""); err == nil {
		t.Fatal("an unreadable value was ignored")
	}
}
