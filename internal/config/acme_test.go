package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTLSACME(t *testing.T) {
	for name, c := range map[string]struct {
		yaml string
		ok   bool
	}{
		"complete":     {"tls: {acme: {account: ' le ', names: [ceci.example.com]}}", true},
		"no names":     {"tls: {acme: {account: le}}", false},
		"no account":   {"tls: {acme: {names: [ceci.example.com]}}", false},
		"only solver":  {"tls: {acme: {solver: dns}}", false},
		"and internal": {"tls: {internal: true, acme: {account: le, names: [ceci.example.com]}}", false},
		"and own file": {"tls: {cert_file: a, key_file: b, acme: {account: le, names: [ceci.example.com]}}", false},
	} {
		p := filepath.Join(t.TempDir(), "ceci.yaml")
		os.WriteFile(p, []byte(c.yaml), 0o600)
		cfg, _, err := Load(p)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil && (cfg.TLS.ACME.Account != "le" || !cfg.TLS.Enabled()) {
			t.Errorf("%s: %+v", name, cfg.TLS.ACME)
		}
	}
	t.Setenv("CECI_TLS_ACME_ACCOUNT", "le")
	t.Setenv("CECI_TLS_ACME_NAMES", "a.example.com, b.example.com")
	p := filepath.Join(t.TempDir(), "ceci.yaml")
	os.WriteFile(p, nil, 0o600)
	if cfg, _, err := Load(p); err != nil || len(cfg.TLS.ACME.Names) != 2 || cfg.TLS.ACME.Names[1] != "b.example.com" {
		t.Errorf("from the environment: %v", err)
	}
}
