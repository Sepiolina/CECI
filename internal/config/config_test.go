package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExampleConfigLoads(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ceci.yaml")
	if err := os.WriteFile(p, []byte(fmt.Sprintf(Example, dir, filepath.Join(dir, "master.key"))), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DataDir != dir || len(cfg.TrustedProxies) != 2 || cfg.Audit.Retention.Events.D() != 365*24*time.Hour ||
		cfg.Auth.JWT.RotateEvery.D() != 7*24*time.Hour {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"7d": 7 * 24 * time.Hour, "1d12h": 36 * time.Hour, "10m": 10 * time.Minute, "0": 0} {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
}

func TestFormatDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{30 * time.Minute: "30m", 36 * time.Hour: "1d12h", 90 * time.Minute: "1h30m", 7 * 24 * time.Hour: "7d", 0: "0"} {
		if got := FormatDuration(d); got != want {
			t.Errorf("%v: got %s want %s", d, got, want)
		}
		if back, _ := ParseDuration(FormatDuration(d)); back != d {
			t.Errorf("roundtrip %v -> %v", d, back)
		}
	}
}

// TestContainerEnv: a container is configured with CECI_* variables only.
func TestContainerEnv(t *testing.T) {
	t.Setenv("CECI_DATA_DIR", t.TempDir())
	t.Setenv("CECI_TLS_INTERNAL", "true")
	t.Setenv("CECI_TLS_HOSTS", "ceci.lan, 10.0.0.5")
	t.Setenv("CECI_METRICS_ALLOW_CIDRS", "10.0.0.0/8")
	t.Chdir(t.TempDir()) // no ceci.yaml here
	c, used, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if used != "" || !c.TLS.Internal || len(c.TLS.Hosts) != 2 || c.TLS.Hosts[1] != "10.0.0.5" || c.Metrics.AllowCIDRs[0] != "10.0.0.0/8" {
		t.Fatalf("env not applied: used=%q tls=%+v metrics=%+v", used, c.TLS, c.Metrics)
	}
	t.Setenv("CECI_METRICS_ALLOW_CIDRS", "nonsense")
	if _, _, err := Load(""); err == nil {
		t.Fatal("a bad CIDR from the environment was accepted")
	}
}

func TestJWTRotateEvery(t *testing.T) {
	c := Default()
	c.Auth.JWT.RotateEvery = 0
	if err := c.Validate(); err != nil || c.Auth.JWT.RotateEvery.D() != 7*24*time.Hour {
		t.Fatalf("default: %v %v", err, c.Auth.JWT.RotateEvery)
	}
	c.Auth.JWT.RotateEvery = Duration(24 * time.Hour)
	if err := c.Validate(); err == nil {
		t.Fatal("rotate_every below 2d must be refused: the next key is published 24h ahead")
	}
	c.Auth.JWT.RotateEvery = Duration(48 * time.Hour)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestMasterKeySpec(t *testing.T) {
	for spec, ok := range map[string]bool{
		"file:/etc/ceci/master.key": true, "env:CECI_MASTER_KEY": true, "cred:master.key": true,
		`dpapi:C:\ProgramData\CECI\master.dpapi`: true, "": true,
		"/etc/ceci/master.key": false, "tpm:0x81000001": false, "cred:": false, "dpapi:": false,
	} {
		cfg := Default()
		cfg.MasterKey = spec
		if err := cfg.Validate(); (err == nil) != ok {
			t.Errorf("%q: %v", spec, err)
		}
	}
}

func TestLoadRefusesUnknownKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ceci.yaml")
	for text, want := range map[string]string{
		"":                               "",
		"# only a comment\n":             "",
		"listen: 127.0.0.1:9000\n":       "",
		"trusted_proxy: [10.0.0.1/32]\n": "trusted_proxy",
		"auth:\n  totpp: required\n":     "totpp",
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := Load(path)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: %v", text, err)
		}
	}
}
