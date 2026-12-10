package config

import (
	"fmt"
	"os"
	"path/filepath"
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
	if cfg.DataDir != dir || len(cfg.TrustedProxies) != 2 || cfg.Audit.Retention.Events.D() != 365*24*time.Hour {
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
