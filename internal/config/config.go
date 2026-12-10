// Package config loads ceci.yaml and environment variable overrides.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration is a time.Duration that also accepts a "d" (day) suffix in YAML, e.g. "365d".
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseDuration(n.Value)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (d Duration) MarshalYAML() (any, error) { return FormatDuration(time.Duration(d)), nil }

// ParseDuration parses Go durations plus a day suffix ("7d", "1d12h"). "0" and "" mean zero.
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, nil
	}
	var total time.Duration
	if i := strings.Index(s, "d"); i > 0 {
		days, err := strconv.Atoi(s[:i])
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		total = time.Duration(days) * 24 * time.Hour
		s = s[i+1:]
		if s == "" {
			return total, nil
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return total + d, nil
}

// FormatDuration prints compact durations: "7d", "1d12h", "30m", "1h30m", "45s". Zero is "0".
func FormatDuration(d time.Duration) string {
	if d == 0 {
		return "0"
	}
	if d < time.Second {
		return d.String()
	}
	var b strings.Builder
	for _, u := range []struct {
		n time.Duration
		s string
	}{{24 * time.Hour, "d"}, {time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}} {
		if d >= u.n {
			fmt.Fprintf(&b, "%d%s", d/u.n, u.s)
			d %= u.n
		}
	}
	return b.String()
}

type Config struct {
	DataDir        string      `yaml:"data_dir"`
	Listen         string      `yaml:"listen"`
	PublicURL      string      `yaml:"public_url"`
	TrustedProxies []string    `yaml:"trusted_proxies"`
	TLS            TLSConfig   `yaml:"tls"`
	MasterKey      string      `yaml:"master_key"`
	Auth           AuthConfig  `yaml:"auth"`
	Audit          AuditConfig `yaml:"audit"`
	KV             KVConfig    `yaml:"kv"`
	LogLevel       string      `yaml:"log_level"`
}

type TLSConfig struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type AuthConfig struct {
	SessionTTL Duration `yaml:"session_ttl"`
}

type AuditConfig struct {
	Reads            string          `yaml:"reads"` // sampled | all | none
	ReadSampleWindow Duration        `yaml:"read_sample_window"`
	Retention        RetentionConfig `yaml:"retention"`
	MaxRows          int             `yaml:"max_rows"`
	Stream           string          `yaml:"stream"` // none | stdout | file:/path
}

type RetentionConfig struct {
	Events Duration `yaml:"events"` // writes, auth, denials, reveals
	Reads  Duration `yaml:"reads"`  // sampled service reads
}

type KVConfig struct {
	SweepInterval Duration `yaml:"sweep_interval"`
	MaxValueSize  int      `yaml:"max_value_size"`
}

func Default() *Config {
	return &Config{
		DataDir:        "./data",
		Listen:         "127.0.0.1:8080",
		TrustedProxies: []string{"127.0.0.1/32", "::1/128"},
		Auth:           AuthConfig{SessionTTL: Duration(7 * 24 * time.Hour)},
		Audit: AuditConfig{
			Reads:            "sampled",
			ReadSampleWindow: Duration(10 * time.Minute),
			Retention: RetentionConfig{
				Events: Duration(365 * 24 * time.Hour),
				Reads:  Duration(30 * 24 * time.Hour),
			},
			Stream: "none",
		},
		KV:       KVConfig{SweepInterval: Duration(30 * time.Second), MaxValueSize: 1 << 20},
		LogLevel: "info",
	}
}

// Load reads the config file at path. If path is empty it tries ./ceci.yaml and
// /etc/ceci/ceci.yaml, and falls back to defaults if neither exists.
// Environment variables (CECI_*) override file values.
func Load(path string) (*Config, string, error) {
	cfg := Default()
	if path == "" {
		for _, p := range []string{"ceci.yaml", "/etc/ceci/ceci.yaml"} {
			if _, err := os.Stat(p); err == nil {
				path = p
				break
			}
		}
	}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, "", err
		}
		if err := yaml.Unmarshal(b, cfg); err != nil {
			return nil, "", fmt.Errorf("parse %s: %w", path, err)
		}
	}
	applyEnv(cfg)
	if cfg.MasterKey == "" {
		cfg.MasterKey = "file:" + filepath.Join(cfg.DataDir, "master.key")
	}
	return cfg, path, cfg.Validate()
}

func applyEnv(c *Config) {
	set := func(name string, dst *string) {
		if v, ok := os.LookupEnv(name); ok && v != "" {
			*dst = v
		}
	}
	set("CECI_DATA_DIR", &c.DataDir)
	set("CECI_LISTEN", &c.Listen)
	set("CECI_PUBLIC_URL", &c.PublicURL)
	set("CECI_TLS_CERT_FILE", &c.TLS.CertFile)
	set("CECI_TLS_KEY_FILE", &c.TLS.KeyFile)
	set("CECI_LOG_LEVEL", &c.LogLevel)
	if v := os.Getenv("CECI_MASTER_KEY_FILE"); v != "" {
		c.MasterKey = "file:" + v
	}
	if os.Getenv("CECI_MASTER_KEY") != "" {
		c.MasterKey = "env:CECI_MASTER_KEY"
	}
}

func (c *Config) Validate() error {
	switch c.Audit.Reads {
	case "sampled", "all", "none":
	default:
		return errors.New("audit.reads must be sampled, all or none")
	}
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return errors.New("tls.cert_file and tls.key_file must be set together")
	}
	if c.KV.SweepInterval.D() < time.Second {
		c.KV.SweepInterval = Duration(time.Second)
	}
	if c.KV.MaxValueSize <= 0 {
		c.KV.MaxValueSize = 1 << 20
	}
	if c.Audit.ReadSampleWindow.D() <= 0 {
		c.Audit.ReadSampleWindow = Duration(10 * time.Minute)
	}
	return nil
}

func (c *Config) DBPath() string { return filepath.Join(c.DataDir, "ceci.db") }

// Example is written by `ceci init`.
const Example = `# CECI configuration. Every key can also be set via CECI_* environment variables.
data_dir: %s
listen: 127.0.0.1:8080          # use 0.0.0.0:8443 with TLS below to expose it
# public_url: https://ceci.internal:8443
trusted_proxies: ["127.0.0.1/32", "::1/128"]   # X-Forwarded-For is only honoured from these

tls:                            # leave empty for plain HTTP (localhost only, please)
  cert_file: ""
  key_file: ""

master_key: file:%s             # or env:CECI_MASTER_KEY

auth:
  session_ttl: 7d

audit:
  reads: sampled                # sampled | all | none
  read_sample_window: 10m
  retention:
    events: 365d                # writes, logins, denials, secret reveals
    reads: 30d                  # sampled service reads
  max_rows: 0                   # 0 = no cap
  stream: none                  # none | stdout | file:/var/log/ceci/audit.jsonl

kv:
  sweep_interval: 30s
  max_value_size: 1048576
`
