// Package config loads ceci.yaml and environment variable overrides.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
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
	DataDir        string        `yaml:"data_dir"`
	Listen         string        `yaml:"listen"`
	MTLSListen     string        `yaml:"mtls_listen"`
	PublicURL      string        `yaml:"public_url"`
	TrustedProxies []string      `yaml:"trusted_proxies"`
	TLS            TLSConfig     `yaml:"tls"`
	MasterKey      string        `yaml:"master_key"`
	Auth           AuthConfig    `yaml:"auth"`
	Audit          AuditConfig   `yaml:"audit"`
	KV             KVConfig      `yaml:"kv"`
	PKI            PKIConfig     `yaml:"pki"`
	Inject         InjectConfig  `yaml:"inject"`
	Notify         NotifyConfig  `yaml:"notify"`
	Backup         BackupConfig  `yaml:"backup"`
	Metrics        MetricsConfig `yaml:"metrics"`
	License        LicenseConfig `yaml:"license"`
	ACME           ACMEConfig    `yaml:"acme"`
	LogLevel       string        `yaml:"log_level"`
	// Features fixes optional features on or off (see Features below). One
	// that is not named here is on, and an owner can turn it off in the web app.
	Features map[string]bool `yaml:"features"`
}

// Features are the optional parts of CECI that can be turned off, with what
// people call them.
var Features = map[string]string{
	"passkeys":         "Passkey sign-in",
	"backup_downloads": "Downloading backups",
	"acme":             "Ordering public certificates (ACME)",
	"code_signing":     "Code signing",
	"fleet":            "Fleet enrollment",
}

// ACMEConfig is about ordering public certificates (RFC-007).
type ACMEConfig struct {
	// HTTPListen is an optional plain-HTTP listener (usually ":80") that
	// answers only ACME http-01 challenges and redirects everything else to
	// public_url. Without it, challenges are answered on listen.
	HTTPListen string `yaml:"http_listen"`
}

// LicenseConfig is about signed license files (RFC-005 section 4.5).
type LicenseConfig struct {
	// TrustBundle is a ceci-trust/v1 JSON file with the vendor public keys
	// that may sign licenses. It is honoured only by builds without
	// compiled-in vendor keys (community and self-built binaries).
	TrustBundle string `yaml:"trust_bundle"`
}

type TLSConfig struct {
	CertFile string `yaml:"cert_file"` // your own server certificate for `listen`
	KeyFile  string `yaml:"key_file"`
	// Internal serves `listen` over HTTPS with a certificate from CECI's own CA.
	Internal bool `yaml:"internal"`
	// Hosts are extra DNS names / IPs for CECI's own server certificate.
	Hosts []string `yaml:"hosts"`
	// ACME serves `listen` over HTTPS with a certificate from a public CA.
	ACME TLSACMEConfig `yaml:"acme"`
	// ClientAuth for the mTLS listener: optional (tokens still work) or require.
	ClientAuth string `yaml:"client_auth"`
	// PostQuantum is the key exchange policy of CECI's HTTPS listeners:
	// "prefer" offers hybrid ML-KEM (post-quantum) key exchange first and still
	// accepts classical clients; "require" accepts only TLS 1.3 with hybrid ML-KEM.
	PostQuantum string `yaml:"post_quantum"`
}

// TLSACMEConfig orders CECI's own certificate for `listen` (RFC-007 section 4.5).
type TLSACMEConfig struct {
	Account string   `yaml:"account"` // an ACME account made in CECI
	Names   []string `yaml:"names"`   // DNS names people use to reach CECI
	Solver  string   `yaml:"solver"`  // "" = http-01, answered by CECI
	Profile string   `yaml:"profile"` // CA profile; "" = tlsserver when offered
}

// Enabled reports whether tls.acme is set.
func (a TLSACMEConfig) Enabled() bool { return a.Account != "" || len(a.Names) > 0 }

// Enabled reports whether `listen` is served over HTTPS.
func (t TLSConfig) Enabled() bool { return t.Internal || t.CertFile != "" || t.ACME.Enabled() }

type PKIConfig struct {
	DefaultTTL Duration `yaml:"default_ttl"` // leaf certificates
	ServerTTL  Duration `yaml:"server_ttl"`  // CECI's own server certificate
	// CRLDistributionPoints puts the issuer's CRL URL (under public_url) in
	// new leaf certificates. Default on when public_url is set; turn it off
	// if clients that check revocation cannot reach public_url.
	CRLDistributionPoints *bool `yaml:"crl_distribution_points"`
	// ReleaseKeys is what a new release key set holds: "hybrid" (Ed25519 and
	// ML-DSA-65, both must verify) or "ed25519", for verifiers that cannot
	// check ML-DSA-65 yet. It changes nothing until the keys are rotated.
	ReleaseKeys string `yaml:"release_keys"`
}

// CRLDPEnabled: the CRL URL goes into new leaves.
func (p PKIConfig) CRLDPEnabled() bool {
	return p.CRLDistributionPoints == nil || *p.CRLDistributionPoints
}

type InjectConfig struct {
	// AllowedDirs limits where file bindings may write. Default: <data_dir>/out.
	AllowedDirs []string `yaml:"allowed_dirs"`
	// AllowHooks lets bindings run a reload command after writing files.
	AllowHooks bool `yaml:"allow_hooks"`
}

type NotifyConfig struct {
	CertExpiryDays []int     `yaml:"cert_expiry_days"`
	Webhooks       []Webhook `yaml:"webhooks"`
}

type Webhook struct {
	URL    string `yaml:"url" json:"url"`
	Format string `yaml:"format" json:"format"` // json | slack | discord | ntfy
}

type AuthConfig struct {
	SessionTTL Duration `yaml:"session_ttl"`
	// LocalLogin allows signing in with a CECI password. When false (once OIDC
	// works), only owners can still use a password: the break-glass account.
	LocalLogin *bool `yaml:"local_login"`
	// TOTP is two-factor sign-in with an authenticator app for password
	// users: "optional" (each user decides) or "required" (users without it
	// must set it up right after signing in). OIDC users use their provider's.
	TOTP string     `yaml:"totp"`
	OIDC OIDCConfig `yaml:"oidc"`
	// JWT is the signing of short-lived tokens for downstream services
	// (POST /v1/auth/token, RFC-005 section 6).
	JWT JWTConfig `yaml:"jwt"`
}

// JWTConfig controls the JWT signing keys. A new key is published in the
// JWKS 24 hours before it signs, so rotate_every must be at least 2 days.
type JWTConfig struct {
	RotateEvery Duration `yaml:"rotate_every"`
}

// LocalLoginEnabled reports whether every user may sign in with a password.
func (a AuthConfig) LocalLoginEnabled() bool { return a.LocalLogin == nil || *a.LocalLogin }

// OIDCConfig is sign-in through an OpenID Connect provider (Keycloak,
// Authentik, Zitadel, Dex, Google, Entra ID, ...).
type OIDCConfig struct {
	Enabled bool   `yaml:"enabled"`
	Name    string `yaml:"name"` // shown on the button: "Sign in with <name>"
	Issuer  string `yaml:"issuer"`
	// ClientID and ClientSecret of CECI's client at the provider. The secret
	// can be given as env:VAR or file:/path instead of the value.
	ClientID     string   `yaml:"client_id"`
	ClientSecret string   `yaml:"client_secret"`
	Scopes       []string `yaml:"scopes"`
	// RedirectURL defaults to <public_url>/v1/auth/oidc/callback.
	RedirectURL string `yaml:"redirect_url"`
	// UsernameClaim names new users; default preferred_username, then email.
	UsernameClaim string `yaml:"username_claim"`
	GroupsClaim   string `yaml:"groups_claim"`
	// AllowedDomains, when set, admit only verified e-mail addresses in them.
	AllowedDomains []string `yaml:"allowed_domains"`
	// AllowedGroups, when set, admit only members of at least one of them.
	AllowedGroups []string `yaml:"allowed_groups"`
	// GroupBindings give the members of a provider group CECI roles, e.g.
	// ceci-admins: [{role: admin, scope: "**"}]. They are refreshed at every sign-in.
	GroupBindings map[string][]RoleBinding `yaml:"group_bindings"`
}

type RoleBinding struct {
	Role  string `yaml:"role" json:"role"`
	Scope string `yaml:"scope" json:"scope"`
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

// MetricsConfig is the Prometheus endpoint /metrics.
type MetricsConfig struct {
	Enabled bool `yaml:"enabled"`
	// AllowCIDRs may scrape without a token. Others need a token with read
	// on "metrics" (bind a service as viewer with scope metrics).
	AllowCIDRs []string `yaml:"allow_cidrs"`
}

// BackupConfig is when and where CECI copies its database by itself.
type BackupConfig struct {
	// Schedule is a cron expression ("0 3 * * *" = 03:00 every day), or "off".
	Schedule string `yaml:"schedule"`
	// Dir holds the copies. Default <data_dir>/backups; better on another disk.
	Dir string `yaml:"dir"`
	// Keep is how many copies to keep; older ones are removed. 0 keeps all.
	Keep int `yaml:"keep"`
}

type KVConfig struct {
	SweepInterval Duration `yaml:"sweep_interval"`
	MaxValueSize  int      `yaml:"max_value_size"`
	// AllowUnencrypted lets new collections store values without encryption.
	// Off by default: every value at rest is AES-256-GCM encrypted.
	AllowUnencrypted bool `yaml:"allow_unencrypted"`
}

func Default() *Config {
	return &Config{
		DataDir:        "./data",
		Listen:         "127.0.0.1:8080",
		MTLSListen:     "127.0.0.1:8443",
		TLS:            TLSConfig{ClientAuth: "optional", PostQuantum: "prefer"},
		PKI:            PKIConfig{DefaultTTL: Duration(90 * 24 * time.Hour), ServerTTL: Duration(90 * 24 * time.Hour), ReleaseKeys: "hybrid"},
		Inject:         InjectConfig{AllowHooks: true},
		Notify:         NotifyConfig{CertExpiryDays: []int{30, 7, 1}},
		Backup:         BackupConfig{Schedule: "0 3 * * *", Keep: 14},
		Metrics:        MetricsConfig{Enabled: true, AllowCIDRs: []string{"127.0.0.1/32", "::1/128"}},
		TrustedProxies: []string{"127.0.0.1/32", "::1/128"},
		Auth:           AuthConfig{SessionTTL: Duration(7 * 24 * time.Hour), JWT: JWTConfig{RotateEvery: Duration(7 * 24 * time.Hour)}},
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
		// A mistyped key is an error: ignored, it would silently leave a
		// security setting off. An empty file is fine.
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
			return nil, "", fmt.Errorf("parse %s: %w", path, err)
		}
	}
	applyEnv(cfg)
	if err := applyFeatureEnv(cfg); err != nil {
		return nil, "", err
	}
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
	set("CECI_MTLS_LISTEN", &c.MTLSListen)
	set("CECI_PUBLIC_URL", &c.PublicURL)
	set("CECI_TLS_CERT_FILE", &c.TLS.CertFile)
	set("CECI_TLS_POST_QUANTUM", &c.TLS.PostQuantum)
	set("CECI_TLS_ACME_ACCOUNT", &c.TLS.ACME.Account)
	set("CECI_TLS_ACME_SOLVER", &c.TLS.ACME.Solver)
	set("CECI_TLS_ACME_PROFILE", &c.TLS.ACME.Profile)
	set("CECI_ACME_HTTP_LISTEN", &c.ACME.HTTPListen)
	if v := os.Getenv("CECI_TLS_ACME_NAMES"); v != "" {
		c.TLS.ACME.Names = nil
		for _, h := range strings.Split(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				c.TLS.ACME.Names = append(c.TLS.ACME.Names, h)
			}
		}
	}
	set("CECI_AUTH_OIDC_ISSUER", &c.Auth.OIDC.Issuer)
	set("CECI_AUTH_OIDC_CLIENT_ID", &c.Auth.OIDC.ClientID)
	set("CECI_AUTH_OIDC_CLIENT_SECRET", &c.Auth.OIDC.ClientSecret)
	set("CECI_BACKUP_SCHEDULE", &c.Backup.Schedule)
	set("CECI_BACKUP_DIR", &c.Backup.Dir)
	set("CECI_TLS_KEY_FILE", &c.TLS.KeyFile)
	set("CECI_LOG_LEVEL", &c.LogLevel)
	set("CECI_PKI_RELEASE_KEYS", &c.PKI.ReleaseKeys)
	set("CECI_LICENSE_TRUST_BUNDLE", &c.License.TrustBundle)
	// For containers: HTTPS with CECI's own CA, and the names it should cover.
	if v := strings.ToLower(os.Getenv("CECI_TLS_INTERNAL")); v != "" {
		c.TLS.Internal = v == "true" || v == "1" || v == "yes"
	}
	if v := os.Getenv("CECI_TLS_HOSTS"); v != "" {
		c.TLS.Hosts = nil
		for _, h := range strings.Split(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				c.TLS.Hosts = append(c.TLS.Hosts, h)
			}
		}
	}
	if v := os.Getenv("CECI_METRICS_ALLOW_CIDRS"); v != "" {
		c.Metrics.AllowCIDRs = nil
		for _, h := range strings.Split(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				c.Metrics.AllowCIDRs = append(c.Metrics.AllowCIDRs, h)
			}
		}
	}
	if v := os.Getenv("CECI_MASTER_KEY_FILE"); v != "" {
		c.MasterKey = "file:" + v
	}
	if os.Getenv("CECI_MASTER_KEY") != "" {
		c.MasterKey = "env:CECI_MASTER_KEY"
	}
}

// applyFeatureEnv reads CECI_FEATURES_PASSKEYS=false and the like. A value it
// cannot read is an error: ignoring it would leave the feature on.
func applyFeatureEnv(c *Config) error {
	for name := range Features {
		key := "CECI_FEATURES_" + strings.ToUpper(name)
		v := os.Getenv(key)
		if v == "" {
			continue
		}
		on, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("%s must be true or false", key)
		}
		if c.Features == nil {
			c.Features = map[string]bool{}
		}
		c.Features[name] = on
	}
	return nil
}

func (c *Config) Validate() error {
	for name := range c.Features {
		if _, ok := Features[name]; !ok {
			return fmt.Errorf("features: there is no feature %q; use %s", name, strings.Join(slices.Sorted(maps.Keys(Features)), ", "))
		}
	}
	if c.ACME.HTTPListen != "" {
		if _, _, err := net.SplitHostPort(c.ACME.HTTPListen); err != nil {
			return fmt.Errorf("acme.http_listen must be host:port (for example :80): %v", err)
		}
		if c.ACME.HTTPListen == c.Listen || c.ACME.HTTPListen == c.MTLSListen {
			return errors.New("acme.http_listen must be a port of its own, not listen or mtls_listen")
		}
	}
	if c.MasterKey != "" {
		src, rest, _ := strings.Cut(c.MasterKey, ":")
		switch src {
		case "file", "env", "cred", "dpapi":
			if rest == "" {
				return fmt.Errorf("master_key %s: needs a value after the colon", src+":")
			}
		default:
			return errors.New("master_key must be file:PATH, env:VAR, cred:NAME (systemd credential) or dpapi:PATH (Windows)")
		}
	}
	switch c.Audit.Reads {
	case "sampled", "all", "none":
	default:
		return errors.New("audit.reads must be sampled, all or none")
	}
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return errors.New("tls.cert_file and tls.key_file must be set together")
	}
	if c.MTLSListen == "off" || c.MTLSListen == "none" {
		c.MTLSListen = ""
	}
	switch c.TLS.ClientAuth {
	case "":
		c.TLS.ClientAuth = "optional"
	case "optional", "require":
	default:
		return errors.New("tls.client_auth must be optional or require")
	}
	switch c.TLS.PostQuantum {
	case "":
		c.TLS.PostQuantum = "prefer"
	case "prefer", "require":
	default:
		return errors.New("tls.post_quantum must be prefer or require")
	}
	switch c.PKI.ReleaseKeys {
	case "":
		c.PKI.ReleaseKeys = "hybrid"
	case "hybrid", "ed25519":
	default:
		return errors.New("pki.release_keys must be hybrid or ed25519")
	}
	if o := &c.Auth.OIDC; o.Enabled {
		if o.Issuer == "" || o.ClientID == "" {
			return errors.New("auth.oidc needs issuer and client_id")
		}
		if len(o.Scopes) == 0 {
			o.Scopes = []string{"openid", "profile", "email"}
		}
		if o.GroupsClaim == "" {
			o.GroupsClaim = "groups"
		}
		if o.Name == "" {
			o.Name = "single sign-on"
		}
	}
	switch c.Auth.TOTP {
	case "":
		c.Auth.TOTP = "optional"
	case "optional", "required":
	default:
		return errors.New("auth.totp must be optional or required")
	}
	if c.Auth.JWT.RotateEvery.D() == 0 {
		c.Auth.JWT.RotateEvery = Duration(7 * 24 * time.Hour)
	}
	if c.Auth.JWT.RotateEvery.D() < 48*time.Hour {
		return errors.New("auth.jwt.rotate_every must be at least 2d (a new key is published 24h before it signs)")
	}
	if !c.Auth.LocalLoginEnabled() && !c.Auth.OIDC.Enabled {
		return errors.New("auth.local_login: false needs auth.oidc.enabled: true, or nobody but owners could sign in")
	}
	if c.TLS.Internal && c.TLS.CertFile != "" {
		return errors.New("set either tls.internal or tls.cert_file, not both")
	}
	a := &c.TLS.ACME // trimmed: compared with the stored certificate later
	a.Account, a.Solver, a.Profile = strings.TrimSpace(a.Account), strings.TrimSpace(a.Solver), strings.TrimSpace(a.Profile)
	if a.Enabled() || a.Solver != "" || a.Profile != "" {
		if a.Account == "" || len(a.Names) == 0 {
			return errors.New("tls.acme needs account (an ACME account made in CECI) and names")
		}
		if c.TLS.Internal || c.TLS.CertFile != "" {
			return errors.New("set only one of tls.internal, tls.cert_file and tls.acme")
		}
	}
	if c.PKI.DefaultTTL.D() <= 0 {
		c.PKI.DefaultTTL = Duration(90 * 24 * time.Hour)
	}
	if c.PKI.ServerTTL.D() <= 0 {
		c.PKI.ServerTTL = Duration(90 * 24 * time.Hour)
	}
	for _, cidr := range c.Metrics.AllowCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("metrics.allow_cidrs: %q is not a CIDR like 10.0.0.0/8", cidr)
		}
	}
	if c.Backup.Dir == "" {
		c.Backup.Dir = filepath.Join(c.DataDir, "backups")
	}
	if c.Backup.Keep < 0 {
		return errors.New("backup.keep cannot be negative")
	}
	if len(c.Inject.AllowedDirs) == 0 {
		c.Inject.AllowedDirs = []string{filepath.Join(c.DataDir, "out")}
	}
	for i, d := range c.Inject.AllowedDirs {
		abs, err := filepath.Abs(d)
		if err != nil {
			return err
		}
		c.Inject.AllowedDirs[i] = abs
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
listen: 127.0.0.1:8080          # web UI + API (plain HTTP unless tls below is set)
mtls_listen: 127.0.0.1:8443     # HTTPS for services, with client certificates (mTLS); "off" to disable
# public_url: https://ceci.internal:8443
trusted_proxies: ["127.0.0.1/32", "::1/128"]   # X-Forwarded-For is only honoured from these

tls:
  internal: false               # true: serve listen over HTTPS with a certificate from CECI's own CA
  cert_file: ""                 # or your own certificate for listen
  key_file: ""
  # acme:                       # or a certificate from a public CA such as Let's Encrypt (docs/guides/acme.md)
  #   account: letsencrypt      # an ACME account made in Settings -> ACME
  #   names: [ceci.example.com]
  #   solver: ""                # a dns-01 solver; empty: http-01, which needs acme.http_listen ":80"
  hosts: []                     # extra names/IPs for CECI's server certificate, e.g. [ceci.internal, 10.0.0.5]
  client_auth: optional         # mTLS listener: optional (tokens also accepted) | require
  post_quantum: prefer          # prefer: hybrid ML-KEM key exchange first, classical still accepted | require: TLS 1.3 + ML-KEM only

pki:
  default_ttl: 90d              # issued certificates
  server_ttl: 90d               # CECI's own server certificate (renewed automatically)
  crl_distribution_points: true # new certificates name their CRL under public_url (only when public_url is set)
  release_keys: hybrid          # new release keys: Ed25519 + ML-DSA-65; ed25519 if a verifier cannot check ML-DSA-65

inject:
  allowed_dirs: []              # where certificate files may be written; default <data_dir>/out
  allow_hooks: true             # allow reload commands (e.g. "pm2 reload api") after writing

acme:
  http_listen: ""               # e.g. ":80": answers ACME http-01 challenges for public certificates (RFC-007)

notify:
  cert_expiry_days: [30, 7, 1]  # editable in Settings → Notifications
  webhooks: []                  # - { url: https://hooks.slack.com/..., format: slack }   (json | slack | discord | ntfy)

master_key: file:%s             # or env:CECI_MASTER_KEY; seal it with: ceci kek seal

auth:
  session_ttl: 7d
  local_login: true             # false once OIDC works: then only owners can use a password (break-glass)
  totp: optional                # two-factor sign-in with an authenticator app: optional | required
  oidc:
    enabled: false
    name: Keycloak              # the button says "Sign in with Keycloak"
    issuer: https://auth.example.com/realms/main
    client_id: ceci
    client_secret: env:CECI_OIDC_SECRET   # or file:/path, or the value itself
    scopes: [openid, profile, email, groups]
    # redirect_url: https://ceci.example.com/v1/auth/oidc/callback   (default: public_url + that path)
    groups_claim: groups
    allowed_domains: []         # e.g. [example.com]: only verified addresses there
    allowed_groups: []          # e.g. [ceci-users]: only members may sign in
    group_bindings:             # provider group -> CECI roles, refreshed at every sign-in
      # ceci-admins: [{role: admin, scope: "**"}]
      # devs:        [{role: editor, scope: "proj/shop/env/dev/**"}]
  jwt:
    rotate_every: 7d            # signing key for POST /v1/auth/token; published in /.well-known/jwks.json 24h ahead

audit:
  reads: sampled                # sampled | all | none
  read_sample_window: 10m
  retention:
    events: 365d                # writes, logins, denials, secret reveals
    reads: 30d                  # sampled service reads
  max_rows: 0                   # 0 = no cap
  stream: none                  # none | stdout | file:/var/log/ceci/audit.jsonl

metrics:
  enabled: true                 # Prometheus metrics at /metrics: counts and names only, never values
  allow_cidrs: ["127.0.0.1/32", "::1/128"]   # may scrape without a token; others need a token with read on "metrics"

backup:
  schedule: "0 3 * * *"         # cron: minute hour day month weekday (here 03:00 daily); "off" to disable
  dir: ""                       # default <data_dir>/backups; another disk or a synced folder is safer
  keep: 14                      # newest copies to keep (0 = all)
  # Backups are encrypted with the master key: keep a copy of master.key somewhere else too.

features:                       # optional parts: all on unless turned off, here or in Settings -> Features
  # passkeys: false             # one named here is fixed: the web app can no longer change it
  # backup_downloads: false
  # acme: false
  # code_signing: false
  # fleet: false

license:
  # trust_bundle: /etc/ceci/vendor-keys.json   # vendor keys for license files; only used by builds without built-in keys

kv:
  sweep_interval: 30s
  max_value_size: 1048576
  allow_unencrypted: false      # true lets new collections store values unencrypted (not recommended)
`
