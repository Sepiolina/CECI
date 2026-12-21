// Package agent is `ceci agent`: a long-running mode for other hosts. It holds
// the host's mTLS identity (from `ceci enroll`), renews it before it expires,
// and keeps the files of certificates this service owns up to date locally,
// running a reload command when they change.
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"ceci/internal/certs"
	"ceci/internal/config"
	"ceci/internal/pki"
)

// Config is agent.yaml.
type Config struct {
	// Server is CECI's mTLS address, e.g. https://ceci.internal:8443.
	Server string `yaml:"server"`
	// Identity is the folder `ceci enroll` wrote (cert.pem, key.pem, ca.pem).
	Identity string `yaml:"identity"`
	// RenewBefore: renew when less than this is left: "30%" of the lifetime
	// (default) or a duration like "7d".
	RenewBefore string `yaml:"renew_before"`
	// CheckEvery is how often to look (default 10m).
	CheckEvery config.Duration `yaml:"check_every"`
	// Reload runs after the identity was renewed (optional).
	Reload string `yaml:"reload"`
	// Certs are certificates this service owns in CECI, written to folders here.
	Certs []CertSink `yaml:"certs"`
	// TrustStream follows CECI's trust event stream (RFC-005 section 6.5):
	// a CA rotation renews the identity at once, a revocation of a synced
	// certificate syncs it at once. Needs read on "trust" for this
	// service (for example a viewer binding on "trust"); without it the
	// agent logs once and keeps polling.
	TrustStream bool `yaml:"trust_stream"`
}

// CertSink is one certificate to keep in a local folder.
type CertSink struct {
	Name    string `yaml:"name"`
	Dir     string `yaml:"dir"`
	Owner   string `yaml:"owner"`
	Group   string `yaml:"group"`
	KeyMode string `yaml:"key_mode"`
	Reload  string `yaml:"reload"`
	// ACME: the key is made here and never leaves this host; CECI orders the
	// certificate from the public CA with a CSR (ordered with key_on_host).
	ACME bool `yaml:"acme"`
}

// Example is written by `ceci agent --example`.
const Example = `# ceci agent: keeps this host's certificates from CECI up to date.
server: https://ceci.internal:8443     # CECI's mTLS address
identity: ./tls                       # the folder written by: ceci enroll --out ./tls ...
renew_before: 30%                     # renew when less than 30% of the lifetime is left (or e.g. 7d)
check_every: 10m
reload: ""                            # run after the identity certificate was renewed (optional)
trust_stream: false                   # react at once to CA rotations and revocations (needs read on "trust")
# Short-lived identities (short-client-* profiles) renew at 50% ± 10% of
# their lifetime, whatever renew_before says.

# Certificates this service owns in CECI (issued for it in the web app,
# Certificates -> Issue, "for service"). Each is written to its folder:
# cert.pem, key.pem, fullchain.pem, chain.pem, ca.pem.
certs: []
#  - name: api
#    dir: /etc/nginx/tls/api
#    owner: ""                         # user / group (the agent must run as root to change them)
#    group: ""
#    key_mode: "0600"                  # 0640 lets the group read the key
#    reload: systemctl reload nginx    # run after the files changed
#    acme: false                       # true: ordered in CECI with key_on_host (ACME); the key
#                                      # is made here and never leaves this host
`

// LoadConfig reads and checks agent.yaml. Relative folders are relative to it.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if v := os.Getenv("CECI_SERVER"); v != "" && c.Server == "" {
		c.Server = v
	}
	base := filepath.Dir(path)
	abs := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(base, p)
	}
	if c.Identity == "" {
		c.Identity = "./tls"
	}
	c.Identity = abs(c.Identity)
	for i := range c.Certs {
		c.Certs[i].Dir = abs(c.Certs[i].Dir)
	}
	return c, c.validate()
}

func (c *Config) validate() error {
	u, err := url.Parse(c.Server)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("server must be CECI's https:// address (its mTLS port, e.g. https://ceci.internal:8443)")
	}
	if c.RenewBefore == "" {
		c.RenewBefore = "30%"
	}
	if _, _, err := parseRenewBefore(c.RenewBefore); err != nil {
		return err
	}
	if c.CheckEvery.D() <= 0 {
		c.CheckEvery = config.Duration(10 * time.Minute)
	}
	seen := map[string]bool{}
	for i, s := range c.Certs {
		switch {
		case s.Name == "":
			return fmt.Errorf("certs[%d]: name is required", i)
		case s.Dir == "":
			return fmt.Errorf("certs[%d] (%s): dir is required", i, s.Name)
		case seen[s.Dir]:
			return fmt.Errorf("certs[%d] (%s): %s is used twice", i, s.Name, s.Dir)
		}
		if s.KeyMode != "" {
			if _, err := strconv.ParseUint(s.KeyMode, 8, 32); err != nil {
				return fmt.Errorf("certs[%d] (%s): key_mode must be octal like 0600", i, s.Name)
			}
		}
		seen[s.Dir] = true
	}
	return nil
}

// parseRenewBefore returns a fraction of the lifetime, or a fixed duration.
func parseRenewBefore(s string) (float64, time.Duration, error) {
	if p, ok := strings.CutSuffix(s, "%"); ok {
		n, err := strconv.ParseFloat(p, 64)
		if err != nil || n <= 0 || n >= 100 {
			return 0, 0, errors.New(`renew_before: a percentage between 1% and 99%, or a duration like "7d"`)
		}
		return n / 100, 0, nil
	}
	d, err := config.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, 0, errors.New(`renew_before: a percentage like "30%", or a duration like "7d"`)
	}
	return 0, d, nil
}

// due reports whether a certificate valid from nb to na should be renewed now.
func (c *Config) due(nb, na, now time.Time) bool {
	frac, d, _ := parseRenewBefore(c.RenewBefore)
	if frac > 0 {
		d = time.Duration(float64(na.Sub(nb)) * frac)
	}
	return na.Sub(now) <= d
}

// shortRenewAt is when a short-lived certificate is renewed: at 50% of its
// lifetime, ±10%, by an offset fixed per serial (RFC-005 section 6.5). A
// fleet enrolled at once then renews spread over a fifth of the lifetime,
// and one host does not move its renewal time between checks.
func shortRenewAt(cert *x509.Certificate) time.Time {
	h := sha256.Sum256(cert.SerialNumber.Bytes())
	pct := 40 + int(binary.BigEndian.Uint16(h[:2])%21) // 40..60
	life := cert.NotAfter.Sub(cert.NotBefore)
	return cert.NotBefore.Add(life * time.Duration(pct) / 100)
}

// identityDue reports whether the identity certificate should be renewed.
func (a *Agent) identityDue(cur *x509.Certificate, now time.Time) bool {
	if pki.IsShortLived(cur) {
		return !now.Before(shortRenewAt(cur))
	}
	return a.cfg.due(cur.NotBefore, cur.NotAfter, now)
}

type Agent struct {
	cfg *Config
	log *slog.Logger
	now func() time.Time

	wake     chan wake // from the trust stream
	readySeq int64     // the trust stream's newest event at connect

	// Version is sent in heartbeats (agent_version).
	Version     string
	started     time.Time
	acmePoll    time.Duration
	acmeWait    time.Duration
	noHeartbeat bool // the server has no heartbeat endpoint (older CECI)
}

// wake is what a trust event asks the agent to do.
type wake int

const (
	wakeNone          wake = iota
	wakeSync               // run a check now
	wakeRenewIdentity      // renew the identity now, then check
)

func New(cfg *Config, log *slog.Logger) *Agent {
	return &Agent{cfg: cfg, log: log, now: time.Now, wake: make(chan wake, 8), started: time.Now(),
		acmePoll: 2 * time.Second, acmeWait: 90 * time.Second}
}

// Run checks at once, then every check_every, until ctx ends. ready is
// called after the first check (whatever its outcome). With trust_stream,
// trust events trigger a check (or an identity renewal) at once.
func (a *Agent) Run(ctx context.Context, ready func()) error {
	a.log.Info("agent started", "server", a.cfg.Server, "identity", a.cfg.Identity, "certs", len(a.cfg.Certs),
		"trust_stream", a.cfg.TrustStream)
	if a.cfg.TrustStream {
		go a.followTrust(ctx)
	}
	first := true
	force := false
	for {
		if err := a.once(ctx, force); err != nil {
			a.log.Error("agent check had problems", "err", err)
		}
		if first && ready != nil {
			ready()
		}
		first, force = false, false
		select {
		case <-ctx.Done():
			return nil
		case w := <-a.wake:
			force = w == wakeRenewIdentity
		case <-time.After(a.cfg.CheckEvery.D()):
		}
	}
}

// Once renews the identity if it is due and brings every certificate's
// files up to date. It returns every problem it met, joined.
func (a *Agent) Once(ctx context.Context) error { return a.once(ctx, false) }

func (a *Agent) once(ctx context.Context, renewNow bool) error {
	var errs []error
	if err := a.renewIdentity(ctx, renewNow); err != nil {
		errs = append(errs, fmt.Errorf("identity: %w", err))
		if errors.Is(err, errIdentityExpired) {
			return errors.Join(errs...)
		}
	}
	for _, s := range a.cfg.Certs {
		sync := a.syncCert
		if s.ACME {
			sync = a.syncACMECert
		}
		if err := sync(ctx, s); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.Name, err))
		}
	}
	a.heartbeat(ctx)
	return errors.Join(errs...)
}

// heartbeat tells CECI this host is alive (RFC-005 section 9.2). It never
// fails a check: an older CECI without the endpoint (404) is remembered,
// logged once and not asked again.
func (a *Agent) heartbeat(ctx context.Context) {
	if a.noHeartbeat {
		return
	}
	host, _ := os.Hostname()
	body := map[string]any{"agent_version": a.Version, "os": runtime.GOOS, "arch": runtime.GOARCH, "hostname": host,
		"uptime_s": int64(time.Since(a.started) / time.Second), "check_every_s": int64(a.cfg.CheckEvery.D() / time.Second)}
	err := a.call(ctx, "POST", "/v1/agent/heartbeat", body, nil)
	var he *httpError
	switch {
	case err == nil:
	case errors.As(err, &he) && he.Status == http.StatusNotFound:
		a.noHeartbeat = true
		a.log.Info("this CECI has no heartbeat endpoint (older version): heartbeats are off")
	default:
		a.log.Warn("heartbeat", "err", err)
	}
}

var errIdentityExpired = errors.New("the identity certificate has expired: enroll this host again (ceci enroll)")

func (a *Agent) client() (*http.Client, error) {
	dir := a.cfg.Identity
	kp, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, fmt.Errorf("read the identity in %s: %w (run ceci enroll first)", dir, err)
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("%s/ca.pem has no certificate", dir)
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{kp}, RootCAs: pool, MinVersion: tls.VersionTLS12}}}, nil
}

func (a *Agent) call(ctx context.Context, method, path string, body any, out any) error {
	hc, err := a.client()
	if err != nil {
		return err
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.cfg.Server, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ceci-agent")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var p struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(b, &p)
		if p.Detail == "" {
			p.Detail = strings.TrimSpace(string(b))
		}
		return &httpError{Status: resp.StatusCode, msg: fmt.Sprintf("%s %s: %d %s", method, path, resp.StatusCode, p.Detail)}
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// httpError is an answer of CECI with an error status.
type httpError struct {
	Status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func readLeaf(dir string) (*x509.Certificate, error) {
	b, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		return nil, err
	}
	return pki.ParseCert(string(b))
}

type issued struct {
	Name        string `json:"name"`
	Certificate string `json:"certificate"`
	Chain       string `json:"chain"`
	CA          string `json:"ca"`
	Serial      string `json:"serial"`
	NotAfter    int64  `json:"not_after"`
}

// renewIdentity renews the host's own client certificate with a new key made
// here (it never leaves the host), proving itself with the current one.
func (a *Agent) renewIdentity(ctx context.Context, renewNow bool) error {
	cur, err := readLeaf(a.cfg.Identity)
	if err != nil {
		return fmt.Errorf("read %s/cert.pem: %w (run ceci enroll first)", a.cfg.Identity, err)
	}
	now := a.now()
	if now.After(cur.NotAfter) {
		return errIdentityExpired
	}
	if !renewNow && !a.identityDue(cur, now) {
		return nil
	}
	key, err := pki.GenerateKey(pki.KeyType(cur.PublicKey))
	if err != nil {
		key, _ = pki.GenerateKey(pki.KeyECDSAP256)
	}
	csr, err := pki.NewCSR(key, cur.Subject.CommonName)
	if err != nil {
		return err
	}
	var r issued
	if err := a.call(ctx, "POST", "/v1/pki/renew", map[string]string{"csr": string(csr)}, &r); err != nil {
		return err
	}
	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		return err
	}
	if _, err := certs.WriteCertFiles(certs.BindingConfig{Dir: a.cfg.Identity, KeyMode: "0600"},
		certs.CertFiles{Cert: []byte(r.Certificate), Key: keyPEM, Chain: []byte(r.Chain), CA: []byte(r.CA),
			FullChain: []byte(r.Certificate + r.Chain)}, false); err != nil {
		return fmt.Errorf("write the renewed identity: %w", err)
	}
	a.log.Info("identity renewed", "name", r.Name, "serial", r.Serial, "not_after", time.UnixMilli(r.NotAfter).UTC())
	if a.cfg.Reload != "" {
		out, err := certs.RunReload(ctx, a.cfg.Identity, a.cfg.Reload, "CECI_CERT_DIR="+a.cfg.Identity, "CECI_CERT_SERIAL="+r.Serial)
		a.log.Info("identity reload ran", "output", out, "err", err)
		if err != nil {
			return err
		}
	}
	return nil
}

// syncCert writes a certificate's files when CECI holds a different one than
// the folder (renewed or replaced there). It asks for the private key only then.
func (a *Agent) syncCert(ctx context.Context, s CertSink) error {
	var meta struct {
		Serial string `json:"serial"`
	}
	if err := a.call(ctx, "GET", "/v1/certs/"+url.PathEscape(s.Name), nil, &meta); err != nil {
		return err
	}
	if local, err := readLeaf(s.Dir); err == nil && strings.EqualFold(pki.SerialHex(local.SerialNumber), meta.Serial) {
		return nil // up to date
	}
	var b struct {
		Serial      string `json:"serial"`
		Certificate string `json:"certificate"`
		Key         string `json:"key"`
		Chain       string `json:"chain"`
		CA          string `json:"ca"`
		FullChain   string `json:"fullchain"`
	}
	if err := a.call(ctx, "GET", "/v1/certs/"+url.PathEscape(s.Name)+"/bundle", nil, &b); err != nil {
		return err
	}
	if b.Key == "" {
		return errors.New("CECI does not store this certificate's key; it cannot be delivered")
	}
	return a.install(ctx, s, b.Serial, certs.CertFiles{Cert: []byte(b.Certificate), Key: []byte(b.Key), Chain: []byte(b.Chain),
		CA: []byte(b.CA), FullChain: []byte(b.FullChain)})
}

// install writes a certificate's files and runs the reload command when they changed.
func (a *Agent) install(ctx context.Context, s CertSink, serial string, f certs.CertFiles) error {
	changed, err := certs.WriteCertFiles(certs.BindingConfig{Dir: s.Dir, Owner: s.Owner, Group: s.Group, KeyMode: s.KeyMode},
		f, false)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	a.log.Info("certificate written", "name", s.Name, "dir", s.Dir, "serial", serial)
	if s.Reload != "" {
		out, err := certs.RunReload(ctx, s.Dir, s.Reload, "CECI_CERT_NAME="+s.Name, "CECI_CERT_DIR="+s.Dir, "CECI_CERT_SERIAL="+serial)
		a.log.Info("reload ran", "name", s.Name, "output", out, "err", err)
		if err != nil {
			return err
		}
	}
	return nil
}

// SetClock replaces the clock (tests).
func (a *Agent) SetClock(now func() time.Time) { a.now = now }
