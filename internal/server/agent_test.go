package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ceci/internal/agent"
	"ceci/internal/certs"
	"ceci/internal/pki"
)

// TestAgent: an enrolled host keeps a certificate it owns in a local folder,
// runs the reload command only when the files change, follows renewals made
// in CECI, and renews its own identity before it expires.
func TestAgent(t *testing.T) {
	c, _, env := setupFull(t)
	base := mtlsServer(t, env, false)
	_, _, rootPEM := c.do("GET", "/pki/ca.pem", nil, nil)

	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "web",
		"bindings": []map[string]string{{"role": "service", "scope": "proj/default/env/dev/**"}}})
	// Enroll the host (what `ceci enroll` does).
	enr := c.must(201, "POST", "/v1/enroll-tokens", map[string]any{"service": "web", "cert_name": "web-identity"})
	key, _ := pki.GenerateKey(pki.KeyECDSAP256)
	csr, _ := pki.NewCSR(key, "web")
	anon := &client{t: t, base: c.base, hc: &http.Client{}}
	res := anon.must(201, "POST", "/v1/enroll", map[string]any{"token": enr["token"], "csr": string(csr)})
	keyPEM, _ := pki.EncodeKey(key)
	host := t.TempDir()
	idDir := filepath.Join(host, "tls")
	if _, err := certs.WriteCertFiles(certs.BindingConfig{Dir: idDir}, certs.CertFiles{Cert: []byte(res["certificate"].(string)),
		Key: keyPEM, Chain: []byte(res["chain"].(string)), CA: rootPEM}, false); err != nil {
		t.Fatal(err)
	}
	// A server certificate CECI keeps for the web service, and one it does not own.
	c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": "web-tls", "profile": "server", "service": "web",
		"sans": []string{"web.local"}, "keep_key": true})
	c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": "not-yours", "profile": "server", "sans": []string{"x.local"}, "keep_key": true})

	out := filepath.Join(host, "nginx")
	cfgPath := filepath.Join(host, "agent.yaml")
	os.WriteFile(cfgPath, []byte(`server: `+base+`
identity: ./tls
renew_before: 30%
certs:
  - name: web-tls
    dir: ./nginx
    reload: echo reloaded >> reload.log
`), 0o600)
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	a := agent.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()
	reloads := func() int {
		b, _ := os.ReadFile(filepath.Join(out, "reload.log"))
		return strings.Count(string(b), "reloaded")
	}
	serialIn := func(dir string) string {
		b, _ := os.ReadFile(filepath.Join(dir, "cert.pem"))
		cert, err := pki.ParseCert(string(b))
		if err != nil {
			t.Fatalf("%s/cert.pem: %v", dir, err)
		}
		return pki.SerialHex(cert.SerialNumber)
	}

	if err := a.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if reloads() != 1 || serialIn(out) == "" {
		t.Fatalf("first run: %d reloads", reloads())
	}
	for _, f := range []string{"cert.pem", "key.pem", "fullchain.pem", "ca.pem"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	if st, _ := os.Stat(filepath.Join(out, "key.pem")); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 { // Windows has no mode bits
		t.Errorf("key mode %v", st.Mode().Perm())
	}
	// Nothing changed: no download, no reload.
	before := len(c.must(200, "GET", "/v1/audit?action=cert.bundle", nil)["items"].([]any))
	if err := a.Once(ctx); err != nil || reloads() != 1 {
		t.Fatalf("second run: %v, %d reloads", err, reloads())
	}
	if after := len(c.must(200, "GET", "/v1/audit?action=cert.bundle", nil)["items"].([]any)); after != before {
		t.Fatal("the key was downloaded again although nothing changed")
	}

	// Renewed in CECI: the agent follows.
	old := serialIn(out)
	c.must(200, "POST", "/v1/certs/web-tls/renew", nil)
	if err := a.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if serialIn(out) == old || reloads() != 2 {
		t.Fatalf("after renewal: serial %s (was %s), %d reloads", serialIn(out), old, reloads())
	}

	// The identity is renewed when less than 30% of its life is left.
	idOld := serialIn(idDir)
	b, _ := os.ReadFile(filepath.Join(idDir, "cert.pem"))
	leaf, _ := pki.ParseCert(string(b))
	a.SetClock(func() time.Time { return leaf.NotAfter.Add(-time.Hour) })
	if err := a.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if serialIn(idDir) == idOld {
		t.Fatal("identity not renewed")
	}
	a.SetClock(time.Now)
	if err := a.Once(ctx); err != nil { // works with the new identity
		t.Fatal(err)
	}

	// A certificate the service does not own is refused, and said so.
	cfg.Certs = append(cfg.Certs, agent.CertSink{Name: "not-yours", Dir: filepath.Join(host, "x")})
	if err := a.Once(ctx); err == nil || !strings.Contains(err.Error(), "not-yours") {
		t.Fatalf("foreign certificate: %v", err)
	}
	if _, err := os.Stat(filepath.Join(host, "x", "key.pem")); err == nil {
		t.Fatal("a foreign key was written")
	}

	// An expired identity stops the agent with a clear message.
	a.SetClock(func() time.Time { return time.Now().AddDate(5, 0, 0) })
	if err := a.Once(ctx); err == nil || !strings.Contains(err.Error(), "enroll this host again") {
		t.Fatalf("expired identity: %v", err)
	}
}

func TestAgentConfig(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"http":     "server: http://x:8443\n",
		"percent":  "server: https://x:8443\nrenew_before: 150%\n",
		"no name":  "server: https://x:8443\ncerts: [{dir: /tmp/a}]\n",
		"twice":    "server: https://x:8443\ncerts: [{name: a, dir: /tmp/a}, {name: b, dir: /tmp/a}]\n",
		"key mode": "server: https://x:8443\ncerts: [{name: a, dir: /tmp/a, key_mode: rw}]\n",
		"unknown":  "server: https://x:8443\nsurprise: 1\n",
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".yaml")
		os.WriteFile(p, []byte(body), 0o600)
		if _, err := agent.LoadConfig(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	p := filepath.Join(dir, "example.yaml")
	os.WriteFile(p, []byte(strings.Replace(agent.Example, "https://ceci.internal:8443", "https://ceci.internal:8443", 1)), 0o600)
	cfg, err := agent.LoadConfig(p)
	if err != nil {
		t.Fatalf("the example does not load: %v", err)
	}
	if cfg.Identity != filepath.Join(dir, "tls") || cfg.CheckEvery.D() != 10*time.Minute {
		t.Fatalf("example: %+v", cfg)
	}
}

// syncBuf collects log output across goroutines.
type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// enrollHost enrolls a host for service with profile and writes its
// identity to dir/tls, the way `ceci enroll` does.
func enrollHost(t *testing.T, c *client, service, profile, dir string, rootPEM []byte) string {
	t.Helper()
	enr := c.must(201, "POST", "/v1/enroll-tokens", map[string]any{"service": service, "cert_name": service + "-id", "profile": profile})
	key, _ := pki.GenerateKey(pki.KeyECDSAP256)
	csr, _ := pki.NewCSR(key, service)
	anon := &client{t: t, base: c.base, hc: &http.Client{}}
	res := anon.must(201, "POST", "/v1/enroll", map[string]any{"token": enr["token"], "csr": string(csr)})
	keyPEM, _ := pki.EncodeKey(key)
	idDir := filepath.Join(dir, "tls")
	if _, err := certs.WriteCertFiles(certs.BindingConfig{Dir: idDir}, certs.CertFiles{Cert: []byte(res["certificate"].(string)),
		Key: keyPEM, Chain: []byte(res["chain"].(string)), CA: rootPEM}, false); err != nil {
		t.Fatal(err)
	}
	return idDir
}

// TestAgentTrustStream: with trust_stream, an mTLS intermediate rotation
// renews a short-lived identity at once (no wait for check_every), under the
// new intermediate. Without read on "trust" the agent says so once and
// keeps polling.
func TestAgentTrustStream(t *testing.T) {
	c, _, env := setupFull(t)
	base := mtlsServer(t, env, false)
	_, _, rootPEM := c.do("GET", "/pki/ca.pem", nil, nil)
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "edge", "bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/env/dev/**"}, {"role": "viewer", "scope": "trust"}}})
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "blind", "bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/env/dev/**"}}})

	start := func(service string) (string, *syncBuf, context.CancelFunc) {
		host := t.TempDir()
		idDir := enrollHost(t, c, service, "short-client-8h", host, rootPEM)
		cfgPath := filepath.Join(host, "agent.yaml")
		os.WriteFile(cfgPath, []byte("server: "+base+"\nidentity: ./tls\ncheck_every: 1h\ntrust_stream: true\n"), 0o600)
		cfg, err := agent.LoadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		logs := &syncBuf{}
		a := agent.New(cfg, slog.New(slog.NewTextHandler(logs, nil)))
		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan struct{})
		done := make(chan struct{})
		go func() { a.Run(ctx, func() { close(ready) }); close(done) }()
		<-ready
		t.Cleanup(func() { cancel(); <-done })
		return idDir, logs, cancel
	}
	// leafIn reads the identity certificate. The agent replaces cert.pem with
	// a rename while it renews; on Windows a read at that moment fails with a
	// sharing violation, so a failed read is retried briefly.
	leafIn := func(dir string) *x509.Certificate {
		var err error
		for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			var b []byte
			if b, err = os.ReadFile(filepath.Join(dir, "cert.pem")); err == nil {
				var leaf *x509.Certificate
				if leaf, err = pki.ParseCert(string(b)); err == nil {
					return leaf
				}
			}
			if time.Now().After(deadline) {
				t.Fatal(err)
			}
		}
	}
	eventually := func(what string, cond func() bool) bool {
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if cond() {
				return true
			}
		}
		return false
	}

	idDir, _, _ := start("edge")
	first := pki.SerialHex(leafIn(idDir).SerialNumber)
	streams := func() int {
		env.srv.bus.mu.Lock()
		defer env.srv.bus.mu.Unlock()
		return len(env.srv.bus.subs)
	}
	if !eventually("stream connected", func() bool { return streams() == 1 }) {
		t.Fatal("the agent did not connect to the trust stream")
	}
	c.must(200, "POST", "/v1/pki/rotate-intermediate", nil)
	if !eventually("identity renewed", func() bool { return pki.SerialHex(leafIn(idDir).SerialNumber) != first }) {
		t.Fatal("the identity was not renewed after an intermediate rotation")
	}
	leaf := leafIn(idDir)
	if !eventually("issued by the current intermediate", func() bool {
		leaf = leafIn(idDir)
		return bytes.Equal(leaf.RawIssuer, currentIntermediate(t, c).RawSubject) && bytes.Equal(leaf.AuthorityKeyId, currentIntermediate(t, c).SubjectKeyId)
	}) {
		t.Fatalf("renewed identity issuer %s", leaf.Issuer)
	}
	if !pki.IsShortLived(leaf) {
		t.Error("the renewed identity lost its short-lived profile")
	}

	_, logs, _ := start("blind")
	if !eventually("refused", func() bool { return strings.Contains(logs.String(), `needs read on \"trust\"`) }) {
		t.Fatalf("no warning about the trust stream: %s", logs.String())
	}
	time.Sleep(100 * time.Millisecond)
	if n := strings.Count(logs.String(), "trust stream"); n != 1 {
		t.Fatalf("the refusal should be logged once and the follower stop: %d\n%s", n, logs.String())
	}
}
