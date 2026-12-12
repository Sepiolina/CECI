package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ceci/internal/pki"
)

// mtlsServer serves the handler on a TLS listener configured like `mtls_listen`.
func mtlsServer(t *testing.T, env *testEnv, require bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: env.handler, ErrorLog: nil}
	go hs.Serve(tls.NewListener(ln, env.certs.TLSConfig(nil, require)))
	t.Cleanup(func() { hs.Close() })
	return "https://" + ln.Addr().String()
}

func tlsClient(t *testing.T, base string, rootPEM []byte, certPEM, keyPEM []byte) *client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(rootPEM) {
		t.Fatal("bad root")
	}
	tc := &tls.Config{RootCAs: pool}
	if certPEM != nil {
		kp, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		tc.Certificates = []tls.Certificate{kp}
	}
	return &client{t: t, base: base, hc: &http.Client{Transport: &http.Transport{TLSClientConfig: tc}}}
}

func unzip(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		body, _ := io.ReadAll(rc)
		rc.Close()
		out[f.Name[strings.Index(f.Name, "/")+1:]] = body
	}
	return out
}

func TestCertificates(t *testing.T) {
	c, a, env := setupFull(t)
	ctx := context.Background()

	pkiInfo := c.must(200, "GET", "/v1/pki", nil)
	fingerprint := pkiInfo["ca"].(map[string]any)["fingerprint"].(string)
	if !strings.HasPrefix(fingerprint, "sha256:") {
		t.Fatal("fingerprint", fingerprint)
	}
	// Public CA endpoint.
	anon := &client{t: t, base: c.base, hc: &http.Client{}}
	code, _, rootPEM := anon.do("GET", "/pki/ca.pem", nil, nil)
	if code != 200 || !bytes.Contains(rootPEM, []byte("BEGIN CERTIFICATE")) {
		t.Fatal("ca.pem")
	}

	c.must(201, "PUT", "/v1/envs/prod/configs/billing.env", map[string]any{"content": "DB=postgres://prod\n", "reason": "test"})
	c.must(201, "PUT", "/v1/envs/dev/configs/billing.env", map[string]any{"content": "DB=postgres://dev\n"})
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "billing",
		"bindings": []map[string]string{{"role": "service", "scope": "env/prod/**"}}})

	// ---- path A: CECI makes the key, one-time download ----
	c.must(400, "POST", "/v1/certs/issue", map[string]any{"name": "x", "profile": "server"}) // no SANs
	c.must(400, "POST", "/v1/certs/issue", map[string]any{"name": "ceci-nope", "profile": "client", "service": "billing"})
	c.must(400, "POST", "/v1/certs/issue", map[string]any{"name": "x", "profile": "client", "service": "nobody"})
	issued := c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": "billing-client", "profile": "client", "service": "billing"})
	if issued["has_key"] != true || issued["download"] == nil || issued["status"] != "ok" {
		t.Fatalf("issue: %v", issued)
	}
	dl := issued["download"].(map[string]any)["path"].(string)
	code, hdr, zipBody := anon.do("GET", dl, nil, nil)
	if code != 200 || hdr.Get("Content-Type") != "application/zip" {
		t.Fatalf("download: %d %s", code, zipBody)
	}
	if code, _, _ := anon.do("GET", dl, nil, nil); code != 410 {
		t.Fatalf("second download should be refused, got %d", code)
	}
	files := unzip(t, zipBody)
	for _, f := range []string{"cert.pem", "key.pem", "ca.pem", "chain.pem", "fullchain.pem", "bundle.p12", "README.md", "examples/curl.sh", "examples/node.js"} {
		if len(files[f]) == 0 {
			t.Errorf("bundle is missing %s", f)
		}
	}
	if !bytes.Contains(files["README.md"], []byte("ceci://svc/billing")) {
		t.Error("README should name the service identity")
	}
	got := c.must(200, "GET", "/v1/certs/billing-client", nil)
	if got["has_key"] != false {
		t.Error("key should be dropped after the one-time download (keep_key=false)")
	}
	c.must(409, "POST", "/v1/certs/billing-client/download-link", nil)

	// ---- mTLS with the downloaded certificate ----
	base := mtlsServer(t, env, false)
	svc := tlsClient(t, base, rootPEM, files["cert.pem"], files["key.pem"])
	me := svc.must(200, "GET", "/v1/auth/me", nil)
	if p := me["principal"].(map[string]any); p["name"] != "billing" || p["auth_method"] != "mtls" {
		t.Fatalf("mtls principal: %v", p)
	}
	code, _, body := svc.do("GET", "/v1/envs/prod/configs/billing.env?format=dotenv", nil, nil)
	if code != 200 || !strings.Contains(string(body), "postgres://prod") {
		t.Fatalf("mtls config read: %d %s", code, body)
	}
	if code, _, _ := svc.do("GET", "/v1/envs/dev/configs/billing.env", nil, nil); code != 403 {
		t.Fatalf("billing must not read dev, got %d", code)
	}
	// Without a client certificate the TLS listener still accepts tokens / anonymous public routes.
	plain := tlsClient(t, base, rootPEM, nil, nil)
	if code, _, _ := plain.do("GET", "/v1/auth/me", nil, nil); code != 401 {
		t.Fatalf("anonymous over TLS: %d", code)
	}
	// require mode refuses the handshake without a certificate.
	strict := mtlsServer(t, env, true)
	if _, err := tlsClient(t, strict, rootPEM, nil, nil).hc.Get(strict + "/healthz"); err == nil {
		t.Fatal("client_auth=require should refuse connections without a certificate")
	}
	// A certificate from another CA is rejected in the handshake.
	otherRoot, _ := pki.NewRoot("Other", time.Hour)
	otherInter, _ := pki.NewIntermediate(otherRoot, "Other I", time.Hour)
	k, _ := pki.GenerateKey(pki.KeyECDSAP256)
	foreign, _ := pki.Sign(otherInter, k.Public(), pki.Request{CommonName: "evil", URIs: nil, Profile: pki.ProfileClient, TTL: time.Hour})
	kp, _ := pki.EncodeKey(k)
	fc := tlsClient(t, base, rootPEM, pki.EncodeCerts(foreign), kp)
	tr := fc.hc.Transport.(*http.Transport)
	forced := tr.TLSClientConfig.Certificates[0]
	tr.TLSClientConfig.Certificates = nil
	tr.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &forced, nil }
	if _, err := fc.hc.Get(base + "/v1/auth/me"); err == nil {
		t.Fatal("foreign client certificate accepted")
	}

	// Revocation takes effect immediately and shows in the CRL.
	c.must(200, "POST", "/v1/certs/billing-client/revoke", map[string]any{"reason": "key compromise"})
	svc2 := tlsClient(t, base, rootPEM, files["cert.pem"], files["key.pem"])
	if _, err := svc2.hc.Get(base + "/v1/auth/me"); err == nil {
		t.Fatal("revoked certificate still accepted")
	}
	_, _, crlPEM := anon.do("GET", "/pki/crl.pem", nil, nil)
	blk, _ := pem.Decode(crlPEM)
	crl, err := x509.ParseRevocationList(blk.Bytes)
	if err != nil || len(crl.RevokedCertificateEntries) != 1 || pki.SerialHex(crl.RevokedCertificateEntries[0].SerialNumber) != got["serial"] {
		t.Fatalf("crl: %v %+v", err, crl)
	}

	// ---- path B: enrollment, the key never leaves the service ----
	enr := c.must(201, "POST", "/v1/enroll-tokens", map[string]any{"service": "billing", "cert_name": "billing-enrolled"})
	if !strings.Contains(enr["command"].(string), "ceci enroll") || enr["ca_fingerprint"] != fingerprint {
		t.Fatalf("enroll token: %v", enr)
	}
	ekey, _ := pki.GenerateKey(pki.KeyECDSAP256)
	csr, _ := pki.NewCSR(ekey, "anything")
	res := anon.must(201, "POST", "/v1/enroll", map[string]any{"token": enr["token"], "csr": string(csr)})
	anon.must(401, "POST", "/v1/enroll", map[string]any{"token": enr["token"], "csr": string(csr)})
	anon.must(401, "POST", "/v1/enroll", map[string]any{"token": "ceci_enr_x_y", "csr": string(csr)})
	ekeyPEM, _ := pki.EncodeKey(ekey)
	enrolled := tlsClient(t, base, rootPEM, []byte(res["certificate"].(string)), ekeyPEM)
	if me := enrolled.must(200, "GET", "/v1/auth/me", nil); me["principal"].(map[string]any)["name"] != "billing" {
		t.Fatal("enrolled cert principal")
	}
	ec := c.must(200, "GET", "/v1/certs/billing-enrolled", nil)
	if ec["has_key"] != false || ec["params"].(map[string]any)["enrolled"] != true {
		t.Fatalf("enrolled cert should have no key on CECI: %v", ec)
	}
	c.must(400, "POST", "/v1/certs/billing-enrolled/renew", nil)
	// Renewal over mTLS with a new key.
	nkey, _ := pki.GenerateKey(pki.KeyECDSAP256)
	ncsr, _ := pki.NewCSR(nkey, "x")
	ren := enrolled.must(200, "POST", "/v1/pki/renew", map[string]any{"csr": string(ncsr)})
	if ren["serial"] == res["serial"] {
		t.Fatal("renew should issue a new serial")
	}
	// The old serial was replaced, so renewing with it again is refused.
	enrolled.must(409, "POST", "/v1/pki/renew", map[string]any{"csr": string(ncsr)})
	c.must(400, "POST", "/v1/pki/renew", map[string]any{"csr": string(ncsr)}) // no client certificate

	// ---- server certificate with file injection ----
	srvCert := c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": "api", "profile": "server",
		"sans": []string{"api.local", "127.0.0.1"}, "keep_key": true, "auto_renew": true, "key_type": "rsa-2048"})
	if srvCert["info"].(map[string]any)["key_type"] != "rsa-2048" {
		t.Fatal("key type")
	}
	outDir := filepath.Join(env.dir, "out", "api")
	c.must(400, "POST", "/v1/certs/api/bindings", map[string]any{"dir": "/etc/evil"})
	c.must(400, "POST", "/v1/certs/api/bindings", map[string]any{"dir": filepath.Join(env.dir, "out", "..", "escape")})
	b := c.must(201, "POST", "/v1/certs/api/bindings", map[string]any{"dir": outDir, "reload": "echo reloaded >> reload.log"})
	if b["last_error"] != "" || b["applied_serial"] != srvCert["serial"] {
		t.Fatalf("binding: %v", b)
	}
	for _, f := range []string{"cert.pem", "key.pem", "fullchain.pem", "chain.pem", "ca.pem", "reload.log"} {
		if _, err := os.Stat(filepath.Join(outDir, f)); err != nil {
			t.Errorf("missing %s: %v", f, err)
		}
	}
	if st, _ := os.Stat(filepath.Join(outDir, "key.pem")); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 { // Windows has no mode bits
		t.Errorf("key mode %v", st.Mode().Perm())
	}
	before, _ := os.ReadFile(filepath.Join(outDir, "cert.pem"))
	c.must(200, "POST", "/v1/certs/api/renew", nil)
	var after []byte
	for i := 0; i < 50; i++ { // bindings are applied right after the renewal commits
		after, _ = os.ReadFile(filepath.Join(outDir, "cert.pem"))
		if !bytes.Equal(before, after) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if bytes.Equal(before, after) {
		t.Fatal("renewal did not rewrite the bound files")
	}
	// The reload hook runs after the files are written; on Windows cmd.exe
	// takes a moment to start, so wait for it rather than read at once.
	var log []byte
	for i := 0; i < 250 && strings.Count(string(log), "reloaded") < 2; i++ {
		time.Sleep(20 * time.Millisecond)
		log, _ = os.ReadFile(filepath.Join(outDir, "reload.log"))
	}
	if strings.Count(string(log), "reloaded") < 2 {
		t.Errorf("reload hook should have run twice, log: %q", log)
	}
	// The files form a valid TLS key pair.
	if _, err := tls.LoadX509KeyPair(filepath.Join(outDir, "fullchain.pem"), filepath.Join(outDir, "key.pem")); err != nil {
		t.Fatal(err)
	}
	c.must(400, "DELETE", "/v1/certs/api", nil)
	if code, _, _ := c.do("DELETE", "/v1/certs/ceci-server?confirm=ceci-server", nil, nil); code != 400 {
		t.Fatal("server cert must not be deletable")
	}

	// ---- import (tracking an external certificate) ----
	extRoot, _ := pki.NewRoot("External Root", 30*24*time.Hour)
	extInter, _ := pki.NewIntermediate(extRoot, "External CA", 30*24*time.Hour)
	ek, _ := pki.GenerateKey(pki.KeyECDSAP256)
	ext, _ := pki.Sign(extInter, ek.Public(), pki.Request{DNS: []string{"www.example.com"}, Profile: pki.ProfileServer, TTL: 5 * 24 * time.Hour})
	imp := c.must(201, "POST", "/v1/certs/import", map[string]any{"pem": string(pki.EncodeCerts(ext, extInter.Cert))})
	if imp["name"] != "www.example.com" || imp["status"] != "critical" || imp["has_key"] != false {
		t.Fatalf("import: %v", imp)
	}
	if !strings.Contains(imp["chain_status"].(string), "not trusted") {
		t.Errorf("chain status: %v", imp["chain_status"])
	}
	ekp, _ := pki.EncodeKey(ek)
	rep := c.must(200, "PUT", "/v1/certs/www.example.com/import", map[string]any{
		"pem": string(pki.EncodeCerts(ext, extInter.Cert, extRoot.Cert)) + string(ekp)})
	if rep["has_key"] != true || rep["chain_status"] != "" {
		t.Fatalf("replace with key + full chain: %v", rep)
	}
	list := c.must(200, "GET", "/v1/stats", nil)
	if list["certs_soon"].(float64) < 1 {
		t.Errorf("stats should count expiring certs: %v", list)
	}

	// ---- expiry notifications ----
	var mu sync.Mutex
	var hooks []map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		hooks = append(hooks, m)
		mu.Unlock()
	}))
	defer hook.Close()
	c.must(400, "PUT", "/v1/settings/notify", map[string]any{"expiry_days": []int{30}, "webhooks": []map[string]string{{"url": "ftp://x"}}})
	ns := c.must(200, "PUT", "/v1/settings/notify", map[string]any{"expiry_days": []int{1, 30, 7}, "webhooks": []map[string]string{{"url": hook.URL}}})
	if ns["expiry_days"].([]any)[0].(float64) != 30 {
		t.Errorf("thresholds should be sorted: %v", ns)
	}
	c.must(200, "POST", "/v1/settings/notify/test", nil)
	// A short-lived certificate (4h: inside every day threshold) is renewed
	// by its holder, so it never notifies.
	c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": "billing-short", "profile": "short-client-4h", "service": "billing"})
	env.certs.CheckExpiry(ctx)
	env.certs.CheckExpiry(ctx) // second run must not repeat
	mu.Lock()
	var expiring []string
	for _, h := range hooks[1:] {
		expiring = append(expiring, h["certificate"].(string))
	}
	mu.Unlock()
	if len(hooks) < 2 || hooks[0]["event"] != "test" || strings.Join(expiring, ",") != "www.example.com" {
		t.Fatalf("notifications: %v", hooks)
	}

	// ---- enrollment tokens list, audit ----
	toks := c.do
	if code, _, body := toks("GET", "/v1/enroll-tokens", nil, nil); code != 200 || !strings.Contains(string(body), "billing-enrolled") {
		t.Fatalf("tokens: %s", body)
	}
	v, err := a.Audit.Verify(ctx)
	if err != nil || !v.OK {
		t.Fatalf("audit chain: %+v %v", v, err)
	}
	ev := c.must(200, "GET", "/v1/audit?action=cert.download", nil)
	_ = ev
}
