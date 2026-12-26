package server

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ceci/internal/agent"
	"ceci/internal/pki"
)

func acmeSetup(t *testing.T) (*client, *testEnv, *fakeACME) {
	c, _, env := setupFull(t)
	ceci := httptest.NewServer(env.handler)
	t.Cleanup(ceci.Close)
	f := newFakeACME(t, ceci.URL)
	env.certs.SetACMEHTTPClient(f.srv.Client())
	t.Cleanup(env.certs.WaitACME)
	c.must(201, "POST", "/v1/acme/accounts", map[string]any{"name": "le", "directory": f.url("/dir"), "agree_terms": f.terms})
	return c, env, f
}

// set changes the fake CA between requests.
func (f *fakeACME) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

// count is how many orders reached the CA.
func (f *fakeACME) count() (n int) {
	f.set(func() { n = len(f.orders) })
	return n
}

func audits(env *testEnv, action string) (n int) {
	env.srv.st.R.QueryRow("SELECT COUNT(*) FROM audit WHERE action = ?", action).Scan(&n)
	return n
}

// TestACMERevoke: revoking or deleting an ACME certificate revokes it at the
// CA first; when the CA refuses, nothing changes unless local_only is given.
func TestACMERevoke(t *testing.T) {
	c, env, f := acmeSetup(t)
	order := func(name string) string {
		out := c.must(201, "POST", "/v1/certs/acme?wait=20s", map[string]any{"name": name, "account": "le", "names": []string{name + ".example.com"}})
		return out["cert"].(map[string]any)["serial"].(string)
	}
	for name, want := range map[string]struct {
		reason string
		code   int
	}{"a": {"key_compromise", 1}, "b": {"Superseded", 4}, "c": {"we no longer like it", 0}} {
		serial := order(name)
		out := c.must(200, "POST", "/v1/certs/"+name+"/revoke", map[string]any{"reason": want.reason})
		if out["revoked_at"] == nil {
			t.Fatalf("%s not revoked: %v", name, out)
		}
		if got, ok := f.revoked[serial]; !ok || got != want.code {
			t.Fatalf("%s at the CA: %v %v, want %d", name, got, ok, want.code)
		}
	}
	if audits(env, "cert.acme.revoke") != 3 {
		t.Fatal("revocations not audited")
	}
	n := len(f.revoked)
	c.must(204, "DELETE", "/v1/certs/a?confirm=a", nil) // revoked already: the CA is not asked again
	if len(f.revoked) != n {
		t.Fatal("revoked twice")
	}

	serial := order("d")
	f.set(func() { f.revokeFail = "serverInternal" })
	c.must(502, "POST", "/v1/certs/d/revoke", map[string]any{"reason": "superseded"})
	c.must(502, "DELETE", "/v1/certs/d?confirm=d", nil)
	if got := c.must(200, "GET", "/v1/certs/d", nil); got["revoked_at"] != nil {
		t.Fatal("revoked here although the CA refused")
	}
	f.set(func() { f.revokeFail = "alreadyRevoked" })
	c.must(200, "POST", "/v1/certs/d/revoke", map[string]any{"reason": "superseded"})
	f.set(func() { f.revokeFail = "serverInternal" })
	order("e")
	c.must(200, "POST", "/v1/certs/e/revoke", map[string]any{"reason": "superseded", "local_only": true})
	order("g")
	c.must(204, "DELETE", "/v1/certs/g?confirm=g&local_only=true", nil)

	f.set(func() { f.revokeFail = "" })
	serial = order("h")
	c.must(204, "DELETE", "/v1/certs/h?confirm=h", nil)
	if f.revoked[serial] != 5 {
		t.Fatalf("delete did not revoke at the CA: %v", f.revoked)
	}
}

// TestACMEConvert: an imported certificate is replaced in place, with its
// bindings, and stays as it is when the order fails.
func TestACMEConvert(t *testing.T) {
	c, env, f := acmeSetup(t)
	ca, err := pki.NewRoot("Old CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	imp := func(name string, sans ...string) map[string]any {
		key, _ := pki.GenerateKey(pki.KeyECDSAP384)
		leaf, err := pki.Sign(ca, key.Public(), pki.Request{CommonName: name, Profile: pki.ProfileServer, TTL: time.Hour, DNS: dnsOf(sans), IPs: ipsOf(sans)})
		if err != nil {
			t.Fatal(err)
		}
		k, _ := pki.EncodeKey(key)
		return c.must(201, "POST", "/v1/certs/import", map[string]any{"name": name, "pem": string(pki.EncodeCerts(leaf)) + string(k), "notes": "keep me"})
	}
	old := imp("shop", "shop.example.com", "www.shop.example.com")
	dir := filepath.Join(env.dir, "out", "shop")
	env.cfg.Inject.AllowedDirs = append(env.cfg.Inject.AllowedDirs, env.dir)
	c.must(201, "POST", "/v1/certs/shop/bindings", map[string]any{"dir": dir})
	row := func() string {
		var s string
		env.srv.st.R.QueryRow(`SELECT source || serial || cert_pem || hex(key_enc) || params || auto_renew || updated_at FROM certificates WHERE name = 'shop'`).Scan(&s)
		return s
	}

	// Refused before the CA is asked.
	imp("ip", "x.example.com", "192.0.2.1")
	c.must(400, "POST", "/v1/certs/ip/convert-acme", map[string]any{"account": "le"})
	c.must(201, "POST", "/v1/acme/solvers", map[string]any{"name": "other", "kind": "http-01", "domains": []string{"other.example"}})
	c.must(400, "POST", "/v1/certs/shop/convert-acme", map[string]any{"account": "le", "solver": "other"})
	if f.count() != 0 {
		t.Fatal("the CA was asked")
	}

	before := row()
	f.set(func() { f.fail["shop.example.com"] = true })
	c.must(502, "POST", "/v1/certs/shop/convert-acme?wait=20s", map[string]any{"account": "le"})
	if before == "" || row() != before {
		t.Fatal("a failed conversion changed the imported certificate")
	}
	f.set(func() { delete(f.fail, "shop.example.com") })

	out := c.must(200, "POST", "/v1/certs/shop/convert-acme?wait=20s", map[string]any{"account": "le"})["cert"].(map[string]any)
	p := out["params"].(map[string]any)
	if out["id"] != old["id"] || out["source"] != "acme" || out["serial"] == old["serial"] || out["auto_renew"] != true || out["notes"] != "keep me" ||
		out["has_key"] != true || p["acme_account"] != "le" || p["key_type"] != "ecdsa-p384" || len(p["sans"].([]any)) != 2 {
		t.Fatalf("converted: %v", out)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		b, _ := os.ReadFile(filepath.Join(dir, "cert.pem"))
		if leaf, err := pki.ParseCert(string(b)); err == nil && pki.SerialHex(leaf.SerialNumber) == out["serial"] {
			break
		}
		if time.Now().After(deadline) {
			_, _, b := c.do("GET", "/v1/certs/shop/bindings", nil, nil)
			t.Fatalf("the binding was not updated: %s", b)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if audits(env, "cert.acme.converted") != 1 {
		t.Fatal("not audited")
	}
	c.must(400, "POST", "/v1/certs/shop/convert-acme", map[string]any{"account": "le"}) // no longer imported
	c.must(200, "POST", "/v1/certs/shop/renew?wait=20s", nil)
}

func dnsOf(sans []string) (out []string) {
	for _, s := range sans {
		if net.ParseIP(s) == nil {
			out = append(out, s)
		}
	}
	return out
}

func ipsOf(sans []string) (out []net.IP) {
	for _, s := range sans {
		if ip := net.ParseIP(s); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}

// acmeHost enrolls a host for a new service and returns its mTLS client.
func acmeHost(t *testing.T, c *client, base, service, dir string) *client {
	t.Helper()
	_, _, rootPEM := c.do("GET", "/pki/ca.pem", nil, nil)
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": service,
		"bindings": []map[string]string{{"role": "service", "scope": "proj/default/env/dev/**"}}})
	id := enrollHost(t, c, service, "", dir, rootPEM)
	certPEM, _ := os.ReadFile(filepath.Join(id, "cert.pem"))
	keyPEM, _ := os.ReadFile(filepath.Join(id, "key.pem"))
	return tlsClient(t, base, rootPEM, certPEM, keyPEM)
}

func acmeCSR(t *testing.T, names ...string) string {
	t.Helper()
	key, _ := pki.GenerateKey(pki.KeyECDSAP256)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// TestACMEAgentCSR: the host makes the key, CECI orders with its CSR and never
// holds the key; only the service's host may ask, and only for the names an
// admin set; the host renews when the schedule says so.
func TestACMEAgentCSR(t *testing.T) {
	c, env, f := acmeSetup(t)
	base := mtlsServer(t, env, false)
	host := t.TempDir()
	web, other := acmeHost(t, c, base, "web", host), acmeHost(t, c, base, "other", filepath.Join(host, "other"))
	const path = "/v1/agent/acme/www"

	in := map[string]any{"name": "www", "account": "le", "names": []string{"www.example.com", "example.com"}, "key_on_host": true}
	c.must(400, "POST", "/v1/certs/acme", in) // whose host?
	in["service"] = "web"
	o := c.must(202, "POST", "/v1/certs/acme", in)["order"].(map[string]any)
	if o["status"] != "awaiting_csr" || f.count() != 0 {
		t.Fatalf("order: %v", o)
	}
	c.must(409, "POST", "/v1/certs/acme", in)
	// A definition can be withdrawn and made again.
	c.must(204, "DELETE", fmt.Sprintf("/v1/acme/orders/%v", o["id"]), nil)
	c.must(409, "DELETE", fmt.Sprintf("/v1/acme/orders/%v", o["id"]), nil)
	c.must(202, "POST", "/v1/certs/acme", in)

	// Who may ask, and for what.
	c.must(403, "GET", path, nil) // not mTLS
	c.must(403, "POST", path, map[string]any{"csr": acmeCSR(t, "www.example.com", "example.com")})
	other.must(403, "GET", path, nil)
	other.must(403, "POST", path, map[string]any{"csr": acmeCSR(t, "www.example.com", "example.com")})
	web.must(403, "GET", "/v1/agent/acme/nothing", nil)
	web.must(400, "POST", path, map[string]any{"csr": acmeCSR(t, "www.example.com", "example.com", "evil.example.com")})
	web.must(400, "POST", path, map[string]any{"csr": acmeCSR(t, "www.example.com")})
	if f.count() != 0 {
		t.Fatal("the CA was asked")
	}

	out := filepath.Join(host, "nginx")
	cfgPath := filepath.Join(host, "agent.yaml")
	os.WriteFile(cfgPath, []byte("server: "+base+"\nidentity: ./tls\ncerts:\n  - name: www\n    dir: ./nginx\n    acme: true\n    reload: echo reloaded >> reload.log\n"), 0o600)
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	a := agent.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()
	once := func() {
		t.Helper()
		if err := a.Once(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// installed checks the folder: a matching pair, the serial CECI has, no waiting key.
	installed := func(reloads int) string {
		t.Helper()
		cb, _ := os.ReadFile(filepath.Join(out, "cert.pem"))
		kb, _ := os.ReadFile(filepath.Join(out, "key.pem"))
		leaf, err := pki.ParseCert(string(cb))
		if err != nil {
			t.Fatal(err)
		}
		key, err := pki.ParseKey(kb)
		if err != nil || !pki.KeyMatches(leaf, key) {
			t.Fatalf("key.pem does not fit cert.pem: %v", err)
		}
		serial := pki.SerialHex(leaf.SerialNumber)
		if got := c.must(200, "GET", "/v1/certs/www", nil); got["serial"] != serial || got["has_key"] != false || got["source"] != "acme" {
			t.Fatalf("CECI has %v, the host %s", got, serial)
		}
		if _, err := os.Stat(filepath.Join(out, ".key.pending.pem")); err == nil {
			t.Fatal("the waiting key was left behind")
		}
		b, _ := os.ReadFile(filepath.Join(out, "reload.log"))
		if n := strings.Count(string(b), "reloaded"); n != reloads {
			t.Fatalf("%d reloads, want %d", n, reloads)
		}
		return serial
	}

	once()
	s1 := installed(1)
	once() // nothing due
	if installed(1) != s1 || f.count() != 1 {
		t.Fatal("ordered again although nothing was due")
	}
	var csrs int
	env.srv.st.R.QueryRow("SELECT COUNT(*) FROM acme_orders WHERE csr IS NOT NULL").Scan(&csrs)
	if csrs != 0 {
		t.Fatal("the CSR was kept after the order")
	}

	// The server only keeps the schedule; it cannot renew this one itself.
	c.must(400, "POST", "/v1/certs/www/renew", nil)
	env.srv.st.W.Exec("DELETE FROM acme_renewals")
	f.set(func() { f.ariStart, f.ariEnd = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour) })
	env.certs.AutoRenewACME(ctx)
	env.certs.WaitACME()
	if f.count() != 1 {
		t.Fatal("the server ordered for a key it does not have")
	}
	if in := web.must(200, "GET", path, nil); in["due"] != true {
		t.Fatalf("not due: %v", in)
	}

	// Due, but the CA refuses: the host is told, and CECI holds it back.
	f.set(func() { f.fail["example.com"] = true })
	if err := a.Once(ctx); err == nil || !strings.Contains(err.Error(), "example.com") {
		t.Fatalf("failed renewal: %v", err)
	}
	installed(1)
	web.must(429, "POST", path, map[string]any{"csr": acmeCSR(t, "www.example.com", "example.com")})
	once() // the old certificate is still good: wait quietly
	if installed(1) != s1 || f.count() != 2 {
		t.Fatalf("ordered during the backoff: %d orders", f.count())
	}
	f.set(func() { delete(f.fail, "example.com") })
	env.srv.st.W.Exec("UPDATE acme_renewals SET next_try_at = 0")
	once()
	s2 := installed(2)
	if s2 == s1 {
		t.Fatal("not renewed")
	}

	// A lost key (or a second host with the same certificate) cannot run into the CA's rate limit.
	os.Remove(filepath.Join(out, "key.pem"))
	if err := a.Once(ctx); err == nil || !strings.Contains(err.Error(), "do two hosts share it") {
		t.Fatalf("early CSR: %v", err)
	}
	env.srv.st.W.Exec("UPDATE acme_orders SET finished_at = finished_at - 90000000")
	once()
	s3 := installed(3)
	if s3 == s2 {
		t.Fatal("no certificate for the new key")
	}

	// Revoked at the CA with the account key; the host cannot bring it back.
	c.must(200, "POST", "/v1/certs/www/revoke", map[string]any{"reason": "keyCompromise"})
	if f.revoked[s3] != 1 {
		t.Fatalf("at the CA: %v", f.revoked)
	}
	web.must(409, "POST", path, map[string]any{"csr": acmeCSR(t, "www.example.com", "example.com")})
}

// TestACMEAgentInterrupted: a restart while the first order runs does not
// lose the admin's definition, and a definition nobody answers expires.
func TestACMEAgentInterrupted(t *testing.T) {
	c, env, f := acmeSetup(t)
	base := mtlsServer(t, env, false)
	web := acmeHost(t, c, base, "web", t.TempDir())
	in := map[string]any{"name": "www", "account": "le", "names": []string{"www.example.com"}, "key_on_host": true, "service": "web"}
	c.must(202, "POST", "/v1/certs/acme", in)
	env.srv.st.W.Exec("UPDATE acme_orders SET status = 'pending', csr = x'00'") // as a crash leaves it
	env.certs.FailInterruptedACMEOrders(context.Background())
	if got := web.must(200, "GET", "/v1/agent/acme/www", nil); got["order_status"] != "awaiting_csr" || got["due"] != true {
		t.Fatalf("after a restart: %v", got)
	}
	env.srv.st.W.Exec("UPDATE acme_orders SET created_at = created_at - 8*86400000")
	web.must(409, "POST", "/v1/agent/acme/www", map[string]any{"csr": acmeCSR(t, "www.example.com")})
	c.must(202, "POST", "/v1/certs/acme", in) // the old one no longer blocks the name
	if f.count() != 0 {
		t.Fatal("the CA was asked")
	}
}
