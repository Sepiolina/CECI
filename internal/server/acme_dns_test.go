package server

import (
	"context"
	"encoding/base64"
	"net"
	"strings"
	"testing"
	"time"

	"net/http/httptest"

	"ceci/internal/dnsupd"
)

// lookupTXT asks one DNS server (over TCP) for name's TXT values, as a CA would.
func lookupTXT(server string) func(name string) []string {
	return func(name string) []string {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", server)
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		v, _ := r.LookupTXT(ctx, name)
		return v
	}
}

// TestACMEDNS01RFC2136: an owner sets up an RFC 2136 solver (TSIG secret
// encrypted, never shown), dry-runs it, and orders a wildcard certificate;
// the TXT records are added for validation and removed afterwards. Names
// outside the solver's domains are refused.
func TestACMEDNS01RFC2136(t *testing.T) {
	c, a, env := setupFull(t)
	ceci := httptest.NewServer(env.handler)
	t.Cleanup(ceci.Close)
	secret := []byte("0123456789abcdef0123456789abcdef")
	dns, err := dnsupd.NewTestServer("example.com", &dnsupd.Key{Name: "ceci-acme.", Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dns.Close)
	f := newFakeACME(t, ceci.URL)
	f.dns = lookupTXT(dns.Addr)
	env.certs.SetACMEHTTPClient(f.srv.Client())
	t.Cleanup(env.certs.WaitACME)
	c.must(201, "POST", "/v1/acme/accounts", map[string]any{"name": "le", "directory": f.url("/dir"), "agree_terms": f.terms})

	b64 := base64.StdEncoding.EncodeToString(secret)
	c.must(400, "POST", "/v1/acme/solvers", map[string]any{"name": "ns", "kind": "dns-01-rfc2136", "server": dns.Addr,
		"zone": "example.com", "tsig_name": "ceci-acme"}) // no secret
	c.must(400, "POST", "/v1/acme/solvers", map[string]any{"name": "ns", "kind": "dns-01-rfc2136", "server": dns.Addr,
		"zone": "example.com", "tsig_name": "ceci-acme", "tsig_secret": b64, "tsig_algorithm": "hmac-md5"})
	sv := c.must(201, "POST", "/v1/acme/solvers", map[string]any{"name": "ns", "kind": "dns-01-rfc2136", "server": dns.Addr,
		"zone": "example.com", "tsig_name": "ceci-acme", "tsig_secret": b64, "domains": []string{"example.com"},
		"nameservers": []string{dns.Addr}})
	if sv["has_tsig_secret"] != true || sv["tsig_secret"] != nil || sv["zone"] != "example.com." {
		t.Fatalf("solver: %v", sv)
	}
	var stored []byte
	a.Store.R.QueryRow("SELECT secret_enc FROM acme_solvers WHERE name = 'ns'").Scan(&stored)
	if strings.Contains(string(stored), b64) {
		t.Fatal("TSIG secret stored in plaintext")
	}
	// A replace without the secret keeps it.
	c.must(200, "PUT", "/v1/acme/solvers/ns", map[string]any{"kind": "dns-01-rfc2136", "server": dns.Addr, "zone": "example.com",
		"tsig_name": "ceci-acme", "domains": []string{"example.com"}, "nameservers": []string{dns.Addr}})

	// Dry run: proves the solver, issues nothing, gives the authorization back.
	tr := c.must(200, "POST", "/v1/acme/solvers/ns/test?wait=20s", map[string]any{"account": "le", "name": "check.example.com"})
	if o := tr["order"].(map[string]any); o["status"] != "valid" || o["kind"] != "test" || tr["cert"] != nil {
		t.Fatalf("dry run: %v", tr)
	}
	if f.revokedAZ != 1 || dns.Updates != 2 || len(dns.TXT("_acme-challenge.check.example.com")) != 0 {
		t.Fatalf("dry run left state: revoked=%d updates=%d", f.revokedAZ, dns.Updates)
	}

	c.must(400, "POST", "/v1/certs/acme", map[string]any{"name": "other", "account": "le", "solver": "ns", "names": []string{"www.example.org"}})
	c.must(400, "POST", "/v1/certs/acme", map[string]any{"name": "wild", "account": "le", "names": []string{"*.example.com"}}) // http-01
	out := c.must(201, "POST", "/v1/certs/acme?wait=20s", map[string]any{"name": "wild", "account": "le", "solver": "ns",
		"names": []string{"*.example.com", "example.com"}})
	cert := out["cert"].(map[string]any)
	if p := cert["params"].(map[string]any); p["acme_solver"] != "ns" || len(cert["info"].(map[string]any)["dns"].([]any)) != 2 {
		t.Fatalf("cert: %v", cert)
	}
	if v := dns.TXT("_acme-challenge.example.com"); len(v) != 0 {
		t.Fatalf("TXT records left behind: %v", v)
	}
	c.must(409, "DELETE", "/v1/acme/solvers/ns", nil)

	// Others see solver names only.
	pr := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "editor-svc",
		"bindings": []map[string]string{{"role": "editor", "scope": "*"}}})
	tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": pr["id"], "name": "t"})
	r := &client{t: t, base: c.base, hc: ceci.Client(), token: tok["token"].(string)}
	list := r.must(200, "GET", "/v1/acme/solvers", nil)["solvers"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["server"] != nil {
		t.Fatalf("solvers for a non-owner: %v", list)
	}
	r.must(403, "POST", "/v1/acme/solvers/ns/test", map[string]any{"account": "le", "name": "x.example.com"})
}
