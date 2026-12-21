package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"testing"

	"ceci/internal/config"
	"ceci/internal/pki"
)

// TestACMEOwnHTTPS: with tls.acme, listen presents the internal certificate
// until the public one is there, then the public one for its names only;
// a change in ceci.yaml or a revocation orders a new one without a restart.
func TestACMEOwnHTTPS(t *testing.T) {
	c, env, f := acmeSetup(t)
	ctx := context.Background()
	env.cfg.TLS.ACME = config.TLSACMEConfig{Account: "le", Names: []string{"CECI.example.com."}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", env.certs.ACMETLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) { conn.(*tls.Conn).Handshake(); conn.Close() }(conn)
		}
	}()
	// shown returns the serial and issuer listen presents for a name ("" = no SNI).
	shown := func(sni string) (string, string) {
		t.Helper()
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{ServerName: sni, InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		leaf := conn.ConnectionState().PeerCertificates[0]
		return pki.SerialHex(leaf.SerialNumber), leaf.Issuer.CommonName
	}
	public := func(name string) bool { _, iss := shown(name); return iss == "Fake ACME Root" }
	ensure := func() {
		t.Helper()
		if err := env.certs.EnsureACMEServerCert(ctx); err != nil {
			t.Fatal(err)
		}
		env.certs.WaitACME()
	}
	state := func() (string, bool) {
		t.Helper()
		h, err := env.certs.CheckACME(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return h.OwnHTTPS, h.OwnHTTPSOK
	}

	if public("ceci.example.com") {
		t.Fatal("a public certificate before the order")
	}
	// The CA refuses: the internal certificate stays, and the next try waits.
	f.set(func() { f.fail["ceci.example.com"] = true })
	ensure()
	ensure()
	if s, ok := state(); public("ceci.example.com") || f.count() != 1 || ok || !strings.Contains(s, "the last order failed") {
		t.Fatalf("after a failure: %d orders, %q", f.count(), s)
	}
	f.set(func() { delete(f.fail, "ceci.example.com") })
	env.srv.st.W.Exec("UPDATE acme_orders SET finished_at = finished_at - 3600000")
	ensure()
	ensure() // nothing more to do, whatever the spelling in ceci.yaml
	s1, _ := shown("ceci.example.com")
	if s, ok := state(); !public("ceci.example.com") || f.count() != 2 || !ok {
		t.Fatalf("not in use: %d orders, %q", f.count(), s)
	}
	if public("localhost") || public("") {
		t.Fatal("the public certificate was shown for a name it does not cover")
	}

	// It is CECI's own: no deleting, no turning renewal off.
	c.must(400, "DELETE", "/v1/certs/ceci-acme?confirm=ceci-acme", nil)
	c.must(400, "PATCH", "/v1/certs/ceci-acme", map[string]any{"auto_renew": false})

	// A renewal is taken into use at once.
	c.must(200, "POST", "/v1/certs/ceci-acme/renew?wait=20s", nil)
	s2, _ := shown("ceci.example.com")
	if s2 == s1 {
		t.Fatal("the renewed certificate is not in use")
	}

	// New names in ceci.yaml: a new order, and the old certificate until then.
	env.cfg.TLS.ACME.Names = []string{"ceci.example.com", "vault.example.com"}
	ensure()
	if !public("vault.example.com") || f.count() != 4 {
		t.Fatalf("names not updated: %d orders", f.count())
	}
	got := c.must(200, "GET", "/v1/certs/ceci-acme", nil)
	if len(got["params"].(map[string]any)["sans"].([]any)) != 2 || got["auto_renew"] != true {
		t.Fatalf("stored: %v", got)
	}
	ensure()
	if f.count() != 4 {
		t.Fatal("ordered again although nothing changed")
	}

	// Revoked: back to the internal certificate at once, then a new order.
	c.must(200, "POST", "/v1/certs/ceci-acme/revoke", map[string]any{"reason": "keyCompromise"})
	if public("ceci.example.com") {
		t.Fatal("a revoked certificate is still presented")
	}
	ensure()
	if got := c.must(200, "GET", "/v1/certs/ceci-acme", nil); !public("ceci.example.com") || got["auto_renew"] != true || got["revoked_at"] != nil {
		t.Fatalf("after the revocation: %v", got)
	}
	// As after a restart.
	if err := env.certs.LoadACMEServerCert(ctx); err != nil || !public("ceci.example.com") {
		t.Fatalf("load: %v", err)
	}
}

// TestACMEOpenOrders: orders without a certificate are listed for those who
// may read the name; a finished or withdrawn one is not.
func TestACMEOpenOrders(t *testing.T) {
	c, _, f := acmeSetup(t)
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "web"})
	o := c.must(202, "POST", "/v1/certs/acme", map[string]any{"name": "waits", "account": "le", "names": []string{"a.example.com"},
		"service": "web", "key_on_host": true})["order"].(map[string]any)
	f.set(func() { f.fail["b.example.com"] = true })
	c.must(502, "POST", "/v1/certs/acme?wait=20s", map[string]any{"name": "fails", "account": "le", "names": []string{"b.example.com"}})
	c.must(201, "POST", "/v1/certs/acme?wait=20s", map[string]any{"name": "works", "account": "le", "names": []string{"c.example.com"}})
	list := func(cl *client) (out []string) {
		for _, o := range cl.must(200, "GET", "/v1/acme/orders", nil)["orders"].([]any) {
			out = append(out, o.(map[string]any)["cert_name"].(string))
		}
		return out
	}
	if got := strings.Join(list(c), ","); got != "fails,waits" {
		t.Fatalf("open orders: %s", got)
	}
	pr := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "nobody"})
	tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": pr["id"], "name": "t"})
	if got := list(&client{t: t, base: c.base, hc: c.hc, token: tok["token"].(string)}); len(got) != 0 {
		t.Fatalf("shown to a service without access: %v", got)
	}
	c.must(204, "DELETE", fmt.Sprintf("/v1/acme/orders/%v", o["id"]), nil)
	if got := strings.Join(list(c), ","); got != "fails" {
		t.Fatalf("after cancelling: %s", got)
	}
}
