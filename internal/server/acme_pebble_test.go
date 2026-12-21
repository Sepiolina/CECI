package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"
)

// TestACMEPebble runs against Pebble, Let's Encrypt's test CA, when
// CECI_PEBBLE_DIRECTORY and CECI_PEBBLE_CA are set (the Linux CI job starts
// Pebble with PEBBLE_VA_ALWAYS_VALID=1, so names need not resolve). It covers
// what the fake CA cannot: a real server's JWS checks, nonces, profiles, the
// certificate chain, ARI and revocation.
func TestACMEPebble(t *testing.T) {
	dir, caFile := os.Getenv("CECI_PEBBLE_DIRECTORY"), os.Getenv("CECI_PEBBLE_CA")
	if dir == "" || caFile == "" {
		t.Skip("Pebble not configured (CECI_PEBBLE_DIRECTORY, CECI_PEBBLE_CA); the Linux CI job runs it")
	}
	pemCA, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemCA)
	c, _, env := setupFull(t)
	ceci := httptest.NewServer(env.handler)
	t.Cleanup(ceci.Close)
	env.certs.SetACMEHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}})
	t.Cleanup(env.certs.WaitACME)

	info := c.must(200, "GET", "/v1/acme/directory?url="+url.QueryEscape(dir), nil)
	c.must(201, "POST", "/v1/acme/accounts", map[string]any{"name": "pebble", "directory": dir, "agree_terms": info["terms"],
		"contact": "ops@example.com"})
	out := c.must(201, "POST", "/v1/certs/acme?wait=40s", map[string]any{"name": "www", "account": "pebble",
		"names": []string{"www.ceci-test.example", "ceci-test.example"}, "profile": "shortlived", "auto_renew": true})
	cert := out["cert"].(map[string]any)
	if cert["source"] != "acme" || cert["params"].(map[string]any)["acme_profile"] != "shortlived" || cert["chain_pem"] == "" {
		t.Fatalf("cert: %v", cert)
	}
	serial := cert["serial"]

	// ARI: Pebble answers renewalInfo; the schedule picks a time in its window.
	env.certs.AutoRenewACME(context.Background())
	env.certs.WaitACME()
	sched := c.must(200, "GET", "/v1/certs/www/acme", nil)["renewal"].(map[string]any)
	if sched["ari_start"] == nil || sched["renew_at"] == nil {
		t.Fatalf("no ARI schedule: %v", sched)
	}

	ren := c.must(200, "POST", "/v1/certs/www/renew?wait=40s", nil)
	if ren["cert"].(map[string]any)["serial"] == serial {
		t.Fatalf("renew: %v", ren)
	}
	// Revoked at the CA with the account key.
	c.must(200, "POST", "/v1/certs/www/revoke", map[string]any{"reason": "superseded"})
	c.must(204, "DELETE", "/v1/certs/www?confirm=www", nil)
	c.must(204, "DELETE", "/v1/acme/accounts/pebble", nil)
}
