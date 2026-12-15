package server

import (
	"strings"
	"testing"
	"time"
)

// TestCertProfileWrites: owners create, change and delete custom profiles;
// built-ins are fixed; a profile in use keeps its kind; every write is
// audited and takes effect at once.
func TestCertProfileWrites(t *testing.T) {
	c, _ := setup(t)
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "api", "bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/env/dev/**"}}})

	// Refused specs.
	for _, bad := range []map[string]any{
		{"name": "Bad Name", "base": "client"},
		{"name": "x", "base": "root"},
		{"name": "x", "base": "client", "short_lived": true, "ttl": "30m"},
		{"name": "x", "base": "client", "short_lived": true, "ttl": "48h"},
		{"name": "x", "base": "client", "short_lived": true},
		{"name": "x", "base": "server", "capabilities": true, "short_lived": true, "ttl": "2h"},
		{"name": "x", "base": "client", "capabilities": true},
		{"name": "x", "base": "client", "renew_at": 1},
		{"name": "x", "base": "client", "ttl": "soon"},
		{"name": "x", "base": "client", "extra": 1},
	} {
		c.must(400, "POST", "/v1/cert-profiles", bad)
	}
	c.must(409, "POST", "/v1/cert-profiles", map[string]any{"name": "client", "base": "client"})

	// Create and issue with it.
	p := c.must(201, "POST", "/v1/cert-profiles", map[string]any{"name": "short-client-2h", "base": "client", "ttl": "2h",
		"renew_at": 0.5, "capabilities": true, "short_lived": true})
	if p["name"] != "short-client-2h" || p["builtin"] != false || p["ttl"] != "2h" {
		t.Fatalf("created: %v", p)
	}
	c.must(201, "POST", "/v1/cert-profiles", map[string]any{"name": "internal-server-30d", "base": "server", "ttl": "720h"})
	c.must(201, "POST", "/v1/cert-profiles", map[string]any{"name": "spare", "base": "client"})
	got := c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": "api-short", "profile": "short-client-2h", "service": "api"})
	if got["params"].(map[string]any)["profile"] != "short-client-2h" || got["info"].(map[string]any)["short_lived"] != true {
		t.Fatalf("issued: %v", got)
	}
	if left := time.Until(certPEMOf(t, c, "api-short").NotAfter); left > 2*time.Hour || left < 2*time.Hour-2*time.Minute {
		t.Fatalf("valid for %v, want 2h", left)
	}

	// Owners see the uses.
	list := c.must(200, "GET", "/v1/cert-profiles", nil)["profiles"].([]any)
	found := false
	for _, it := range list {
		m := it.(map[string]any)
		if m["name"] == "short-client-2h" {
			found = true
			if m["uses"].(map[string]any)["certificates"].(float64) != 1 {
				t.Fatalf("uses: %v", m)
			}
		}
	}
	if !found {
		t.Fatal("new profile not listed")
	}

	// Built-ins are fixed.
	c.must(400, "PUT", "/v1/cert-profiles/short-client-8h", map[string]any{"base": "client", "ttl": "6h", "short_lived": true, "capabilities": true})
	c.must(400, "DELETE", "/v1/cert-profiles/client", nil)
	c.must(404, "PUT", "/v1/cert-profiles/nope", map[string]any{"base": "client"})
	c.must(400, "PUT", "/v1/cert-profiles/spare", map[string]any{"name": "other", "base": "client"})

	// In use: ttl and renew_at may change, the kind may not, and it cannot go.
	c.must(200, "PUT", "/v1/cert-profiles/short-client-2h", map[string]any{"base": "client", "ttl": "3h", "renew_at": 0.6,
		"capabilities": true, "short_lived": true})
	code, _, b := c.do("PUT", "/v1/cert-profiles/short-client-2h", map[string]any{"base": "client", "ttl": "3h"}, nil)
	if code != 409 || !strings.Contains(string(b), "in use (1 certificates") {
		t.Fatalf("kind change in use: %d %s", code, b)
	}
	c.must(409, "DELETE", "/v1/cert-profiles/short-client-2h", nil)
	// The new ttl applies at the next renewal.
	c.must(200, "POST", "/v1/certs/api-short/renew", nil)
	if left := time.Until(certPEMOf(t, c, "api-short").NotAfter); left > 3*time.Hour || left < 3*time.Hour-2*time.Minute {
		t.Fatalf("after the change valid for %v, want 3h", left)
	}
	// Unused: anything may change, and it can be deleted.
	c.must(200, "PUT", "/v1/cert-profiles/spare", map[string]any{"base": "server+client"})
	c.must(204, "DELETE", "/v1/cert-profiles/spare", nil)
	c.must(404, "DELETE", "/v1/cert-profiles/spare", nil)
	c.must(400, "POST", "/v1/certs/issue", map[string]any{"name": "x", "profile": "spare", "common_name": "x"})

	// Owner only, and refusals are audited.
	admin := serviceClient(t, c, "ops", "admin", "*")
	admin.must(200, "GET", "/v1/cert-profiles", nil)
	admin.must(403, "POST", "/v1/cert-profiles", map[string]any{"name": "mine", "base": "client"})
	admin.must(403, "DELETE", "/v1/cert-profiles/internal-server-30d", nil)
	if l := admin.must(200, "GET", "/v1/cert-profiles", nil)["profiles"].([]any); l[0].(map[string]any)["uses"] != nil {
		t.Error("uses are shown to non-owners")
	}
	if au := c.must(200, "GET", "/v1/audit?outcome=deny&action=authz.owner", nil); len(au["items"].([]any)) < 2 {
		t.Errorf("owner refusals not audited: %v", au)
	}
	for _, a := range []string{"cert_profile.create", "cert_profile.update", "cert_profile.delete"} {
		if au := c.must(200, "GET", "/v1/audit?action="+a, nil); len(au["items"].([]any)) == 0 {
			t.Errorf("%s not audited", a)
		}
	}
}
