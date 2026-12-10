package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestProjects(t *testing.T) {
	c, _ := setup(t)

	// The bootstrap project holds dev/staging/prod and is what legacy routes use.
	code, _, body := c.do("GET", "/v1/projects", nil, nil)
	if code != 200 || !contains(string(body), `"name":"default"`) {
		t.Fatalf("projects: %d %s", code, body)
	}
	c.must(201, "PUT", "/v1/envs/prod/configs/api.env", map[string]any{"content": "MODE=default\n", "reason": "seed"})
	c.must(200, "GET", "/v1/projects/default/envs/prod/configs/api.env", nil)

	// New project from a title: slug, default environments, prod protected.
	p := c.must(201, "POST", "/v1/projects", map[string]any{"title": "My Shop API"})
	if p["name"] != "my-shop-api" || len(p["envs"].([]any)) != 3 {
		t.Fatalf("create: %v", p)
	}
	c.must(409, "POST", "/v1/projects", map[string]any{"name": "my-shop-api"})
	c.must(400, "POST", "/v1/projects", map[string]any{"name": "Bad Name"})
	c.must(404, "GET", "/v1/projects/nope/envs", nil)

	// Same config name in both projects stays separate.
	base := "/v1/projects/my-shop-api"
	c.must(400, "PUT", base+"/envs/prod/configs/api.env", map[string]any{"content": "MODE=shop\n"}) // protected
	c.must(201, "PUT", base+"/envs/prod/configs/api.env", map[string]any{"content": "MODE=shop\n", "reason": "first"})
	_, _, b := c.do("GET", base+"/envs/prod/configs/api.env?format=raw", nil, nil)
	if string(b) != "MODE=shop\n" {
		t.Fatalf("shop config: %q", b)
	}
	_, _, b = c.do("GET", "/v1/envs/prod/configs/api.env?format=raw", nil, nil)
	if string(b) != "MODE=default\n" {
		t.Fatalf("default config: %q", b)
	}
	code, _, b = c.do("GET", base+"/configs", nil, nil)
	if code != 200 || contains(string(b), "MODE") || countOf(string(b), `"name":"api.env"`) != 1 {
		t.Fatalf("project config list: %s", b)
	}
	code, _, b = c.do("GET", "/v1/configs", nil, nil) // legacy list: every project
	if countOf(string(b), `"name":"api.env"`) != 2 {
		t.Fatalf("all configs: %s", b)
	}
	c.must(201, "POST", base+"/envs/dev/collections", map[string]any{"name": "carts", "mode": "expiring", "default_ttl": "1h"})
	c.must(201, "PUT", base+"/envs/dev/kv/carts/u1", map[string]any{"value": map[string]int{"items": 2}})
	c.must(404, "GET", "/v1/envs/dev/kv/carts/u1", nil)
	cmp := c.must(200, "GET", base+"/compare?name=api.env&envs=dev,prod", nil)
	if len(cmp["rows"].([]any)) != 1 {
		t.Fatalf("compare: %v", cmp)
	}

	// A service bound to one project cannot see the other.
	svc := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "shop",
		"bindings": []map[string]string{{"role": "service", "scope": "proj/my-shop-api/env/prod/**"}}})
	tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": svc["id"], "name": "t"})
	sc := &client{t: t, base: c.base, hc: &http.Client{}, token: tok["token"].(string)}
	sc.must(200, "GET", base+"/envs/prod/configs/api.env", nil)
	sc.must(404, "GET", "/v1/envs/prod/configs/api.env", nil) // another project looks missing
	_, _, b = sc.do("GET", "/v1/projects", nil, nil)
	if !contains(string(b), "my-shop-api") || contains(string(b), `"name":"default"`) {
		t.Fatalf("service project list: %s", b)
	}
	got := c.must(200, "GET", base, nil)
	if svcs := got["services"].([]any); len(svcs) != 1 || svcs[0] != "shop" {
		t.Fatalf("project services: %v", got)
	}

	// Title can change, the short name cannot.
	c.must(200, "PATCH", base, map[string]any{"title": "Shop"})
	c.must(400, "PATCH", base, map[string]any{"name": "shop2"})

	// Delete: needs confirm + reason (prod is protected); the last project stays.
	c.must(400, "DELETE", base, nil)
	c.must(400, "DELETE", base+"?confirm=my-shop-api", nil)
	c.must(204, "DELETE", base+"?confirm=my-shop-api&reason=done", nil)
	c.must(404, "GET", base+"/envs", nil)
	c.must(400, "DELETE", "/v1/projects/default?confirm=default&reason=x", nil)
}

func contains(s, sub string) bool { return countOf(s, sub) > 0 }

func countOf(s, sub string) int {
	n := 0
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			n++
		}
	}
	return n
}

// TestProjectIsolation checks that a client of one project learns nothing
// about another project's environments: not by listing, not through the
// dashboard numbers, and not through a token scoped to one project.
func TestProjectIsolation(t *testing.T) {
	c, _ := setup(t)
	c.must(201, "POST", "/v1/projects", map[string]any{"name": "shop"})
	c.must(201, "POST", "/v1/projects", map[string]any{"name": "blog", "envs": []string{"dev", "secret-env"}})
	c.must(201, "PUT", "/v1/projects/blog/envs/dev/configs/app.env", map[string]any{"content": "A=1\n"})

	newClient := func(name string, bindings []map[string]string, scopes []string) *client {
		t.Helper()
		pr := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": name, "bindings": bindings})
		tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": pr["id"], "name": "t", "scopes": scopes})
		return &client{t: t, base: c.base, hc: &http.Client{}, token: tok["token"].(string)}
	}
	// A project admin of shop, a service of shop/dev, and a token of an
	// instance-wide principal that is scoped down to shop only.
	shopAdmin := newClient("shop-admin", []map[string]string{{"role": "admin", "scope": "proj/shop/**"}}, nil)
	shopDev := newClient("shop-dev", []map[string]string{{"role": "service", "scope": "proj/shop/env/dev/**"}}, nil)
	scoped := newClient("ops", []map[string]string{{"role": "admin", "scope": "**"}}, []string{"proj/shop/**:read", "proj/shop/**:admin"})

	for name, cl := range map[string]*client{"shop-admin": shopAdmin, "shop-dev": shopDev, "scoped token": scoped} {
		_, _, b := cl.do("GET", "/v1/projects", nil, nil)
		if contains(string(b), "blog") || contains(string(b), "secret-env") || !contains(string(b), `"name":"shop"`) {
			t.Errorf("%s: project list leaks or misses: %s", name, b)
		}
		for _, path := range []string{"/v1/projects/blog", "/v1/projects/blog/envs", "/v1/projects/blog/configs",
			"/v1/projects/blog/collections", "/v1/projects/blog/envs/dev/configs/app.env", "/v1/projects/nope/envs"} {
			code, _, b := cl.do("GET", path, nil, nil)
			if code != 404 || contains(string(b), "secret-env") {
				t.Errorf("%s: GET %s = %d %s, want 404", name, path, code, b)
			}
		}
		st := cl.must(200, "GET", "/v1/stats", nil)
		if st["projects"].(float64) != 1 || st["configs"].(float64) != 0 {
			t.Errorf("%s: stats count other projects: %v", name, st)
		}
		if _, ok := st["recent"]; ok {
			t.Errorf("%s: stats show the instance audit trail", name)
		}
	}
	// Inside its own project, shop-dev sees only dev.
	_, _, b := shopDev.do("GET", "/v1/projects/shop", nil, nil)
	if contains(string(b), "staging") || contains(string(b), "prod") || !contains(string(b), `"name":"dev"`) {
		t.Errorf("shop-dev sees other environments of shop: %s", b)
	}
	_, _, b = shopDev.do("GET", "/v1/projects/shop/envs", nil, nil)
	if contains(string(b), "prod") {
		t.Errorf("shop-dev env list: %s", b)
	}
	// A project admin cannot list or revoke other principals' tokens.
	_, _, b = shopAdmin.do("GET", "/v1/tokens", nil, nil)
	if contains(string(b), "shop-dev") || contains(string(b), `"ops"`) {
		t.Errorf("project admin lists other tokens: %s", b)
	}
	code, _, b := c.do("GET", "/v1/tokens", nil, nil)
	var toks []map[string]any
	_ = json.Unmarshal(b, &toks)
	revoked := 0
	for _, tk := range toks {
		if tk["principal_name"] == "shop-dev" {
			shopAdmin.must(403, "DELETE", "/v1/tokens/"+tk["id"].(string), nil)
			revoked++
		}
	}
	if code != 200 || revoked != 1 {
		t.Fatalf("owner token list: %d %s", code, b)
	}
	// Each failed look at another project is in the audit log as a denial.
	au := c.must(200, "GET", "/v1/audit?outcome=deny&resource=proj/blog", nil)
	if len(au["items"].([]any)) == 0 {
		t.Errorf("denied project access was not audited")
	}
}
