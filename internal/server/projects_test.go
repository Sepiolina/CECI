package server

import (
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
	sc.must(403, "GET", "/v1/envs/prod/configs/api.env", nil)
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
