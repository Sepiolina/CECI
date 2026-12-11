package server

import (
	"net/http"
	"testing"
)

// TestAutoMap: a caller that leaves the environment out of the path gets the
// one its address maps to; the most specific range wins; the allow list and
// permissions still apply.
func TestAutoMap(t *testing.T) {
	c, _ := setup(t)
	c.must(201, "PUT", "/v1/envs/prod/configs/app.env", map[string]any{"content": "WHERE=prod\n", "reason": "seed"})
	c.must(201, "PUT", "/v1/envs/staging/configs/app.env", map[string]any{"content": "WHERE=staging\n"})
	c.must(201, "PUT", "/v1/envs/dev/configs/app.env", map[string]any{"content": "WHERE=dev\n"})
	c.must(200, "PATCH", "/v1/envs/prod", map[string]any{"reason": "map", "network_policy": map[string]any{"auto_map_cidrs": []string{"10.0.0.0/8"}}})
	c.must(200, "PATCH", "/v1/envs/staging", map[string]any{"network_policy": map[string]any{"auto_map_cidrs": []string{"10.20.0.0/16"}}})
	// The same range cannot map two environments of a project.
	c.must(409, "PATCH", "/v1/envs/dev", map[string]any{"network_policy": map[string]any{"auto_map_cidrs": []string{"10.20.0.0/16"}}})

	get := func(path, ip string) (int, string, string) {
		code, h, b := c.do("GET", path, nil, map[string]string{"X-Forwarded-For": ip})
		return code, h.Get("X-CECI-Env"), string(b)
	}
	if code, env, body := get("/v1/config/app.env?format=raw", "10.1.2.3"); code != 200 || env != "prod" || body != "WHERE=prod\n" {
		t.Fatalf("10.1.2.3: %d %s %q", code, env, body)
	}
	if code, env, body := get("/v1/config/app.env?format=raw", "10.20.5.5"); code != 200 || env != "staging" || body != "WHERE=staging\n" {
		t.Fatalf("most specific range: %d %s %q", code, env, body)
	}
	if code, _, _ := get("/v1/config/app.env", "192.168.1.1"); code != 404 {
		t.Fatalf("unmapped address: %d", code)
	}
	code, _, body := get("/v1/projects/default/env", "10.20.5.5")
	if code != 200 || !contains(body, `"env":"staging"`) {
		t.Fatalf("which env: %d %s", code, body)
	}

	// KV through the mapped environment.
	c.must(201, "POST", "/v1/envs/staging/collections", map[string]any{"name": "flags"})
	code, h, b := c.do("PUT", "/v1/kv/flags/x", map[string]any{"value": 1}, map[string]string{"X-Forwarded-For": "10.20.0.9"})
	if code != 201 || h.Get("X-CECI-Env") != "staging" {
		t.Fatalf("kv put: %d %s", code, b)
	}
	c.must(200, "GET", "/v1/envs/staging/kv/flags/x", nil)

	// The mapped environment's allow list still applies.
	c.must(200, "PATCH", "/v1/envs/staging", map[string]any{"network_policy": map[string]any{
		"auto_map_cidrs": []string{"10.20.0.0/16"}, "deny_cidrs": []string{"10.20.9.0/24"}}})
	if code, _, _ := get("/v1/config/app.env", "10.20.9.1"); code != 403 {
		t.Fatalf("denied address mapped: %d", code)
	}

	// Permissions too: a service bound to dev only cannot read what prod maps.
	pr := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "devsvc",
		"bindings": []map[string]string{{"role": "service", "scope": "proj/default/env/dev/**"}}})
	tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": pr["id"], "name": "t"})
	svc := &client{t: t, base: c.base, hc: &http.Client{}, token: tok["token"].(string)}
	if code, _, _ := svc.do("GET", "/v1/config/app.env", nil, map[string]string{"X-Forwarded-For": "10.1.2.3"}); code != 403 {
		t.Fatalf("service bound to dev reading prod by address: %d", code)
	}
}
