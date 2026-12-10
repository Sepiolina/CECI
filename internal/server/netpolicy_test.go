package server

import (
	"testing"
)

// TestNetworkPolicy: an environment's allow/deny lists and require_mtls gate
// its data, lists and compare leave it out, and the policy itself stays
// editable from anywhere so an admin cannot lock themselves out.
func TestNetworkPolicy(t *testing.T) {
	c, _ := setup(t)
	c.must(201, "PUT", "/v1/envs/prod/configs/app.env", map[string]any{"content": "A=1\n", "reason": "seed"})
	c.must(201, "PUT", "/v1/envs/dev/configs/app.env", map[string]any{"content": "A=2\n"})
	c.must(201, "POST", "/v1/envs/prod/collections", map[string]any{"name": "flags"})

	from := func(ip string) map[string]string { return map[string]string{"X-Forwarded-For": ip} }
	get := func(path, ip string) int {
		t.Helper()
		code, _, _ := c.do("GET", path, nil, from(ip))
		return code
	}

	// Validation, and prod is protected: changing its policy needs a reason.
	c.must(400, "PATCH", "/v1/envs/prod", map[string]any{"network_policy": map[string]any{"allow_cidrs": []string{"10.0.0.0/33"}}})
	c.must(400, "PATCH", "/v1/envs/prod", map[string]any{"network_policy": map[string]any{"allow_cidrs": []string{"10.0.0.0/8"}}})
	env := c.must(200, "PATCH", "/v1/envs/prod", map[string]any{"reason": "lock prod",
		"network_policy": map[string]any{"allow_cidrs": []string{"10.0.0.0/8", "192.168.1.7"}, "deny_cidrs": []string{"10.9.0.0/16"}}})
	np := env["network_policy"].(map[string]any)
	if np["allow_cidrs"].([]any)[1] != "192.168.1.7/32" {
		t.Fatalf("single address not normalised: %v", np)
	}

	if code := get("/v1/envs/prod/configs/app.env", "10.1.2.3"); code != 200 {
		t.Fatalf("allowed address: %d", code)
	}
	if code := get("/v1/envs/prod/configs/app.env", "192.168.1.7"); code != 200 {
		t.Fatalf("allowed single address: %d", code)
	}
	for _, ip := range []string{"203.0.113.5", "10.9.1.1", "127.0.0.1"} {
		for _, path := range []string{"/v1/envs/prod/configs/app.env", "/v1/envs/prod/kv/flags", "/v1/envs/prod/collections"} {
			if code := get(path, ip); code != 403 {
				t.Errorf("GET %s from %s = %d, want 403", path, ip, code)
			}
		}
	}
	code, _, _ := c.do("PUT", "/v1/envs/prod/kv/flags/x", map[string]any{"value": 1}, from("203.0.113.5"))
	if code != 403 {
		t.Errorf("write from outside: %d", code)
	}
	// Other environments are not affected.
	if code := get("/v1/envs/dev/configs/app.env", "203.0.113.5"); code != 200 {
		t.Errorf("dev from outside: %d", code)
	}
	// Lists and compare leave prod out when called from outside.
	_, _, b := c.do("GET", "/v1/configs", nil, from("203.0.113.5"))
	if countOf(string(b), `"env":"prod"`) != 0 || countOf(string(b), `"env":"dev"`) != 1 {
		t.Errorf("config list from outside: %s", b)
	}
	_, _, b = c.do("GET", "/v1/collections", nil, from("203.0.113.5"))
	if contains(string(b), "flags") {
		t.Errorf("collection list from outside: %s", b)
	}
	_, _, b = c.do("GET", "/v1/compare?name=app.env&envs=dev,prod", nil, from("203.0.113.5"))
	if !contains(string(b), "not reachable from here") {
		t.Errorf("compare from outside: %s", b)
	}
	// The policy stays editable from anywhere (no lock-out).
	code, _, b = c.do("PATCH", "/v1/envs/prod", map[string]any{"reason": "widen", "network_policy": map[string]any{
		"allow_cidrs": []string{"10.0.0.0/8", "203.0.113.0/24"}}}, from("203.0.113.5"))
	if code != 200 {
		t.Fatalf("edit policy from outside: %d %s", code, b)
	}
	if code := get("/v1/envs/prod/configs/app.env", "203.0.113.5"); code != 200 {
		t.Errorf("after widening: %d", code)
	}

	// require_mtls: a token caller is refused even from an allowed address.
	c.must(200, "PATCH", "/v1/envs/prod", map[string]any{"reason": "mtls", "network_policy": map[string]any{"require_mtls": true}})
	if code := get("/v1/envs/prod/configs/app.env", "10.1.2.3"); code != 403 {
		t.Errorf("session caller with require_mtls: %d", code)
	}
	// Clearing the policy opens it again.
	c.must(200, "PATCH", "/v1/envs/prod", map[string]any{"reason": "open", "network_policy": map[string]any{}})
	if code := get("/v1/envs/prod/configs/app.env", "203.0.113.5"); code != 200 {
		t.Errorf("after clearing: %d", code)
	}

	au := c.must(200, "GET", "/v1/audit?action=ip_denied", nil)
	if len(au["items"].([]any)) == 0 {
		t.Error("ip denials were not audited")
	}
}
