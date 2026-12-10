package server

import (
	"net/http"
	"testing"
)

// TestKVPrivateRows: a private row is readable and writable only by the
// principal that created it and by admins of the collection.
func TestKVPrivateRows(t *testing.T) {
	c, _ := setup(t)
	base := "/v1/projects/default/envs/dev"
	c.must(201, "POST", base+"/collections", map[string]any{"name": "prefs", "mode": "persistent"})
	kv := base + "/kv/prefs/"

	newClient := func(name, role string) *client {
		t.Helper()
		pr := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": name,
			"bindings": []map[string]string{{"role": role, "scope": "proj/default/env/dev/**"}}})
		tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": pr["id"], "name": "t"})
		return &client{t: t, base: c.base, hc: &http.Client{}, token: tok["token"].(string)}
	}
	alice, bob := newClient("alice", "editor"), newClient("bob", "editor")
	devAdmin := newClient("dev-admin", "admin")

	// Alice creates a private row and a shared one.
	it := alice.must(201, "PUT", kv+"a-secret", map[string]any{"value": map[string]int{"n": 1}, "access": "private"})
	if it["access"] != "private" || it["owner"] != "alice" {
		t.Fatalf("create: %v", it)
	}
	alice.must(201, "PUT", kv+"shared", map[string]any{"value": 1})
	alice.must(200, "GET", kv+"a-secret", nil)

	// Bob, with the same editor role, cannot see or touch the private row.
	bob.must(404, "GET", kv+"a-secret", nil)
	bob.must(403, "PUT", kv+"a-secret", map[string]any{"value": 2})
	bob.must(403, "PATCH", kv+"a-secret", map[string]any{"labels": map[string]string{"x": "y"}})
	bob.must(404, "DELETE", kv+"a-secret", nil)
	bob.must(403, "POST", kv+"a-secret/incr", nil)
	bob.must(403, "POST", base+"/kv/prefs/_batch", map[string]any{"ops": []map[string]any{{"op": "delete", "key": "a-secret"}}})
	bob.must(403, "POST", base+"/kv/prefs/_batch", map[string]any{"ops": []map[string]any{{"op": "put", "key": "a-secret", "value": 3}}})
	_, _, b := bob.do("GET", base+"/kv/prefs", nil, nil)
	if contains(string(b), "a-secret") || !contains(string(b), `"key":"shared"`) {
		t.Fatalf("bob's list: %s", b)
	}
	// Bob may still use shared rows, but cannot make Alice's shared row private.
	bob.must(200, "PUT", kv+"shared", map[string]any{"value": 2})
	bob.must(403, "PATCH", kv+"shared", map[string]any{"access": "private"})
	bob.must(400, "PUT", kv+"own", map[string]any{"value": 1, "access": "secret"})

	// Admins of the collection see and change every row.
	_, _, b = devAdmin.do("GET", base+"/kv/prefs", nil, nil)
	if !contains(string(b), "a-secret") {
		t.Fatalf("admin list: %s", b)
	}
	devAdmin.must(200, "GET", kv+"a-secret", nil)
	devAdmin.must(200, "PUT", kv+"a-secret", map[string]any{"value": map[string]int{"n": 9}})
	got := alice.must(200, "GET", kv+"a-secret", nil)
	if got["owner"] != "alice" || got["access"] != "private" {
		t.Fatalf("an admin write keeps owner and access: %v", got)
	}

	// The owner can make the row shared again; then Bob sees it.
	alice.must(200, "PATCH", kv+"a-secret", map[string]any{"access": "shared"})
	bob.must(200, "GET", kv+"a-secret", nil)
	alice.must(200, "PATCH", kv+"a-secret", map[string]any{"access": "private"})
	alice.must(204, "DELETE", kv+"a-secret", nil)

	// Refusals are audited.
	for _, action := range []string{"kv.get", "kv.write", "kv.delete", "kv.incr", "kv.batch"} {
		au := c.must(200, "GET", "/v1/audit?outcome=deny&action="+action, nil)
		if len(au["items"].([]any)) == 0 {
			t.Errorf("refused %s on a private row was not audited", action)
		}
	}
}
