package server

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"ceci/internal/auth"
	"ceci/internal/store"
)

// TestRowLevelSecurity: a collection's CEL policies decide reads, creates,
// writes and deletes per row, lists fill their pages past refused rows, and
// the test endpoint explains a decision without changing anything.
func TestRowLevelSecurity(t *testing.T) {
	c, a := setup(t)
	base := "/v1/envs/dev"
	// Broken policies are refused with the reason.
	code, _, b := c.do("POST", base+"/collections", map[string]any{"name": "bad", "rls": map[string]string{"read": "row.owner =="}}, nil)
	if code != 400 || !contains(string(b), "read policy") {
		t.Fatalf("broken policy: %d %s", code, b)
	}
	c.must(201, "POST", base+"/collections", map[string]any{"name": "notes", "rls": map[string]string{
		"read":   `row.owner == principal.id || "ops" in principal.groups`,
		"create": `"team" in request.labels && request.labels.team in ["web", "ops"]`,
		"write":  `row.owner == principal.id`,
		"delete": `principal.admin`,
	}})
	kv := base + "/kv/notes/"

	ids := map[string]any{}
	newClient := func(name, role string) *client {
		t.Helper()
		pr := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": name,
			"bindings": []map[string]string{{"role": role, "scope": "proj/default/env/dev/**"}}})
		ids[name] = pr["id"]
		tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": pr["id"], "name": "t"})
		return &client{t: t, base: c.base, hc: &http.Client{}, token: tok["token"].(string)}
	}
	alice, bob, carol, admin := newClient("alice", "editor"), newClient("bob", "editor"), newClient("carol", "viewer"), newClient("dev-admin", "admin")
	// carol is in the "ops" group (as an OIDC sign-in would set it).
	err := a.Store.Tx(context.Background(), func(tx *store.Tx) error {
		return auth.SetGroupBindings(context.Background(), tx, int64(ids["carol"].(float64)), []string{"ops"}, nil)
	})
	if err != nil {
		t.Fatal(err)
	}

	web := map[string]string{"team": "web"}
	alice.must(403, "PUT", kv+"a1", map[string]any{"value": 1})                                           // create needs a team label
	alice.must(403, "PUT", kv+"a1", map[string]any{"value": 1, "labels": map[string]string{"team": "x"}}) // not an allowed team
	alice.must(201, "PUT", kv+"a1", map[string]any{"value": 1, "labels": web})
	alice.must(200, "GET", kv+"a1", nil)
	bob.must(404, "GET", kv+"a1", nil)   // read policy: not the owner, not ops
	carol.must(200, "GET", kv+"a1", nil) // ops group may read
	bob.must(403, "PUT", kv+"a1", map[string]any{"value": 2})
	bob.must(403, "POST", kv+"a1/incr", nil)
	alice.must(200, "PUT", kv+"a1", map[string]any{"value": 2})
	alice.must(404, "DELETE", kv+"a1", nil) // delete policy: admins only
	bob.must(403, "POST", base+"/kv/notes/_batch", map[string]any{"ops": []map[string]any{{"op": "put", "key": "a1", "value": 3}}})

	// Lists: with rows of two owners interleaved, each page is still full.
	for i := 0; i < 30; i++ {
		alice.must(201, "PUT", kv+fmt.Sprintf("k%02d-a", i), map[string]any{"value": i, "labels": web})
		bob.must(201, "PUT", kv+fmt.Sprintf("k%02d-b", i), map[string]any{"value": i, "labels": web})
	}
	seen, cursor, pages := 0, "", 0
	for {
		res := bob.must(200, "GET", base+"/kv/notes?limit=7&cursor="+cursor, nil)
		items := res["items"].([]any)
		for _, it := range items {
			if k := it.(map[string]any)["key"].(string); k[len(k)-1] != 'b' {
				t.Fatalf("bob listed %s", k)
			}
		}
		seen += len(items)
		pages++
		cursor, _ = res["next_cursor"].(string)
		if cursor == "" {
			break
		}
		if len(items) != 7 {
			t.Fatalf("page %d has %d items before the end", pages, len(items))
		}
	}
	if seen != 30 {
		t.Fatalf("bob saw %d of his 30 keys", seen)
	}
	res := carol.must(200, "GET", base+"/kv/notes?limit=500", nil)
	if n := len(res["items"].([]any)); n != 61 {
		t.Fatalf("ops member saw %d keys, want 61", n)
	}
	admin.must(204, "DELETE", kv+"a1", nil)

	// The test endpoint, with the saved policy and with a draft one.
	tr := c.must(200, "POST", base+"/collections/notes/rls/test", map[string]any{"action": "read", "principal": "bob", "key": "k01-a"})
	if tr["allowed"] != false || tr["row_exists"] != true {
		t.Fatalf("test bob: %v", tr)
	}
	tr = c.must(200, "POST", base+"/collections/notes/rls/test", map[string]any{"action": "read", "principal": "carol", "key": "k01-a"})
	if tr["allowed"] != true {
		t.Fatalf("test carol: %v", tr)
	}
	tr = c.must(200, "POST", base+"/collections/notes/rls/test", map[string]any{"action": "read", "principal": "bob", "key": "k01-a",
		"policy": map[string]string{"read": `row.key.endsWith("-a")`}})
	if tr["allowed"] != true {
		t.Fatalf("test draft: %v", tr)
	}
	tr = c.must(200, "POST", base+"/collections/notes/rls/test", map[string]any{"action": "read", "key": "x",
		"policy": map[string]string{"read": `row.owner ==`}})
	if tr["allowed"] != false || tr["error"] == nil {
		t.Fatalf("test broken: %v", tr)
	}
	bob.must(403, "POST", base+"/collections/notes/rls/test", map[string]any{"action": "read", "key": "x"})

	// Turning the policy off opens the rows to the collection's roles again.
	c.must(200, "PATCH", base+"/collections/notes", map[string]any{"rls": map[string]string{}})
	bob.must(200, "GET", kv+"k01-a", nil)

	au := c.must(200, "GET", "/v1/audit?outcome=deny&action=kv.get", nil)
	found := false
	for _, it := range au["items"].([]any) {
		if contains(fmt.Sprint(it.(map[string]any)["reason"]), "row-level security") {
			found = true
		}
	}
	if !found {
		t.Error("RLS refusals are not in the audit log with their reason")
	}
}
