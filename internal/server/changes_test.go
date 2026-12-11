package server

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"testing"
)

// loginAs signs a user in with a browser session (cookie + CSRF).
func loginAs(t *testing.T, base, name, pw string) *client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, base: base, hc: &http.Client{Jar: jar}}
	me := c.must(200, "POST", "/v1/auth/login", map[string]string{"username": name, "password": pw})
	c.csrf = me["csrf"].(string)
	return c
}

func TestFourEyes(t *testing.T) {
	admin, _ := setup(t)
	cfg := "/v1/envs/prod/configs/app.env"
	admin.must(201, "PUT", cfg, map[string]any{"content": "A=1\nB=2\n", "reason": "seed"})

	// One person cannot turn it on: nobody could approve.
	admin.must(400, "PATCH", "/v1/envs/prod", map[string]any{"four_eyes": true})
	admin.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": "bea", "password": "bea-long-password",
		"bindings": []map[string]string{{"role": "editor", "scope": "*"}}})
	env := admin.must(200, "PATCH", "/v1/envs/prod", map[string]any{"four_eyes": true})
	if env["four_eyes"] != true {
		t.Fatalf("env: %v", env)
	}
	bea := loginAs(t, admin.base, "bea", "bea-long-password")
	pr := admin.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "deployer",
		"bindings": []map[string]string{{"role": "editor", "scope": "*"}}})
	tok := admin.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": pr["id"], "name": "t"})
	svc := &client{t: t, base: admin.base, hc: &http.Client{}, token: tok["token"].(string)}

	// A change waits; nothing is applied yet.
	res := admin.must(202, "PUT", cfg, map[string]any{"content": "A=1\nB=3\nC=4\n", "reason": "bump B"})
	cr := res["change_request"].(map[string]any)
	id := fmt.Sprint(cr["id"])
	if cr["status"] != "pending" || cr["base_version"].(float64) != 1 {
		t.Fatalf("request: %v", cr)
	}
	if sum := cr["summary"].(map[string]any); len(sum["changed"].([]any)) != 1 || len(sum["added"].([]any)) != 1 {
		t.Fatalf("summary: %v", sum)
	}
	if _, _, b := admin.do("GET", cfg+"?format=raw", nil, nil); string(b) != "A=1\nB=2\n" {
		t.Fatalf("applied before approval: %q", b)
	}
	admin.must(400, "PUT", cfg, map[string]any{"content": "X=1\n"}) // protected: still needs a reason

	base := "/v1/projects/default/changes/"
	// Not by the requester, not by a service.
	admin.must(403, "POST", base+id+"/approve", nil)
	svc.must(403, "POST", base+id+"/approve", nil)
	// The second person sees what would change, and approves.
	d := bea.must(200, "GET", base+id, nil)
	if d["proposed"] != "A=1\nB=3\nC=4\n" || d["current"] != "A=1\nB=2\n" || d["can_decide"] != true {
		t.Fatalf("detail: %v", d)
	}
	ap := bea.must(200, "POST", base+id+"/approve", map[string]any{"note": "looks good"})
	if c := ap["change_request"].(map[string]any); c["status"] != "approved" || c["decided_by"] != "bea" || c["result_version"].(float64) != 2 {
		t.Fatalf("approved: %v", c)
	}
	if _, _, b := admin.do("GET", cfg+"?format=raw", nil, nil); string(b) != "A=1\nB=3\nC=4\n" {
		t.Fatalf("not applied: %q", b)
	}
	bea.must(409, "POST", base+id+"/approve", nil) // decided already
	// The applied change is the requester's, approved by the second person.
	au := admin.must(200, "GET", "/v1/audit?action=config.update", nil)
	ev := au["items"].([]any)[0].(map[string]any)
	if ev["actor_name"] != "admin" || ev["detail"].(map[string]any)["approved_by"] != "bea" {
		t.Fatalf("audit of the applied change: %v", ev)
	}

	// Two requests on the same version: once one is applied, the other is stale.
	r1 := admin.must(202, "PUT", cfg, map[string]any{"content": "A=10\n", "reason": "r1"})["change_request"].(map[string]any)
	r2 := admin.must(202, "PUT", cfg, map[string]any{"content": "A=20\n", "reason": "r2"})["change_request"].(map[string]any)
	bea.must(200, "POST", base+fmt.Sprint(r1["id"])+"/approve", nil)
	bea.must(409, "POST", base+fmt.Sprint(r2["id"])+"/approve", nil)
	if c := bea.must(200, "GET", base+fmt.Sprint(r2["id"]), nil)["change_request"].(map[string]any); c["status"] != "failed" {
		t.Fatalf("stale request: %v", c)
	}

	// Reject, and withdraw one's own.
	r3 := admin.must(202, "PUT", cfg, map[string]any{"content": "A=30\n", "reason": "r3"})["change_request"].(map[string]any)
	bea.must(200, "POST", base+fmt.Sprint(r3["id"])+"/reject", map[string]any{"note": "no"})
	r4 := admin.must(202, "PUT", cfg, map[string]any{"content": "A=40\n", "reason": "r4"})["change_request"].(map[string]any)
	if c := admin.must(200, "POST", base+fmt.Sprint(r4["id"])+"/reject", nil)["change_request"].(map[string]any); c["status"] != "cancelled" {
		t.Fatalf("withdrawn: %v", c)
	}

	// Rollback and delete also wait for approval.
	rb := admin.must(202, "POST", cfg+"/rollback", map[string]any{"version": 1, "reason": "undo"})["change_request"].(map[string]any)
	bea.must(200, "POST", base+fmt.Sprint(rb["id"])+"/approve", nil)
	if _, _, b := admin.do("GET", cfg+"?format=raw", nil, nil); string(b) != "A=1\nB=2\n" {
		t.Fatalf("rollback: %q", b)
	}
	del := admin.must(202, "DELETE", cfg+"?reason=gone", nil)["change_request"].(map[string]any)
	admin.must(200, "GET", cfg, nil)
	bea.must(200, "POST", base+fmt.Sprint(del["id"])+"/approve", nil)
	admin.must(404, "GET", cfg, nil)

	// Lists: pending only, and who may decide.
	admin.must(202, "PUT", cfg, map[string]any{"content": "N=1\n", "reason": "new"})
	_, _, b := bea.do("GET", "/v1/projects/default/changes?status=pending", nil, nil)
	if countOf(string(b), `"status":"pending"`) != 1 || !contains(string(b), `"can_decide":true`) {
		t.Fatalf("pending list: %s", b)
	}
	// Other environments and KV are not affected.
	admin.must(201, "PUT", "/v1/envs/dev/configs/app.env", map[string]any{"content": "A=1\n"})
	admin.must(201, "POST", "/v1/envs/prod/collections", map[string]any{"name": "flags"})
	admin.must(201, "PUT", "/v1/envs/prod/kv/flags/x", map[string]any{"value": 1})
	// Turning it off needs a reason.
	admin.must(400, "PATCH", "/v1/envs/prod", map[string]any{"four_eyes": false})
	admin.must(200, "PATCH", "/v1/envs/prod", map[string]any{"four_eyes": false, "reason": "done"})
	admin.must(201, "PUT", cfg, map[string]any{"content": "Z=1\n", "reason": "direct again"})
}
