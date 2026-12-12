package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"ceci/internal/auth"
	"ceci/internal/config"
	"ceci/internal/fleet"
)

// TestCustomRoles covers RFC-005 section 10.2 (PR 11): the /v1/roles API,
// bindings to custom roles taking effect on the next request, owner-only
// roles that grant admin or sign, and delete while bound.
func TestCustomRoles(t *testing.T) {
	c, _, env := setupFull(t)
	c.must(201, "PUT", "/v1/envs/dev/configs/api.env", map[string]any{"content": "A=1\nAPI_KEY=dev-secret\n"})

	// ---- the list: built-ins first, in a fixed order ----
	list := c.must(200, "GET", "/v1/roles", nil)
	roles := list["roles"].([]any)
	want := []string{"owner", "admin", "editor", "viewer", "service", "auditor", "signer"}
	if len(roles) != len(want) {
		t.Fatalf("roles: %v", roles)
	}
	for i, n := range want {
		r := roles[i].(map[string]any)
		if r["name"] != n || r["builtin"] != true {
			t.Fatalf("role %d: %v", i, r)
		}
	}
	if b := roles[0].(map[string]any)["bindings"]; b != float64(1) {
		t.Fatalf("owner bindings: %v", b)
	}

	// ---- create ----
	got := c.must(201, "POST", "/v1/roles", map[string]any{"name": "lister", "description": "  lists configs ", "perms": []string{"read", "read"}})
	if p := got["perms"].([]any); len(p) != 1 || p[0] != "read" || got["description"] != "lists configs" || got["created_by"] != "admin" {
		t.Fatalf("created: %v", got)
	}
	got = c.must(201, "POST", "/v1/roles", map[string]any{"name": "gigi-runtime", "perms": []string{"use", "reveal", "read"}})
	if b, _ := json.Marshal(got["perms"]); string(b) != `["read","reveal","use"]` {
		t.Fatalf("perms are not canonical: %s", b)
	}
	if n := auditCount(t, env, "role.create", "allow"); n != 2 {
		t.Fatalf("role.create audits: %d", n)
	}
	c.must(409, "POST", "/v1/roles", map[string]any{"name": "lister", "perms": []string{"read"}})
	for _, n := range []string{"admin", "owner", "signer", "viewer", "Admin", "SIGNER"} {
		c.must(409, "POST", "/v1/roles", map[string]any{"name": n, "perms": []string{"read"}})
	}
	for name, in := range map[string]map[string]any{
		"upper case":      {"name": "Ops", "perms": []string{"read"}},
		"one letter":      {"name": "x", "perms": []string{"read"}},
		"digit first":     {"name": "1ops", "perms": []string{"read"}},
		"too long":        {"name": "a" + strings.Repeat("b", 32), "perms": []string{"read"}},
		"slash":           {"name": "ops/x", "perms": []string{"read"}},
		"space":           {"name": "ops x", "perms": []string{"read"}},
		"no perms":        {"name": "ops"},
		"empty perms":     {"name": "ops", "perms": []string{}},
		"unknown perm":    {"name": "ops", "perms": []string{"read", "fly"}},
		"perm case":       {"name": "ops", "perms": []string{"READ"}},
		"long text":       {"name": "ops", "perms": []string{"read"}, "description": strings.Repeat("d", 201)},
		"two lines":       {"name": "ops", "perms": []string{"read"}, "description": "a\nb"},
		"unknown field":   {"name": "ops", "perms": []string{"read"}, "builtin": true},
		"glob in name":    {"name": "ops*", "perms": []string{"read"}},
		"scoped perm":     {"name": "ops", "perms": []string{"proj/x:read"}},
		"name with colon": {"name": "ops:read", "perms": []string{"read"}},
	} {
		if code, _, b := c.do("POST", "/v1/roles", in, nil); code != 400 {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}
	// A name of exactly 32 characters is fine.
	c.must(201, "POST", "/v1/roles", map[string]any{"name": "a" + strings.Repeat("b", 31), "perms": []string{"audit"}})

	// ---- bindings use custom roles; unknown names are refused ----
	c.must(400, "POST", "/v1/principals", map[string]any{"kind": "user", "name": "ghosty", "password": "ghosty-long-password",
		"bindings": []map[string]string{{"role": "ghost", "scope": "*"}}})
	gp := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": "gina", "password": "gina-long-password",
		"bindings": []map[string]string{{"role": "lister", "scope": "env/dev/**"}}})
	gina := loginAs(t, c.base, "gina", "gina-long-password")
	gina.must(200, "GET", "/v1/envs/dev/configs", nil)
	gina.must(403, "GET", "/v1/envs/dev/configs/api.env", nil) // needs reveal
	gina.must(403, "PUT", "/v1/envs/dev/configs/api.env", map[string]any{"content": "A=2\n"})
	if l := listOf(t, gina, "/v1/envs/dev/configs"); len(l) != 1 {
		t.Fatalf("dev configs: %v", l)
	}
	if l := listOf(t, gina, "/v1/envs/prod/configs"); len(l) != 0 {
		t.Fatalf("prod is outside the binding: %v", l)
	}
	gina.must(403, "GET", "/v1/roles", nil)

	// ---- a change takes effect on the next request, without a restart ----
	upd := c.must(200, "PATCH", "/v1/roles/lister", map[string]any{"perms": []string{"read", "reveal"}})
	if b, _ := json.Marshal(upd["perms"]); string(b) != `["read","reveal"]` || upd["description"] != "lists configs" {
		t.Fatalf("updated: %v", upd)
	}
	gina.must(200, "GET", "/v1/envs/dev/configs/api.env", nil)
	gina.must(403, "PUT", "/v1/envs/dev/configs/api.env", map[string]any{"content": "A=2\n"})
	var detail string
	env.srv.st.R.QueryRow("SELECT detail FROM audit WHERE action = 'role.update' ORDER BY id DESC LIMIT 1").Scan(&detail)
	if !strings.Contains(detail, `"old_perms":["read"]`) || !strings.Contains(detail, `"perms":["read","reveal"]`) {
		t.Fatalf("role.update detail: %s", detail)
	}
	if r := c.must(200, "PATCH", "/v1/roles/lister", map[string]any{"description": "reads dev"}); len(r["perms"].([]any)) != 2 {
		t.Fatalf("a description change touched the perms: %v", r)
	}
	if r := c.must(200, "PATCH", "/v1/roles/lister", map[string]any{}); r["description"] != "reads dev" {
		t.Fatalf("an empty patch changed the role: %v", r)
	}
	c.must(400, "PATCH", "/v1/roles/lister", map[string]any{"perms": []string{}})
	c.must(400, "PATCH", "/v1/roles/lister", map[string]any{"name": "other"})
	c.must(400, "PATCH", "/v1/roles/viewer", map[string]any{"perms": []string{"read", "admin"}})
	c.must(404, "PATCH", "/v1/roles/nope", map[string]any{"perms": []string{"read"}})

	// ---- delete while bound: 409 with the bindings ----
	code, _, b := c.do("DELETE", "/v1/roles/lister", nil, nil)
	var inUse struct {
		Type     string             `json:"type"`
		Bindings []auth.RoleBinding `json:"bindings"`
		Groups   []string           `json:"group_bindings"`
	}
	_ = json.Unmarshal(b, &inUse)
	if code != 409 || inUse.Type != "urn:ceci:problem:role-in-use" || len(inUse.Bindings) != 1 ||
		inUse.Bindings[0].Principal != "gina" || inUse.Bindings[0].Scope != "proj/default/env/dev/**" {
		t.Fatalf("delete while bound: %d %s", code, b)
	}
	// OIDC group_bindings in the config count as uses too.
	env.cfg.Auth.OIDC.GroupBindings = map[string][]config.RoleBinding{"runtime": {{Role: "gigi-runtime", Scope: "proj/default/**"}}}
	code, _, b = c.do("DELETE", "/v1/roles/gigi-runtime", nil, nil)
	if code != 409 || !strings.Contains(string(b), `"group_bindings":["runtime"]`) || !strings.Contains(string(b), `"bindings":[]`) {
		t.Fatalf("delete named in group_bindings: %d %s", code, b)
	}
	env.cfg.Auth.OIDC.GroupBindings = nil
	c.must(204, "DELETE", "/v1/roles/gigi-runtime", nil)
	c.must(404, "DELETE", "/v1/roles/gigi-runtime", nil)
	c.must(400, "DELETE", "/v1/roles/admin", nil)
	c.must(204, "PATCH", "/v1/principals/"+itoa(gp["id"]), map[string]any{"bindings": []map[string]string{}})
	c.must(204, "DELETE", "/v1/roles/lister", nil)
	gina.must(404, "GET", "/v1/envs/dev/configs", nil) // no binding left: the project is hidden
	if n := auditCount(t, env, "role.delete", "allow"); n != 2 {
		t.Fatalf("role.delete audits: %d", n)
	}

	// ---- owner-only: roles that grant admin or sign ----
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": "ada", "password": "ada-long-password",
		"bindings": []map[string]string{{"role": "admin", "scope": "*"}}})
	ada := loginAs(t, c.base, "ada", "ada-long-password")
	ada.must(200, "GET", "/v1/roles", nil)
	ada.must(201, "POST", "/v1/roles", map[string]any{"name": "reader", "perms": []string{"read", "audit"}})
	ada.must(403, "POST", "/v1/roles", map[string]any{"name": "mini-admin", "perms": []string{"read", "admin"}})
	ada.must(403, "POST", "/v1/roles", map[string]any{"name": "ci-signer", "perms": []string{"sign"}})
	ada.must(403, "PATCH", "/v1/roles/reader", map[string]any{"perms": []string{"read", "admin"}})
	ada.must(403, "PATCH", "/v1/roles/reader", map[string]any{"perms": []string{"read", "sign"}})
	c.must(201, "POST", "/v1/roles", map[string]any{"name": "ci-signer", "perms": []string{"read", "sign"}})
	ada.must(403, "PATCH", "/v1/roles/ci-signer", map[string]any{"perms": []string{"read"}})
	ada.must(403, "PATCH", "/v1/roles/ci-signer", map[string]any{"description": "renamed"})
	ada.must(403, "DELETE", "/v1/roles/ci-signer", nil)
	if n := auditCount(t, env, "authz.owner", "deny"); n != 7 {
		t.Fatalf("owner-only denials audited: %d", n)
	}
	if r := c.must(200, "GET", "/v1/roles", nil)["roles"].([]any); len(r) != 10 {
		t.Fatalf("roles after denials: %v", r)
	}
	ada.must(200, "PATCH", "/v1/roles/reader", map[string]any{"perms": []string{"read"}})
	ada.must(204, "DELETE", "/v1/roles/reader", nil)
	c.must(200, "PATCH", "/v1/roles/ci-signer", map[string]any{"perms": []string{"read"}})
	ada.must(204, "DELETE", "/v1/roles/ci-signer", nil)

	// ---- only admins of "principals" manage roles ----
	padmin := serviceClient(t, c, "proj-admin", "admin", "proj/default/**")
	padmin.must(403, "GET", "/v1/roles", nil)
	padmin.must(403, "POST", "/v1/roles", map[string]any{"name": "sneaky", "perms": []string{"read"}})
	padmin.must(403, "DELETE", "/v1/roles/"+"a"+strings.Repeat("b", 31), nil)
}

// TestCustomRolePrincipal checks how a loaded principal sees custom roles:
// built-ins always win, a binding to a role without a row grants nothing, and
// capability content uses the custom perms.
func TestCustomRolePrincipal(t *testing.T) {
	c, _, env := setupFull(t)
	ctx := context.Background()
	c.must(201, "POST", "/v1/roles", map[string]any{"name": "vault-writer", "perms": []string{"read", "write", "use"}})
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "vw", "bindings": []map[string]string{
		{"role": "vault-writer", "scope": "proj/default/env/dev/**"}, {"role": "viewer", "scope": "proj/default/env/test/**"}}})
	p, err := env.srv.auth.PrincipalByName(ctx, env.srv.st.R, "vw")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Can(auth.PermWrite, "proj/default/env/dev/configs/x") || p.Can(auth.PermReveal, "proj/default/env/dev/configs/x") ||
		p.Can(auth.PermWrite, "proj/default/env/test/configs/x") || !p.CanAny(auth.PermUse) || p.CanAny(auth.PermAdmin) {
		t.Fatal("custom perms are not applied")
	}
	if r := p.RolesOn("proj/default/env/dev/configs/x"); len(r) != 1 || r[0] != "vault-writer" {
		t.Fatalf("RolesOn: %v", r)
	}
	caps := capabilitiesOf(p, env.srv.licenseStatus())
	joined := strings.Join(caps.Scopes, " ")
	if !strings.Contains(joined, "proj/default/env/dev/**:write") || !strings.Contains(joined, "proj/default/env/dev/**:use") ||
		strings.Contains(joined, "dev/**:reveal") || !strings.Contains(strings.Join(caps.Roles, " "), "vault-writer") {
		t.Fatalf("capabilities: %v %v", caps.Roles, caps.Scopes)
	}
	if g := p.GrantScopes(auth.PermWrite); len(g) != 1 || g[0].Glob != "proj/default/env/dev/**" {
		t.Fatalf("GrantScopes: %v", g)
	}

	// A row cannot shadow a built-in role, even if written by hand.
	if _, err := env.srv.st.W.Exec(`INSERT INTO roles(name, perms, created_by, created_at, updated_by, updated_at)
		VALUES('viewer', '["read","admin"]', 'x', 0, 'x', 0)`); err != nil {
		t.Fatal(err)
	}
	// A binding to a role without a row (written by hand) grants nothing.
	if _, err := env.srv.st.W.Exec(`INSERT INTO role_bindings(principal_id, role, scope, source)
		SELECT id, 'ghost', '*', '' FROM principals WHERE name = 'vw'`); err != nil {
		t.Fatal(err)
	}
	// A stored perm list that does not parse grants nothing either.
	if _, err := env.srv.st.W.Exec(`INSERT INTO roles(name, perms, created_by, created_at, updated_by, updated_at)
		VALUES('broken', 'admin', 'x', 0, 'x', 0), ('odd', '["read","root"]', 'x', 0, 'x', 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.srv.st.W.Exec(`INSERT INTO role_bindings(principal_id, role, scope, source)
		SELECT id, 'broken', '*', '' FROM principals WHERE name = 'vw'`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.srv.st.W.Exec(`INSERT INTO role_bindings(principal_id, role, scope, source)
		SELECT id, 'odd', 'proj/zzz/**', '' FROM principals WHERE name = 'vw'`); err != nil {
		t.Fatal(err)
	}
	p, err = env.srv.auth.PrincipalByName(ctx, env.srv.st.R, "vw")
	if err != nil {
		t.Fatal(err)
	}
	if p.Can(auth.PermAdmin, "proj/default/env/test") || p.CanAny(auth.PermAdmin) || p.Sees("proj/other") ||
		p.Can(auth.PermRead, "proj/other/env/x") || !p.Can(auth.PermRead, "proj/zzz/env/x") || p.Can(auth.PermWrite, "proj/zzz/env/x") {
		// "odd" keeps its known perm (read) and nothing else.
		t.Fatalf("hand-written rows changed rights: %v", p.Bindings)
	}
	if r := p.RolesOn("proj/q"); strings.Contains(strings.Join(r, " "), "ghost") || strings.Contains(strings.Join(r, " "), "broken") {
		t.Fatalf("RolesOn lists roles that grant nothing: %v", r)
	}
}

func itoa(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestFleetCustomRoles keeps fleet services contained with custom roles (PR 10
// carry-over): a role is judged by its perms, not its name.
func TestFleetCustomRoles(t *testing.T) {
	c, _, env := setupFull(t)
	base := c.base
	sign := withLicense(t, env)
	applyLicense(t, c, sign())

	c.must(201, "POST", "/v1/roles", map[string]any{"name": "fleet-ops", "perms": []string{"read", "write", "use"}})
	c.must(201, "POST", "/v1/roles", map[string]any{"name": "proj-boss", "perms": []string{"read", "admin"}})
	c.must(201, "POST", "/v1/roles", map[string]any{"name": "trust-read", "perms": []string{"read"}})
	c.must(201, "POST", "/v1/roles", map[string]any{"name": "trust-write", "perms": []string{"read", "write"}})
	svc := func(name string, b ...map[string]string) {
		c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": name, "bindings": b})
	}
	bind := func(role, scope string) map[string]string { return map[string]string{"role": role, "scope": scope} }
	svc("ops-agent", bind("fleet-ops", "proj/default/**"), bind("trust-read", "trust"))
	svc("boss-agent", bind("proj-boss", "proj/default"))
	svc("pushy-agent", bind("fleet-ops", "proj/default/**"), bind("trust-write", "trust"))
	svc("spare-agent", bind("trust-read", "proj/default/**"))
	tok := func(name, service string) (int, map[string]any) {
		code, _, b := c.do("POST", "/v1/projects/default/fleet-tokens", map[string]any{"name": name, "service": service,
			"cert_profile": "short-client-8h", "allow_cidrs": []string{"127.0.0.0/8"}, "max_uses": 5, "expires_in": "1d"}, nil)
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return code, out
	}
	code, ops := tok("ops", "ops-agent")
	if code != 201 {
		t.Fatalf("custom role inside the project: %d %v", code, ops)
	}
	if code, out := tok("boss", "boss-agent"); code != 403 || !strings.Contains(out["detail"].(string), "grants admin") {
		t.Fatalf("custom role with admin: %d %v", code, out)
	}
	if code, out := tok("pushy", "pushy-agent"); code != 403 {
		t.Fatalf("custom role that writes on trust: %d %v", code, out)
	}
	spare := c.must(201, "POST", "/v1/projects/default/fleet-tokens", map[string]any{"name": "spare", "service": "spare-agent",
		"cert_profile": "short-client-8h", "allow_cidrs": []string{"127.0.0.0/8"}, "max_uses": 5, "expires_in": "1d"})

	// A role held by a fleet service may not start granting admin...
	code, _, b := c.do("PATCH", "/v1/roles/fleet-ops", map[string]any{"perms": []string{"read", "write", "use", "admin"}}, nil)
	if code != 409 || !strings.Contains(string(b), "ops-agent") {
		t.Fatalf("admin on a fleet role: %d %s", code, b)
	}
	// ...but other changes are fine.
	c.must(200, "PATCH", "/v1/roles/fleet-ops", map[string]any{"perms": []string{"read", "reveal", "write", "use"}})
	h := mustEnroll(t, base, spare["token"].(string), machine("spare-1"), "spare-1")

	// Enrollment re-checks inside its transaction: a role changed behind the
	// API's back (here by hand) stops new enrollments.
	if _, err := env.srv.st.W.Exec(`UPDATE roles SET perms = '["read","admin"]' WHERE name = 'trust-read'`); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := fleetEnroll(t, base, spare["token"].(string), machine("spare-2"), "spare-2"); code != 403 {
		t.Fatalf("enroll after the role gained admin: %d %v", code, out)
	}
	if _, err := env.srv.st.W.Exec(`UPDATE roles SET perms = '["read"]' WHERE name = 'trust-read'`); err != nil {
		t.Fatal(err)
	}
	spareID, _, _ := fleet.ParseToken(spare["token"].(string))
	// With the token revoked and the host revoked, the role is no longer
	// held by an active fleet service.
	c.must(200, "POST", "/v1/projects/default/fleet-tokens/"+spareID+"/revoke", map[string]any{"reason": "done"})
	code, _, b = c.do("PATCH", "/v1/roles/trust-read", map[string]any{"perms": []string{"read", "admin"}}, nil)
	if code != 409 || !strings.Contains(string(b), "spare-agent") {
		t.Fatalf("host still active: %d %s", code, b)
	}
	c.must(200, "POST", "/v1/projects/default/hosts/revoke", map[string]any{"ids": []int64{h.id}, "reason": "test", "expect_count": 1})
	code, _, b = c.do("PATCH", "/v1/roles/trust-read", map[string]any{"perms": []string{"read", "admin"}}, nil)
	if code != 409 || !strings.Contains(string(b), "ops-agent") || strings.Contains(string(b), "spare-agent") {
		t.Fatalf("only ops-agent holds it now: %d %s", code, b)
	}
	opsID, _, _ := fleet.ParseToken(ops["token"].(string))
	c.must(200, "POST", "/v1/projects/default/fleet-tokens/"+opsID+"/revoke", map[string]any{"reason": "done"})
	c.must(200, "PATCH", "/v1/roles/trust-read", map[string]any{"perms": []string{"read", "admin"}})
}
