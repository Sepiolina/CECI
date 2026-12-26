package server

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"slices"
	"testing"
	"time"

	"ceci/internal/auth"
	"ceci/internal/store"
)

func auditDenials(t *testing.T, st *store.Store, action string) int {
	t.Helper()
	var n int
	if err := st.R.QueryRow("SELECT COUNT(*) FROM audit WHERE action = ? AND outcome = 'deny'", action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// An admin manages principals and certificates but is not an owner, and must
// not become one by getting credentials of an owner.
func TestAdminCannotActAsOwner(t *testing.T) {
	owner, a, _ := setupFull(t)
	adm := newUser(t, owner, "adm", "admin")
	service := func(name, role string) any {
		return owner.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": name,
			"bindings": []map[string]string{{"role": role, "scope": "*"}}})["id"]
	}
	root, app := service("root-svc", "owner"), service("app-svc", "service")
	me := owner.must(200, "GET", "/v1/auth/me", nil)["principal"].(map[string]any)["id"]

	adm.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": app, "name": "fine"})
	for _, id := range []any{me, root} {
		adm.must(403, "POST", "/v1/tokens", map[string]any{"principal_id": id, "name": "x"})
	}
	if auditDenials(t, a.Store, "authz.owner") != 2 {
		t.Fatal("the refusals are not in the audit log")
	}
	owner.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": root, "name": "fine"})

	issue := func(name, svc string) map[string]any {
		return map[string]any{"name": name, "profile": "client", "service": svc, "keep_key": true}
	}
	adm.must(201, "POST", "/v1/certs/issue", issue("app-cert", "app-svc"))
	adm.must(403, "POST", "/v1/certs/issue", issue("root-cert", "root-svc"))
	adm.must(201, "POST", "/v1/enroll-tokens", map[string]any{"service": "app-svc", "cert_name": "app-host"})
	adm.must(403, "POST", "/v1/enroll-tokens", map[string]any{"service": "root-svc"})
	owner.must(201, "POST", "/v1/certs/issue", issue("root-cert", "root-svc"))
	adm.must(403, "POST", "/v1/certs/root-cert/download-link", nil)
	adm.must(403, "GET", "/v1/certs/root-cert/bundle", nil)
	adm.must(403, "POST", "/v1/certs/root-cert/renew", nil)
	adm.must(200, "GET", "/v1/certs/app-cert/bundle", nil)
	adm.must(200, "POST", "/v1/certs/root-cert/revoke", map[string]any{"reason": "lost"}) // stopping one is fine

	// The owner role that comes from a single sign-on group counts too.
	olga := owner.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": "olga", "password": "olga-long-password"})["id"]
	ctx := context.Background()
	if err := a.Store.Tx(ctx, func(tx *store.Tx) error {
		return auth.SetGroupBindings(ctx, tx, int64(olga.(float64)), []string{"it"}, []auth.Binding{{Role: "owner", Scope: "*"}})
	}); err != nil {
		t.Fatal(err)
	}
	path := "/v1/principals/" + fmt.Sprint(olga)
	adm.must(403, "PATCH", path, map[string]any{"password": "taken-over-password"})
	adm.must(403, "DELETE", path, nil)
	owner.must(204, "PATCH", path, map[string]any{"display_name": "Olga"})
}

// An owner's token that is limited to one project does no owner's work.
func TestScopedOwnerToken(t *testing.T) {
	owner, _, _ := setupFull(t)
	token := func(scopes ...string) *client {
		tok := owner.must(201, "POST", "/v1/tokens", map[string]any{"name": "t", "scopes": scopes})["token"].(string)
		return &client{t: t, base: owner.base, hc: &http.Client{}, token: tok}
	}
	small, full := token("proj/default/env/dev/**:read"), token("**:admin")
	why := map[string]any{"reason": "test"}
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/v1/pki/rotate-intermediate", nil},
		{"POST", "/v1/pki/rotate-codesign", nil},
		{"POST", "/v1/auth/jwt-keys/rotate", why},
		{"POST", "/v1/pki/release-keys/rotate", why},
		{"PUT", "/v1/features/acme", map[string]any{"on": true}},
		{"POST", "/v1/cert-profiles", map[string]any{"name": "mine"}},
	} {
		small.must(403, c.method, c.path, c.body)
	}
	full.must(200, "POST", "/v1/pki/rotate-intermediate", nil)
	full.must(200, "PUT", "/v1/features/acme", map[string]any{"on": true})
}

// Every place that asks for the password or a code again has the limit of the
// sign-in page, so a stolen session cannot be used to guess them.
func TestConfirmationsAreLimited(t *testing.T) {
	admin, _, _ := setupFull(t)
	user := func(name string) (*client, string) {
		c := newUser(t, admin, name, "editor")
		secret := c.must(200, "POST", "/v1/auth/totp/setup", map[string]string{"password": name + "-long-password"})["secret"].(string)
		return c, secret
	}
	wrongTen := func(c *client, code int, path string, body any) {
		t.Helper()
		for range 10 {
			c.must(code, "POST", path, body)
		}
	}
	t.Run("password", func(t *testing.T) {
		admin, _, _ := setupFull(t)
		c := newUser(t, admin, "cara", "editor")
		wrongTen(c, 403, "/v1/auth/totp/setup", map[string]string{"password": "guess"})
		c.must(429, "POST", "/v1/auth/totp/setup", map[string]string{"password": "cara-long-password"})
		// Not "wrong password": it may well be right.
		c.must(429, "POST", "/v1/auth/password", map[string]string{"current": "cara-long-password", "new": "another-long-password"})
	})
	c, secret := user("dora")
	c.must(200, "POST", "/v1/auth/totp/enable", map[string]string{"code": codeFor(t, secret, time.Now().Unix()/30)})
	wrongTen(c, 403, "/v1/auth/totp/recovery-codes", map[string]string{"code": "000000"})
	c.must(429, "POST", "/v1/auth/totp/recovery-codes", map[string]string{"code": "000000"})
	c.must(429, "POST", "/v1/auth/totp/disable", map[string]string{"password": "dora-long-password", "code": "000000"})
}

func TestPasskeyStartsPerAddress(t *testing.T) {
	c, _, env := setupFull(t)
	start := map[string]string{"origin": testOrigin}
	for range maxFlowsPerIP {
		c.must(200, "POST", "/v1/auth/passkey/login/start", start)
	}
	c.must(429, "POST", "/v1/auth/passkey/login/start", start)
	if n := len(env.srv.passkeys.m); n != maxFlowsPerIP {
		t.Fatalf("%d flows", n)
	}
}

// A change that cannot be applied is refused when it is requested, not when a
// second person approves it.
func TestFourEyesChecksFirst(t *testing.T) {
	admin, _ := setup(t)
	newUser(t, admin, "bea", "editor")
	admin.must(200, "PATCH", "/v1/envs/dev", map[string]any{"four_eyes": true})
	put := func(want int, name string, body map[string]any) {
		admin.must(want, "PUT", "/v1/envs/dev/configs/"+name, body)
	}
	put(400, "a.json", map[string]any{"content": `{"a": `})
	put(400, "a.json", map[string]any{"content": "{}", "format": "nope"})
	put(400, "a.json", map[string]any{"message": "no content"})
	put(202, "a.json", map[string]any{"content": `{"a": 1}`})
}

func TestConfigFormatChangeIsChecked(t *testing.T) {
	c, _ := setup(t)
	path := "/v1/envs/dev/configs/notes.txt"
	c.must(201, "PUT", path, map[string]any{"content": "not json", "format": "text"})
	c.must(400, "PUT", path, map[string]any{"format": "json"})
	if got := c.must(200, "GET", path+"?meta=1", nil)["config"].(map[string]any)["format"]; got != "text" {
		t.Fatalf("format is now %v", got)
	}
}

// The marks of masked values say whether they are equal, and nothing that
// helps to guess them.
func TestCompareMarks(t *testing.T) {
	c, _ := setup(t)
	for env, pw := range map[string]string{"dev": "hunter2", "staging": "hunter2", "prod": "other"} {
		c.must(201, "PUT", "/v1/envs/"+env+"/configs/m.env", map[string]any{"content": "DB_PASSWORD=" + pw + "\n", "reason": "r"})
	}
	marks := func() (out []string) {
		row := c.must(200, "GET", "/v1/compare?name=m.env&envs=dev,staging,prod", nil)["rows"].([]any)[0].(map[string]any)
		for _, e := range []string{"dev", "staging", "prod"} {
			cell := row["values"].(map[string]any)[e].(map[string]any)
			if cell["value"] != nil {
				t.Fatalf("secret sent: %v", cell)
			}
			out = append(out, cell["hash"].(string))
		}
		return out
	}
	a, b := marks(), marks()
	if a[0] != a[1] || a[0] == a[2] {
		t.Fatalf("marks: %v", a)
	}
	if slices.Equal(a, b) {
		t.Fatal("the marks are the same every time: they can be guessed")
	}
}

func TestKVEdges(t *testing.T) {
	c, _ := setup(t)
	c.must(201, "POST", "/v1/envs/dev/collections", map[string]any{"name": "n"})
	kv := "/v1/envs/dev/kv/n/"
	c.must(201, "PUT", kv+"big", map[string]any{"value": int64(math.MaxInt64 - 1)})
	c.must(200, "POST", kv+"big/incr", nil)
	c.must(409, "POST", kv+"big/incr", nil)
	c.must(200, "POST", kv+"big/incr", map[string]any{"by": -5})
	c.must(400, "POST", kv+"_batch", map[string]any{"ops": []map[string]any{{"op": "put", "key": "a\nb", "value": 1}}})
	ops := []map[string]any{}
	for i := range 100 {
		ops = append(ops, map[string]any{"key": fmt.Sprintf("k%03d", i), "value": i})
	}
	c.must(200, "POST", kv+"_batch", map[string]any{"ops": ops})
	if n := len(c.must(200, "GET", "/v1/envs/dev/kv/n?limit=1000", nil)["items"].([]any)); n != 101 {
		t.Fatalf("limit=1000 lists %d keys", n)
	}
}
