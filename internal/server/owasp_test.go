package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func bind(role, scope string) []map[string]string {
	return []map[string]string{{"role": role, "scope": scope}}
}

func withToken(t *testing.T, owner *client, scopes ...string) *client {
	t.Helper()
	tok := owner.must(201, "POST", "/v1/tokens", map[string]any{"name": "t", "scopes": scopes})["token"].(string)
	return &client{t: t, base: owner.base, hc: &http.Client{}, token: tok}
}

// A proxy may add its own X-Forwarded-For line below the one the client sent.
func TestForwardedForLines(t *testing.T) {
	c, _ := setup(t)
	c.must(201, "PUT", "/v1/envs/dev/configs/app.env", map[string]any{"content": "A=1\n"})
	c.must(200, "PATCH", "/v1/envs/dev", map[string]any{"network_policy": map[string]any{"allow_cidrs": []string{"10.0.0.0/8"}}})
	for _, tc := range []struct {
		want  int
		lines []string
	}{
		{200, []string{"10.1.1.1"}},
		{403, []string{"203.0.113.5"}},
		{403, []string{"10.1.1.1, 203.0.113.5"}},
		{403, []string{"10.1.1.1", "203.0.113.5"}},
		{200, []string{"203.0.113.5", "10.1.1.1"}},
		{200, []string{"203.0.113.5", "10.1.1.1, 127.0.0.1"}},
	} {
		req, _ := http.NewRequest("GET", c.base+"/v1/envs/dev/configs/app.env", nil)
		for _, l := range tc.lines {
			req.Header.Add("X-Forwarded-For", l)
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%q: %d, want %d", tc.lines, resp.StatusCode, tc.want)
		}
	}
}

// Nobody gives away, or gets credentials with, more access than they have.
func TestLimitedAdminStaysLimited(t *testing.T) {
	owner, a, _ := setupFull(t)
	person := func(name, role, scope string) (*client, string) {
		id := owner.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": name,
			"password": name + "-long-password", "bindings": bind(role, scope)})["id"]
		return loginAs(t, owner.base, name, name+"-long-password"), fmt.Sprint("/v1/principals/", id)
	}
	service := func(name string, bindings any) any {
		return owner.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": name, "bindings": bindings})["id"]
	}
	ops, _ := service("ops", bind("admin", "*")), service("plain", bind("viewer", "cert/**"))
	issue := func(name, svc string) map[string]any {
		return map[string]any{"name": name, "profile": "client", "service": svc, "keep_key": true}
	}

	t.Run("certificates", func(t *testing.T) {
		c, _ := person("certs", "admin", "cert/**")
		c.must(403, "POST", "/v1/certs/issue", issue("x", "ops"))
		c.must(403, "POST", "/v1/enroll-tokens", map[string]any{"service": "ops"})
		c.must(201, "POST", "/v1/certs/issue", issue("y", "plain"))
		c.must(201, "POST", "/v1/enroll-tokens", map[string]any{"service": "plain", "cert_name": "z"})
		owner.must(201, "POST", "/v1/certs/issue", issue("ops-cert", "ops"))
		c.must(403, "GET", "/v1/certs/ops-cert/bundle", nil)
		c.must(403, "POST", "/v1/certs/ops-cert/download-link", nil)
		c.must(403, "POST", "/v1/certs/ops-cert/renew", nil)
		if auditDenials(t, a.Store, "authz.credentials") != 5 {
			t.Fatal("the refusals are not in the audit log")
		}
	})

	t.Run("principals", func(t *testing.T) {
		c, self := person("people", "admin", "principals")
		_, boss := person("boss", "admin", "*")
		_, peer := person("peer", "admin", "principals")
		c.must(403, "PATCH", self, map[string]any{"bindings": bind("admin", "*")})
		c.must(403, "PATCH", self, map[string]any{"bindings": append(bind("admin", "principals"), bind("viewer", "proj/**")...)})
		c.must(403, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "n", "bindings": bind("editor", "proj/default/**")})
		c.must(403, "PATCH", boss, map[string]any{"password": "taken-over-password"})
		c.must(403, "POST", "/v1/tokens", map[string]any{"principal_id": ops, "name": "x"})
		// What is within reach, or stays as it is, is fine.
		c.must(204, "PATCH", peer, map[string]any{"password": "forgot-my-password"})
		c.must(204, "PATCH", boss, map[string]any{"bindings": bind("admin", "*"), "display_name": "Boss"})
		c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "m", "bindings": bind("viewer", "principals")})

		// A role that somebody holds is not widened beyond that either.
		c.must(201, "POST", "/v1/roles", map[string]any{"name": "looker", "perms": []string{"read"}})
		c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "l", "bindings": bind("looker", "principals")})
		c.must(200, "PATCH", "/v1/roles/looker", map[string]any{"perms": []string{"read", "write"}})
		owner.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "k", "bindings": bind("looker", "proj/**")})
		c.must(403, "PATCH", "/v1/roles/looker", map[string]any{"perms": []string{"read", "write", "reveal"}})
		c.must(200, "PATCH", "/v1/roles/looker", map[string]any{"perms": []string{"read"}})
	})

	t.Run("project admin", func(t *testing.T) {
		c, _ := person("shop", "admin", "proj/default/**")
		c.must(403, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "s", "bindings": bind("viewer", "proj/default/**")})
		both, _ := person("shop2", "admin", "proj/default/**")
		owner.must(204, "PATCH", "/v1/principals/"+fmt.Sprint(both.must(200, "GET", "/v1/auth/me", nil)["principal"].(map[string]any)["id"]),
			map[string]any{"bindings": append(bind("admin", "proj/default/**"), bind("admin", "principals")...)})
		both.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "s", "bindings": bind("editor", "proj/default/env/dev/**")})
		both.must(403, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "s2", "bindings": bind("editor", "proj/*/env/dev/**")})
	})

	t.Run("limited owner token", func(t *testing.T) {
		c := withToken(t, owner, "principals:admin")
		boss := map[string]any{"kind": "user", "name": "boss2", "password": "boss2-long-password", "bindings": bind("owner", "*")}
		c.must(403, "POST", "/v1/principals", boss)
		me := owner.must(200, "GET", "/v1/auth/me", nil)["principal"].(map[string]any)["id"]
		c.must(403, "PATCH", "/v1/principals/"+fmt.Sprint(me), map[string]any{"password": "taken-over-password"})
		c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "bare"})
		withToken(t, owner).must(201, "POST", "/v1/principals", boss)
	})
}

// A change request shows the environment's data, so the network policy holds.
func TestChangesFollowNetworkPolicy(t *testing.T) {
	admin, a := setup(t)
	cfg := "/v1/envs/prod/configs/app.env"
	admin.must(201, "PUT", cfg, map[string]any{"content": "A=1\n", "reason": "seed"})
	bea := newUser(t, admin, "bea", "editor")
	admin.must(200, "PATCH", "/v1/envs/prod", map[string]any{"four_eyes": true})
	cr := admin.must(202, "PUT", cfg, map[string]any{"content": "A=2\n", "reason": "bump"})["change_request"].(map[string]any)
	admin.must(200, "PATCH", "/v1/envs/prod", map[string]any{"reason": "lock", "network_policy": map[string]any{"allow_cidrs": []string{"10.0.0.0/8"}}})
	list := "/v1/projects/default/changes"
	one := list + "/" + fmt.Sprint(cr["id"])
	from := func(ip, method, path string) (int, string) {
		code, _, b := bea.do(method, path, nil, map[string]string{"X-Forwarded-For": ip})
		return code, string(b)
	}
	out, in := "203.0.113.5", "10.0.0.7"
	for _, req := range [][2]string{{"GET", one}, {"POST", one + "/approve"}, {"POST", one + "/reject"}} {
		if code, b := from(out, req[0], req[1]); code != 403 || strings.Contains(b, "A=") {
			t.Errorf("%s %s from outside: %d %s", req[0], req[1], code, b)
		}
	}
	if auditDenials(t, a.Store, "ip_denied") != 3 {
		t.Error("the refusals are not in the audit log")
	}
	if _, b := from(out, "GET", list); strings.Contains(b, "app.env") {
		t.Errorf("list from outside: %s", b)
	}
	if _, b := from(in, "GET", list); !strings.Contains(b, "app.env") {
		t.Errorf("list from inside: %s", b)
	}
	if code, b := from(in, "GET", one); code != 200 || !strings.Contains(b, "A=2") {
		t.Errorf("from inside: %d %s", code, b)
	}
	if code, b := from(in, "POST", one+"/approve"); code != 200 {
		t.Errorf("approve from inside: %d %s", code, b)
	}
}

func tryLogin(t *testing.T, base, name, pw, ip string) int {
	code, _, _ := (&client{t: t, base: base, hc: &http.Client{}}).do("POST", "/v1/auth/login",
		map[string]string{"username": name, "password": pw}, map[string]string{"X-Forwarded-For": ip})
	return code
}

func TestGuessesAtTheSameTime(t *testing.T) {
	admin, _ := setup(t)
	newUser(t, admin, "vic", "viewer")
	var mu sync.Mutex
	var wg sync.WaitGroup
	codes := map[int]int{}
	for i := range 60 {
		wg.Go(func() {
			code := tryLogin(t, admin.base, "vic", fmt.Sprint("guess-", i), "203.0.113.9")
			mu.Lock()
			codes[code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if codes[401] != 10 || codes[429] != 50 {
		t.Fatalf("60 guesses at once: %v, want 10 checked", codes)
	}
}

func TestGuessingDoesNotLockOut(t *testing.T) {
	admin, a := setup(t)
	newUser(t, admin, "vic", "viewer") // signs in from 127.0.0.1
	right, home := "vic-long-password", "198.51.100.7"
	if code := tryLogin(t, admin.base, "vic", right, home); code != 200 {
		t.Fatal(code)
	}
	for i := range 12 { // each from another address
		want := 401
		if i >= 10 {
			want = 429 // the user's limit still holds for unknown addresses
		}
		if code := tryLogin(t, admin.base, "vic", "wrong", fmt.Sprint("203.0.113.", i+1)); code != want {
			t.Fatalf("guess %d: %d, want %d", i, code, want)
		}
	}
	if code := tryLogin(t, admin.base, "vic", right, "203.0.113.99"); code != 429 {
		t.Fatalf("new address: %d", code)
	}
	if code := tryLogin(t, admin.base, "vic", right, home); code != 200 {
		t.Fatalf("known address: %d", code)
	}
	// Known addresses have a limit too.
	for range 10 {
		tryLogin(t, admin.base, "vic", "wrong", home)
	}
	if code := tryLogin(t, admin.base, "vic", right, home); code != 429 {
		t.Fatalf("known address after 10 wrong ones: %d", code)
	}
	_ = a
}

func TestWebhookErrorHidesAddress(t *testing.T) {
	c, a := setup(t)
	c.must(200, "PUT", "/v1/settings/notify", map[string]any{"expiry_days": []int{7},
		"webhooks": []map[string]string{{"url": "http://127.0.0.1:1/services/TOPSECRET"}}})
	_, _, b := c.do("POST", "/v1/settings/notify/test", nil, nil)
	if strings.Contains(string(b), "TOPSECRET") || !strings.Contains(string(b), "127.0.0.1:1") {
		t.Errorf("answer: %s", b)
	}
	var n int
	if err := a.Store.R.QueryRow("SELECT COUNT(*) FROM audit WHERE reason LIKE '%TOPSECRET%' OR detail LIKE '%TOPSECRET%'").Scan(&n); err != nil || n > 0 {
		t.Errorf("audit rows with the secret: %d %v", n, err)
	}
}

func TestStrangersCannotFillTheAuditLog(t *testing.T) {
	c, a := setup(t)
	bad := &client{t: t, base: c.base, hc: &http.Client{}, token: "ceci_pat_nope_nope"}
	for range 100 {
		bad.must(401, "GET", "/v1/projects", nil)
	}
	if n := auditDenials(t, a.Store, "auth.token"); n != 20 {
		t.Errorf("rows: %d, want 20", n)
	}
	a.Audit.FlushSamples(context.Background(), true)
	var sum int
	if err := a.Store.R.QueryRow("SELECT SUM(count) FROM audit WHERE action = 'auth.token'").Scan(&sum); err != nil || sum != 100 {
		t.Errorf("refusals counted: %d %v, want 100", sum, err)
	}
	for i := range 300 { // a new address every time
		bad.do("GET", "/v1/projects", nil, map[string]string{"X-Forwarded-For": fmt.Sprintf("203.0.%d.%d", i/200, i%200+1)})
	}
	if n := auditDenials(t, a.Store, "auth.token"); n > 21+200+20 {
		t.Errorf("rows after 300 addresses: %d", n)
	}
}

// Security settings that cannot be read refuse access instead of opening it.
func TestUnreadableSettingsRefuse(t *testing.T) {
	c, a := setup(t)
	damage := func(q string) {
		t.Helper()
		if res, err := a.Store.W.Exec(q); err != nil {
			t.Fatal(err)
		} else if n, _ := res.RowsAffected(); n == 0 {
			t.Fatal("nothing changed: " + q)
		}
	}
	cfg := "/v1/envs/dev/configs/app.env"
	c.must(201, "PUT", cfg, map[string]any{"content": "A=1\n"})
	damage("UPDATE environments SET network_policy = '{broken' WHERE name = 'dev'")
	c.must(403, "GET", cfg, nil)
	c.must(200, "PATCH", "/v1/envs/dev", map[string]any{"network_policy": map[string]any{}}) // can be repaired
	c.must(200, "GET", cfg+"?meta=1", nil)

	c.must(201, "POST", "/v1/envs/dev/collections", map[string]any{"name": "flags", "rls": map[string]string{"write": "principal.admin"}})
	c.must(201, "PUT", "/v1/envs/dev/kv/flags/x", map[string]any{"value": 1})
	damage("UPDATE collections SET rls_policy = '{broken' WHERE name = 'flags'")
	if code, _, b := c.do("GET", "/v1/envs/dev/kv/flags/x", nil, nil); code == 200 {
		t.Errorf("read with a broken policy: %s", b)
	}
	c.must(200, "PATCH", "/v1/envs/dev/collections/flags", map[string]any{"rls": map[string]string{}})
	c.must(200, "GET", "/v1/envs/dev/kv/flags/x", nil)

	tok := withToken(t, c, "proj/default/env/dev/**:read")
	tok.must(200, "GET", "/v1/projects", nil)
	for _, scopes := range []string{"[broken", `["nonsense"]`} {
		damage("UPDATE credentials SET scopes = '" + scopes + "' WHERE kind = 'token'")
		tok.must(401, "GET", "/v1/projects", nil)
	}
}
