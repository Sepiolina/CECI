package server

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"strconv"
	"testing"
	"time"

	"ceci/internal/auth"
)

func codeFor(t *testing.T, secret string, step int64) string {
	t.Helper()
	c, err := auth.TOTPCode(secret, step)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTOTPSignIn(t *testing.T) {
	admin, _, env := setupFull(t)
	admin.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": "cara", "password": "cara-long-password",
		"bindings": []map[string]string{{"role": "editor", "scope": "*"}}})
	cara := loginAs(t, admin.base, "cara", "cara-long-password")

	// Set up: password again, then a code from the app turns it on.
	cara.must(403, "POST", "/v1/auth/totp/setup", map[string]string{"password": "wrong"})
	st := cara.must(200, "POST", "/v1/auth/totp/setup", map[string]string{"password": "cara-long-password"})
	secret := st["secret"].(string)
	if !contains(st["uri"].(string), "otpauth://totp/CECI:cara?") {
		t.Fatalf("uri: %v", st["uri"])
	}
	now := auth.TOTPStep(time.Now())
	cara.must(400, "POST", "/v1/auth/totp/enable", map[string]string{"code": "000000"})
	en := cara.must(200, "POST", "/v1/auth/totp/enable", map[string]string{"code": codeFor(t, secret, now)})
	recovery := en["recovery_codes"].([]any)
	if len(recovery) != 10 {
		t.Fatalf("recovery codes: %v", en)
	}
	if s := cara.must(200, "GET", "/v1/auth/totp", nil); s["enabled"] != true || s["recovery_left"].(float64) != 10 {
		t.Fatalf("status: %v", s)
	}

	anon := func() *client {
		jar, _ := cookiejar.New(nil)
		return &client{t: t, base: admin.base, hc: &http.Client{Jar: jar}}
	}
	login := func(code string) (int, map[string]any) {
		c := anon()
		body := map[string]string{"username": "cara", "password": "cara-long-password"}
		if code != "" {
			body["totp"] = code
		}
		code2, _, b := c.do("POST", "/v1/auth/login", body, nil)
		return code2, decodeMap(b)
	}
	// The password alone is not enough now.
	if code, b := login(""); code != 401 || b["totp_required"] != true {
		t.Fatalf("password only: %d %v", code, b)
	}
	if code, _ := login("123456"); code != 401 {
		t.Fatalf("wrong code: %d", code)
	}
	// The next step's code works once (the current one was used to enable).
	next := codeFor(t, secret, now+1)
	if code, b := login(next); code != 200 {
		t.Fatalf("right code: %d %v", code, b)
	}
	if code, _ := login(next); code != 401 {
		t.Fatal("a code worked twice")
	}
	// A recovery code works once too.
	rc := recovery[0].(string)
	if code, _ := login(rc); code != 200 {
		t.Fatal("recovery code refused")
	}
	if code, _ := login(rc); code != 401 {
		t.Fatal("recovery code worked twice")
	}
	if s := cara.must(200, "GET", "/v1/auth/totp", nil); s["recovery_left"].(float64) != 9 {
		t.Fatalf("recovery left: %v", s)
	}

	// Lost phone: an owner resets it; cara signs in with the password again.
	pid := findPrincipal(t, admin, "cara")
	admin.must(204, "PATCH", "/v1/principals/"+pid, map[string]any{"reset_totp": true})
	if code, _ := login(""); code != 200 {
		t.Fatalf("after reset: %d", code)
	}
	// Turning it off needs the password and a code.
	cara = loginAs(t, admin.base, "cara", "cara-long-password")
	st = cara.must(200, "POST", "/v1/auth/totp/setup", map[string]string{"password": "cara-long-password"})
	secret = st["secret"].(string)
	cara.must(200, "POST", "/v1/auth/totp/enable", map[string]string{"code": codeFor(t, secret, auth.TOTPStep(time.Now()))})
	cara.must(403, "POST", "/v1/auth/totp/disable", map[string]string{"password": "cara-long-password", "code": "000000"})
	cara.must(204, "POST", "/v1/auth/totp/disable", map[string]string{"password": "cara-long-password",
		"code": codeFor(t, secret, auth.TOTPStep(time.Now())+1)})

	// required: without it set up, a session may only set it up.
	env.cfg.Auth.TOTP = "required"
	lim := loginAs(t, admin.base, "cara", "cara-long-password")
	me := lim.must(200, "GET", "/v1/auth/me", nil)
	if me["principal"].(map[string]any)["setup_only"] != true {
		t.Fatalf("me: %v", me)
	}
	code, _, b := lim.do("GET", "/v1/envs", nil, nil)
	if code != 403 || !contains(string(b), "totp_setup_required") {
		t.Fatalf("limited session used the API: %d %s", code, b)
	}
	st = lim.must(200, "POST", "/v1/auth/totp/setup", map[string]string{"password": "cara-long-password"})
	lim.must(200, "POST", "/v1/auth/totp/enable", map[string]string{"code": codeFor(t, st["secret"].(string), auth.TOTPStep(time.Now()))})
	lim.must(200, "GET", "/v1/envs", nil) // the same session works now
	lim.must(400, "POST", "/v1/auth/totp/disable", map[string]string{"password": "x", "code": "x"})

	au := admin.must(200, "GET", "/v1/audit?action=auth.totp", nil)
	if len(au["items"].([]any)) < 4 {
		t.Fatalf("two-factor events not audited: %v", len(au["items"].([]any)))
	}
}

func decodeMap(b []byte) map[string]any {
	m := map[string]any{}
	_ = jsonUnmarshal(b, &m)
	return m
}

func findPrincipal(t *testing.T, c *client, name string) string {
	t.Helper()
	_, _, b := c.do("GET", "/v1/principals", nil, nil)
	var list []map[string]any
	_ = jsonUnmarshal(b, &list)
	for _, p := range list {
		if p["name"] == name {
			return jsonNum(p["id"])
		}
	}
	t.Fatalf("no principal %s", name)
	return ""
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
func jsonNum(v any) string                { return strconv.FormatFloat(v.(float64), 'f', -1, 64) }
