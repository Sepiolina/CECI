package server

import (
	"net/http"
	"net/http/cookiejar"
	"sync"
	"testing"
	"time"

	"ceci/internal/auth"
)

// enableTOTPFor signs name in, turns two-factor sign-in on and returns the
// secret, the step used to enable it and the recovery codes.
func enableTOTPFor(t *testing.T, admin *client, name, pw string) (string, int64, []any) {
	t.Helper()
	admin.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": name, "password": pw,
		"bindings": []map[string]string{{"role": "editor", "scope": "*"}}})
	c := loginAs(t, admin.base, name, pw)
	st := c.must(200, "POST", "/v1/auth/totp/setup", map[string]string{"password": pw})
	secret := st["secret"].(string)
	now := auth.TOTPStep(time.Now())
	en := c.must(200, "POST", "/v1/auth/totp/enable", map[string]string{"code": codeFor(t, secret, now)})
	return secret, now, en["recovery_codes"].([]any)
}

func anonClient(t *testing.T, base string) *client {
	jar, _ := cookiejar.New(nil)
	return &client{t: t, base: base, hc: &http.Client{Jar: jar}}
}

// A code (or recovery code) sent by several sign-ins at the same moment
// signs in once at most.
func TestTOTPConcurrentReplay(t *testing.T) {
	admin, _, _ := setupFull(t)
	secret, now, recovery := enableTOTPFor(t, admin, "dana", "dana-long-password")

	race := func(code string) int {
		const n = 6
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok := 0
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := anonClient(t, admin.base)
				<-start
				st, _, _ := c.do("POST", "/v1/auth/login", map[string]string{"username": "dana",
					"password": "dana-long-password", "totp": code}, nil)
				if st == 200 {
					mu.Lock()
					ok++
					mu.Unlock()
				}
			}()
		}
		close(start)
		wg.Wait()
		return ok
	}
	if n := race(codeFor(t, secret, now+1)); n != 1 {
		t.Fatalf("one TOTP code signed in %d times", n)
	}
	if n := race(recovery[0].(string)); n != 1 {
		t.Fatalf("one recovery code signed in %d times", n)
	}
}

func TestTOTPNegativeCases(t *testing.T) {
	admin, _, _ := setupFull(t)
	secret, now, recovery := enableTOTPFor(t, admin, "eve", "eve-long-password")
	login := func(code string) int {
		st, _, _ := anonClient(t, admin.base).do("POST", "/v1/auth/login", map[string]string{"username": "eve",
			"password": "eve-long-password", "totp": code}, nil)
		return st
	}
	// The code used to enable it cannot sign in (already used).
	if st := login(codeFor(t, secret, now)); st != 401 {
		t.Fatalf("enable code reused: %d", st)
	}
	// Too far off in time, either way.
	for _, d := range []int64{-2, 2} {
		// Count from the current step, not from now: a slow run may have
		// moved on since. Ask again if the step changed during the request.
		for {
			step := auth.TOTPStep(time.Now())
			st := login(codeFor(t, secret, step+d))
			if auth.TOTPStep(time.Now()) != step {
				continue
			}
			if st != 401 {
				t.Fatalf("code %d steps off accepted: %d", d, st)
			}
			break
		}
	}
	// A wrong password with a right code is still refused and burns nothing.
	st, _, _ := anonClient(t, admin.base).do("POST", "/v1/auth/login", map[string]string{"username": "eve",
		"password": "wrong-password", "totp": codeFor(t, secret, now+1)}, nil)
	if st != 401 {
		t.Fatalf("wrong password + right code: %d", st)
	}
	if st := login(codeFor(t, secret, now+1)); st != 200 {
		t.Fatalf("right code after a failed password: %d", st)
	}
	// An older step than one already used is refused (no going back).
	if st := login(codeFor(t, secret, now)); st != 401 {
		t.Fatalf("older code after newer: %d", st)
	}

	// Regenerating recovery codes needs a fresh code and voids the old ones.
	c := loginAs2(t, admin.base, "eve", "eve-long-password", recovery[1].(string))
	c.must(403, "POST", "/v1/auth/totp/recovery-codes", map[string]string{"code": codeFor(t, secret, now+1)}) // used
	c.must(403, "POST", "/v1/auth/totp/recovery-codes", map[string]string{"code": recovery[2].(string)})      // not a TOTP code
	// A TOTP-protected user's own API calls still go through RBAC.
	c.must(200, "GET", "/v1/envs", nil)
	code, _, _ := c.do("GET", "/v1/audit", nil, nil)
	if code != 403 {
		t.Fatalf("editor read the audit log: %d", code)
	}
	// Services mint JWTs; a person, even after two-factor sign-in, cannot.
	code, _, _ = c.do("POST", "/v1/auth/token", map[string]any{"audience": "gigi-mother"}, nil)
	if code != 403 {
		t.Fatalf("person minted a JWT: %d", code)
	}

	// Lockout: repeated wrong codes rate-limit the account like wrong passwords.
	for i := 0; i < 10; i++ {
		login("000000")
	}
	if st := login(codeFor(t, secret, auth.TOTPStep(time.Now())+1)); st != 429 {
		t.Fatalf("after 10 wrong codes: %d", st)
	}
}

// loginAs2 signs in with a password and a second factor.
func loginAs2(t *testing.T, base, name, pw, code string) *client {
	t.Helper()
	c := anonClient(t, base)
	me := c.must(200, "POST", "/v1/auth/login", map[string]string{"username": name, "password": pw, "totp": code})
	c.csrf = me["csrf"].(string)
	return c
}

// With auth.totp: required, a session that has not set it up yet reaches
// none of the M5 routes.
func TestTOTPRequiredBlocksM5Routes(t *testing.T) {
	admin, _, env := setupFull(t)
	admin.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": "finn", "password": "finn-long-password",
		"bindings": []map[string]string{{"role": "owner", "scope": "*"}}})
	env.cfg.Auth.TOTP = "required"
	lim := loginAs(t, admin.base, "finn", "finn-long-password")
	for _, r := range []struct{ m, p string }{
		{"GET", "/v1/trust/events"},
		{"POST", "/v1/agent/heartbeat"},
		{"POST", "/v1/auth/token"},
		{"GET", "/v1/auth/jwt-keys"},
		{"POST", "/v1/auth/jwt-keys/rotate"},
		{"GET", "/v1/audiences"},
		{"POST", "/v1/audiences"},
		{"GET", "/v1/license"},
		{"PUT", "/v1/license"},
		{"GET", "/v1/pki/release-keys"},
		{"POST", "/v1/pki/release-keys/rotate"},
		{"POST", "/v1/pki/rotate-codesign"},
		{"GET", "/v1/hosts"},
		{"GET", "/v1/changes"},
		{"POST", "/v1/changes/1/approve"},
		{"GET", "/v1/principals"},
		{"POST", "/v1/tokens"},
		{"POST", "/v1/auth/password"},
		{"GET", "/v1/auth/totp/../../envs"},
	} {
		code, _, b := lim.do(r.m, r.p, map[string]any{}, nil)
		if code != 403 && code != 404 {
			t.Errorf("%s %s with a setup-only session: %d %s", r.m, r.p, code, b)
		}
		if code == 403 && !contains(string(b), "totp_setup_required") {
			t.Errorf("%s %s: refused for another reason: %s", r.m, r.p, b)
		}
	}
	// Projects routes too.
	code, _, _ := lim.do("GET", "/v1/projects", nil, nil)
	if code != 403 {
		t.Errorf("projects: %d", code)
	}
}
