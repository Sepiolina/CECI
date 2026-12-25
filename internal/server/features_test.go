package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"ceci/internal/pki"
)

func setFeature(c *client, name string, on bool) {
	c.t.Helper()
	c.must(200, "PUT", "/v1/features/"+name, map[string]any{"on": on})
}

func featureOf(c *client, name string) map[string]any {
	c.t.Helper()
	return c.must(200, "GET", "/v1/features", nil)["features"].(map[string]any)[name].(map[string]any)
}

// refused calls a route and checks that the switch is what stops it.
func refused(c *client, method, path string, body any) {
	c.t.Helper()
	if m := c.must(403, method, path, body); !strings.Contains(m["detail"].(string), "turned off on this CECI") {
		c.t.Fatalf("%s %s: refused for another reason: %v", method, path, m)
	}
}

func TestFeatureSwitches(t *testing.T) {
	admin, _, env := setupFull(t)
	cara := newUser(t, admin, "cara", "admin")

	// Everything is on at first. Only owners change it or see what is in use.
	for name, f := range cara.must(200, "GET", "/v1/features", nil)["features"].(map[string]any) {
		if m := f.(map[string]any); m["on"] != true || m["fixed"] != false || m["in_use"] != nil {
			t.Fatalf("%s: %v", name, m)
		}
	}
	cara.must(403, "PUT", "/v1/features/passkeys", map[string]any{"on": false})
	admin.must(404, "PUT", "/v1/features/nothing", map[string]any{"on": false})
	admin.must(400, "PUT", "/v1/features/passkeys", map[string]any{})

	// Passkeys: nobody can add or use one, the password works, and the
	// passkeys are still there to be removed or used again later.
	k := newSoftKey(t, testOrigin)
	addPasskeyFor(t, cara, k, "phone", "cara-long-password", "")
	started := anonClient(t, admin.base) // in the middle of signing in when it is turned off
	opts := started.must(200, "POST", "/v1/auth/passkey/login/start", map[string]string{"origin": testOrigin})
	setFeature(admin, "passkeys", false)
	setFeature(admin, "passkeys", false) // again: nothing changes
	if f := featureOf(admin, "passkeys"); f["on"] != false || f["in_use"] != float64(1) {
		t.Fatalf("passkeys: %v", f)
	}
	refused(started, "POST", "/v1/auth/passkey/login/finish", k.get(t, opts))
	refused(anonClient(t, admin.base), "POST", "/v1/auth/passkey/login/start", map[string]string{"origin": testOrigin})
	refused(cara, "POST", "/v1/auth/passkeys/start", map[string]string{"name": "x", "password": "cara-long-password", "origin": testOrigin})
	refused(cara, "POST", "/v1/auth/passkeys/finish", nil)
	if m := admin.must(200, "GET", "/v1/auth/methods", nil); m["passkeys"] != false || m["local"] != true {
		t.Fatalf("methods: %v", m)
	}
	loginAs(t, admin.base, "cara", "cara-long-password")
	if len(listPasskeys(t, cara)) != 1 {
		t.Fatal("the passkey is gone")
	}
	setFeature(admin, "passkeys", true)
	if code, m, _ := passkeyLogin(t, admin.base, testOrigin, k); code != 200 {
		t.Fatalf("on again: %d %v", code, m)
	}

	// Backups are still made, but do not leave the server.
	setFeature(admin, "backup_downloads", false)
	name := admin.must(201, "POST", "/v1/backups", nil)["name"].(string)
	refused(admin, "POST", "/v1/backups/"+name+"/download", map[string]any{"password": "a-long-backup-password"})

	// Public certificates: nothing new, but what renewals need stays editable.
	setFeature(admin, "acme", false)
	refused(admin, "POST", "/v1/acme/accounts", map[string]any{})
	refused(admin, "POST", "/v1/acme/solvers", map[string]any{})
	refused(admin, "POST", "/v1/certs/acme", map[string]any{})
	refused(admin, "POST", "/v1/certs/x/convert-acme", map[string]any{})
	admin.must(200, "GET", "/v1/acme/accounts", nil)
	admin.must(404, "DELETE", "/v1/acme/accounts/none", nil)
	if code, _, b := admin.do("PUT", "/v1/acme/solvers/none", map[string]any{}, nil); strings.Contains(string(b), "turned off") {
		t.Fatalf("editing a solver: %d %s", code, b)
	}

	// Code signing: nothing new is signed; looking, rejecting and revoking work.
	setFeature(admin, "code_signing", false)
	const sg = "/v1/projects/default/signing"
	refused(admin, "POST", sg+"/certs", map[string]any{})
	refused(admin, "POST", sg+"/artifacts", map[string]any{})
	refused(admin, "POST", sg+"/digests", map[string]any{})
	refused(admin, "POST", sg+"/requests/1/approve", map[string]any{})
	admin.must(404, "POST", sg+"/requests/1/reject", map[string]any{"note": "no"})
	admin.must(200, "GET", sg+"/certs", nil)
	admin.must(200, "GET", "/pki/release-keys.json", nil)

	// Every change is audited once, and so are refusals to people signed in.
	if n := auditCount(t, env, "settings.feature", "allow"); n != 5 {
		t.Fatalf("%d changes in the audit log, want 5", n)
	}
	if n := auditCount(t, env, "feature.use", "deny"); n != 11 {
		t.Fatalf("%d refusals in the audit log, want 11", n)
	}

	// A restart keeps the choice. One made in ceci.yaml wins over it, and the
	// web app cannot change that one.
	if err := env.srv.loadFeatures(context.Background()); err != nil {
		t.Fatal(err)
	}
	if on, _ := env.srv.feature("acme"); on {
		t.Fatal("acme is on again after a restart")
	}
	env.cfg.Features = map[string]bool{"acme": true, "backup_downloads": false}
	if f := featureOf(admin, "acme"); f["on"] != true || f["fixed"] != true {
		t.Fatalf("fixed on: %v", f)
	}
	admin.must(409, "PUT", "/v1/features/backup_downloads", map[string]any{"on": true})

	// Switches that cannot be read stop CECI instead of turning things on.
	if _, err := env.srv.st.W.Exec(`UPDATE settings SET v = '{' WHERE k = 'features'`); err != nil {
		t.Fatal(err)
	}
	if err := env.srv.loadFeatures(context.Background()); err == nil {
		t.Fatal("a damaged setting was ignored")
	}
}

// Certificates and machines that already exist keep working when their feature is off.
func TestFeatureOffKeepsWhatExists(t *testing.T) {
	c, _, env := setupFull(t)
	ceci := httptest.NewServer(env.handler)
	t.Cleanup(ceci.Close)
	f := newFakeACME(t, ceci.URL)
	env.certs.SetACMEHTTPClient(f.srv.Client())
	t.Cleanup(env.certs.WaitACME)
	c.must(201, "POST", "/v1/acme/accounts", map[string]any{"name": "le", "directory": f.url("/dir"), "agree_terms": f.terms})
	order := map[string]any{"name": "www", "account": "le", "names": []string{"www.example.com"}}
	c.must(201, "POST", "/v1/certs/acme?wait=20s", order)
	setFeature(c, "acme", false)
	if n := featureOf(c, "acme")["in_use"]; n != float64(1) {
		t.Fatalf("acme in use: %v", n)
	}
	refused(c, "POST", "/v1/certs/acme", order)
	before := c.must(200, "GET", "/v1/certs/www", nil)["serial"]
	c.must(200, "POST", "/v1/certs/www/renew?wait=20s", nil)
	if c.must(200, "GET", "/v1/certs/www", nil)["serial"] == before {
		t.Fatal("the public certificate was not renewed")
	}

	base := mtlsServer(t, env, false)
	_, _, rootPEM := c.do("GET", "/pki/ca.pem", nil, nil)
	applyLicense(t, c, withLicense(t, env)())
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "agent", "bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/**"}}})
	const tp = "/v1/projects/default/fleet-tokens"
	in := map[string]any{"name": "t", "service": "agent", "allow_cidrs": []string{"127.0.0.1"}, "max_uses": 10}
	tok := c.must(201, "POST", tp, in)["token"].(string)
	h := mustEnroll(t, c.base, tok, machine("1"), "PC-1")
	setFeature(c, "fleet", false)
	refused(c, "POST", tp, in)
	if code, m, _ := fleetEnroll(t, c.base, tok, machine("2"), "PC-2"); code != 403 || !strings.Contains(fmt.Sprint(m["detail"]), "turned off") {
		t.Fatalf("enrolled while off: %d %v", code, m)
	}
	hc := tlsClient(t, base, rootPEM, h.certPEM, h.keyPEM)
	beat := map[string]any{"agent_version": "1.9.0", "os": "windows", "arch": "amd64", "hostname": "PC-1", "uptime_s": 5, "check_every_s": 600}
	if !heartbeatWorks(hc, beat) {
		t.Fatal("an enrolled machine stopped working")
	}
	key, _ := pki.GenerateKey(pki.KeyECDSAP256)
	csr, _ := pki.NewCSR(key, "renew")
	hc.must(200, "POST", "/v1/pki/renew", map[string]any{"csr": string(csr)})
	c.must(200, "POST", "/v1/projects/default/hosts/revoke", map[string]any{"ids": []int64{h.id}, "reason": "lost"})
	if heartbeatWorks(hc, beat) {
		t.Fatal("a machine could not be revoked")
	}
	setFeature(c, "fleet", true)
	mustEnroll(t, c.base, tok, machine("2"), "PC-2")
}
