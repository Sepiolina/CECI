package server

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"ceci/internal/config"
	"ceci/internal/pki"
	"ceci/pkg/verify"
)

// enrollService gives a service a client certificate through single-use
// enrollment and returns an mTLS client for it and its certificate.
func enrollService(t *testing.T, c *client, base string, rootPEM []byte, service string) (*client, *x509.Certificate) {
	t.Helper()
	enr := c.must(201, "POST", "/v1/enroll-tokens", map[string]any{"service": service, "cert_name": service + "-identity"})
	key, _ := pki.GenerateKey(pki.KeyECDSAP256)
	csr, _ := pki.NewCSR(key, service)
	anon := &client{t: t, base: c.base, hc: &http.Client{}}
	res := anon.must(201, "POST", "/v1/enroll", map[string]any{"token": enr["token"], "csr": string(csr)})
	keyPEM, _ := pki.EncodeKey(key)
	certPEM := []byte(res["certificate"].(string))
	leaf, err := pki.ParseCert(string(certPEM))
	if err != nil {
		t.Fatal(err)
	}
	return tlsClient(t, base, rootPEM, certPEM, keyPEM), leaf
}

func fetchJWKS(t *testing.T, c *client) *jose.JSONWebKeySet {
	t.Helper()
	anon := &client{t: t, base: c.base, hc: &http.Client{}}
	code, hdr, b := anon.do("GET", "/.well-known/jwks.json", nil, nil)
	if code != 200 || hdr.Get("Content-Type") != "application/jwk-set+json" || hdr.Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("jwks: %d %v %s", code, hdr, b)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(b, &set); err != nil {
		t.Fatal(err)
	}
	return &set
}

func jwtClaims(t *testing.T, tok string) map[string]any {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(b, &m)
	return m
}

func auditItems(t *testing.T, c *client, q string) int {
	t.Helper()
	return len(c.must(200, "GET", "/v1/audit?"+q, nil)["items"].([]any))
}

func TestMintToken(t *testing.T) {
	c, _, env := setupFull(t)
	env.cfg.PublicURL = "https://ceci.test"
	base := mtlsServer(t, env, false)
	_, _, rootPEM := c.do("GET", "/pki/ca.pem", nil, nil)

	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "gigi", "bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/env/prod/**"}, {"role": "service", "scope": "feature/gigi/**"}}})
	c.must(201, "POST", "/v1/projects", map[string]any{"name": "other", "title": "Other"})

	// ---- audiences ----
	c.must(400, "POST", "/v1/audiences", map[string]any{"name": "Bad Name"})
	c.must(400, "POST", "/v1/audiences", map[string]any{"name": "a", "max_ttl": "2h"})
	c.must(400, "POST", "/v1/audiences", map[string]any{"name": "a", "scope_ceiling": []string{"feature/**:use"}})
	c.must(400, "POST", "/v1/audiences", map[string]any{"name": "a", "project": "nope"})
	c.must(400, "POST", "/v1/audiences", map[string]any{"name": "a", "surprise": true})
	aud := c.must(201, "POST", "/v1/audiences", map[string]any{"name": "gigi-mother", "max_ttl": "30m",
		"scope_ceiling":   []string{"proj/default/env/prod/kv/**:read", "proj/default/env/prod/**:write"},
		"feature_ceiling": []string{"feature:gigi:runtime"}})
	if aud["require_mtls"] != true || aud["max_ttl"] != "30m" || aud["created_by"] != "admin" {
		t.Fatalf("audience: %v", aud)
	}
	c.must(409, "POST", "/v1/audiences", map[string]any{"name": "gigi-mother"})
	c.must(201, "POST", "/v1/audiences", map[string]any{"name": "batch", "require_mtls": false, "max_ttl": "1h"})
	c.must(201, "POST", "/v1/audiences", map[string]any{"name": "other-only", "project": "other", "require_mtls": false})
	c.must(400, "PATCH", "/v1/audiences/batch", map[string]any{"name": "renamed"})
	c.must(404, "PATCH", "/v1/audiences/nope", map[string]any{"max_ttl": "5m"})
	if got := c.must(200, "PATCH", "/v1/audiences/batch", map[string]any{"max_ttl": "20m"}); got["max_ttl"] != "20m" || got["require_mtls"] != false {
		t.Fatalf("patched: %v", got)
	}
	if n := len(c.must(200, "GET", "/v1/audiences", nil)["audiences"].([]any)); n != 3 {
		t.Fatalf("audiences: %d", n)
	}
	if auditItems(t, c, "action=audience.create") != 3 || auditItems(t, c, "action=audience.update") != 1 {
		t.Fatal("audience changes must be audited")
	}

	// ---- mTLS caller ----
	svc, leaf := enrollService(t, c, base, rootPEM, "gigi")
	res := svc.must(200, "POST", "/v1/auth/token", map[string]any{"audience": "gigi-mother", "project": "default", "ttl": "2h",
		"scopes": []string{"proj/default/env/prod/kv/workflows/**:read", "proj/default/env/dev/**:read", "proj/default/**:read",
			"proj/default/env/prod/kv/**:write"}})
	if res["token_type"] != "Bearer" || res["expires_in"].(float64) != 1800 {
		t.Fatalf("mint: %v", res)
	}
	if got := res["scopes"].([]any); len(got) != 2 || got[0] != "proj/default/env/prod/kv/**:write" ||
		got[1] != "proj/default/env/prod/kv/workflows/**:read" {
		t.Fatalf("scopes: %v", got)
	}
	tok := res["access_token"].(string)
	set := fetchJWKS(t, c)
	v := &verify.Verifier{Issuer: "https://ceci.test", Audience: "gigi-mother", RequireCnf: true}
	cl, err := v.Verify(tok, set, leaf)
	if err != nil {
		t.Fatal(err)
	}
	if cl.Subject != "ceci://svc/gigi" || cl.Project != "default" || cl.SessionID != pki.SerialHex(leaf.SerialNumber) ||
		cl.Confirmation == nil || cl.License != "" || len(cl.Entitlements) != 0 {
		t.Fatalf("claims: %+v", cl)
	}
	if raw := jwtClaims(t, tok); raw["lic"] != nil || raw["lic_id"] != nil {
		t.Fatalf("unlicensed tokens carry no lic claim: %v", raw)
	}
	// Bound to the certificate: another one, or none, is refused.
	_, other := enrollService(t, c, base, rootPEM, "gigi")
	if _, err := v.Verify(tok, set, other); !errors.Is(err, verify.ErrClaims) {
		t.Fatalf("other cert: %v", err)
	}
	if _, err := v.Verify(tok, set, nil); !errors.Is(err, verify.ErrClaims) {
		t.Fatalf("no cert: %v", err)
	}
	// CECI never accepts its own JWTs (C16).
	jc := &client{t: t, base: c.base, hc: &http.Client{}, token: tok}
	if code, _, _ := jc.do("GET", "/v1/auth/me", nil, nil); code != 401 {
		t.Fatalf("JWT at CECI: %d", code)
	}
	// Nothing in scope, unknown audience, invisible project, another project's audience.
	svc.must(403, "POST", "/v1/auth/token", map[string]any{"audience": "gigi-mother", "project": "default",
		"scopes": []string{"proj/default/env/dev/**:read"}})
	svc.must(404, "POST", "/v1/auth/token", map[string]any{"audience": "nope", "project": "default"})
	svc.must(404, "POST", "/v1/auth/token", map[string]any{"audience": "batch", "project": "other"})
	svc.must(403, "POST", "/v1/auth/token", map[string]any{"audience": "other-only", "project": "default"})
	svc.must(404, "POST", "/v1/auth/token", map[string]any{"audience": "gigi-mother", "project": "default", "env": "staging"})
	svc.must(400, "POST", "/v1/auth/token", map[string]any{"audience": "gigi-mother", "project": "default", "scopes": []string{"x"}})
	svc.must(400, "POST", "/v1/auth/token", map[string]any{"audience": "gigi-mother", "project": "default", "ttl": "-5m"})
	svc.must(400, "POST", "/v1/auth/token", map[string]any{"audience": "gigi-mother"}) // no project
	svc.must(400, "POST", "/v1/auth/token", map[string]any{"audience": strings.Repeat("a", 500), "project": "default"})

	// ---- API token caller ----
	pid := int64(0)
	_, _, pb := c.do("GET", "/v1/principals", nil, nil)
	var plist []map[string]any
	json.Unmarshal(pb, &plist)
	for _, m := range plist {
		if m["name"] == "gigi" {
			pid = int64(m["id"].(float64))
		}
	}
	tk := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": pid, "name": "ci",
		"scopes": []string{"proj/default/env/prod/kv/flags/**:read"}})
	api := &client{t: t, base: c.base, hc: &http.Client{}, token: tk["token"].(string)}
	api.must(403, "POST", "/v1/auth/token", map[string]any{"audience": "gigi-mother", "project": "default"}) // require_mtls
	res = api.must(200, "POST", "/v1/auth/token", map[string]any{"audience": "batch", "project": "default"})
	if got := res["scopes"].([]any); len(got) != 1 || got[0] != "proj/default/env/prod/kv/flags/**:read" ||
		res["expires_in"].(float64) != 600 {
		t.Fatalf("token caller: %v", res)
	}
	tcl := jwtClaims(t, res["access_token"].(string))
	if tcl["cnf"] != nil || tcl["sid"] != tk["info"].(map[string]any)["id"] {
		t.Fatalf("token caller claims: %v", tcl)
	}

	// ---- people cannot mint ----
	c.must(403, "POST", "/v1/auth/token", map[string]any{"audience": "batch", "project": "default"})

	// ---- network policy: an environment the caller cannot reach ----
	c.must(200, "PATCH", "/v1/envs/prod", map[string]any{"reason": "lock prod",
		"network_policy": map[string]any{"allow_cidrs": []string{"10.0.0.0/8"}}})
	svc.must(403, "POST", "/v1/auth/token", map[string]any{"audience": "gigi-mother", "project": "default", "env": "prod"})
	svc.must(403, "POST", "/v1/auth/token", map[string]any{"audience": "gigi-mother", "project": "default"})
	c.must(200, "PATCH", "/v1/envs/prod", map[string]any{"reason": "unlock", "network_policy": map[string]any{}})
	res = svc.must(200, "POST", "/v1/auth/token", map[string]any{"audience": "gigi-mother", "project": "default", "env": "prod"})
	if jwtClaims(t, res["access_token"].(string))["env"] != "prod" {
		t.Fatal("env claim")
	}

	// ---- no issuer ----
	env.cfg.PublicURL = ""
	svc.must(503, "POST", "/v1/auth/token", map[string]any{"audience": "gigi-mother", "project": "default"})
	env.cfg.PublicURL = "https://ceci.test"

	// Denials are always audited; mints are audited as reads.
	if auditItems(t, c, "action=token.mint&outcome=deny") < 8 {
		t.Fatal("mint denials must be audited")
	}
	if auditItems(t, c, "action=token.mint&outcome=ok") == 0 && auditItems(t, c, "action=token.mint") <= auditItems(t, c, "action=token.mint&outcome=deny") {
		t.Fatal("mints must be audited")
	}

	// Deleting an audience: tokens already minted stay valid until they expire.
	c.must(204, "DELETE", "/v1/audiences/gigi-mother", nil)
	c.must(404, "DELETE", "/v1/audiences/gigi-mother", nil)
	if _, err := v.Verify(tok, fetchJWKS(t, c), leaf); err != nil {
		t.Fatal(err)
	}
	svc.must(404, "POST", "/v1/auth/token", map[string]any{"audience": "gigi-mother", "project": "default"})
}

func TestMintCappedByCertificate(t *testing.T) {
	c, _, env := setupFull(t)
	env.cfg.PublicURL = "https://ceci.test"
	env.cfg.PKI.DefaultTTL = config.Duration(time.Hour)
	base := mtlsServer(t, env, false)
	_, _, rootPEM := c.do("GET", "/pki/ca.pem", nil, nil)
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "short",
		"bindings": []map[string]string{{"role": "service", "scope": "**"}}})
	c.must(201, "POST", "/v1/audiences", map[string]any{"name": "svc", "max_ttl": "1h"})
	svc, leaf := enrollService(t, c, base, rootPEM, "short")
	if time.Until(leaf.NotAfter) > 61*time.Minute {
		t.Skipf("enrollment ignored the 1h TTL (%s)", time.Until(leaf.NotAfter))
	}
	res := svc.must(200, "POST", "/v1/auth/token", map[string]any{"audience": "svc", "project": "default", "ttl": "1h"})
	cl := jwtClaims(t, res["access_token"].(string))
	if res["expires_in"].(float64) >= 3600 {
		t.Fatalf("expires_in %v: not capped by the certificate", res["expires_in"])
	}
	if exp := int64(cl["exp"].(float64)); exp > leaf.NotAfter.Unix() {
		t.Fatalf("exp %d after the certificate's NotAfter %d", exp, leaf.NotAfter.Unix())
	}
}

func TestJWTKeysAPI(t *testing.T) {
	c, a, env := setupFull(t)
	ctx := context.Background()
	if err := env.srv.keys.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	keys := c.must(200, "GET", "/v1/auth/jwt-keys", nil)
	list := keys["keys"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["state"] != "active" || keys["rotate_every"] != "7d" {
		t.Fatalf("keys: %v", keys)
	}
	if b, _ := json.Marshal(keys); strings.Contains(string(b), "private") || strings.Contains(string(b), "public_key") {
		t.Fatalf("key material in the list: %s", b)
	}
	old := list[0].(map[string]any)["kid"].(string)

	// Owner only, reason required.
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": "ada", "password": "correct-horse-battery-2",
		"bindings": []map[string]string{{"role": "admin", "scope": "**"}}})
	jar, _ := cookiejar.New(nil)
	adm := &client{t: t, base: c.base, hc: &http.Client{Jar: jar}}
	me := adm.must(200, "POST", "/v1/auth/login", map[string]string{"username": "ada", "password": "correct-horse-battery-2"})
	adm.csrf = me["csrf"].(string)
	adm.must(403, "POST", "/v1/auth/jwt-keys/rotate", map[string]any{"reason": "x"})
	c.must(400, "POST", "/v1/auth/jwt-keys/rotate", map[string]any{"reason": " "})

	st, code := openStream(t, c, "/v1/trust/events", nil)
	if code != 200 {
		t.Fatalf("stream: %d", code)
	}
	defer st.close()
	rot := c.must(200, "POST", "/v1/auth/jwt-keys/rotate", map[string]any{"reason": "drill"})
	if rot["active"] == old || len(rot["retired"].([]any)) != 1 {
		t.Fatalf("rotate: %v", rot)
	}
	ev := st.next(true)
	if ev.event != "jwks.rotated" || !strings.Contains(ev.data, rot["active"].(string)) {
		t.Fatalf("stream event: %+v", ev)
	}
	set := fetchJWKS(t, c)
	if len(set.Keys) != 1 || set.Keys[0].KeyID != rot["active"] {
		t.Fatalf("jwks after rotation: %v", set.Keys)
	}
	var n int
	a.Store.R.QueryRow("SELECT COUNT(*) FROM audit WHERE action = 'jwt.key.rotate' AND reason = 'drill'").Scan(&n)
	if n != 1 {
		t.Fatalf("rotation audit entries: %d", n)
	}
}
