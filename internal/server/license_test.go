package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ceci/internal/license"
	"ceci/internal/sigenv"
)

// withLicense gives the test server a license controller that trusts a
// fresh vendor key, and returns a function that signs payloads with it.
func withLicense(t *testing.T, env *testEnv) func(mut ...func(map[string]any)) []byte {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := sigenv.NewEd25519Signer(priv)
	tf, _ := json.Marshal(sigenv.TrustFile{Format: sigenv.TrustFormat, Context: sigenv.ContextLicense, Keys: []sigenv.TrustFileKey{{
		Alg: sigenv.AlgEd25519, KeyID: signer.KeyID(), PublicKey: base64.RawURLEncoding.EncodeToString(signer.Public()), Required: true}}})
	bundle := filepath.Join(env.dir, "vendor-keys.json")
	if err := os.WriteFile(bundle, tf, 0o600); err != nil {
		t.Fatal(err)
	}
	trust, err := license.TrustFromFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	lc := license.New(license.Options{Store: env.srv.st, Audit: env.srv.audit, Trust: trust,
		Instance: func() string { return env.certs.CAInfo().Fingerprint }})
	if err := lc.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	env.srv.license = lc
	now := time.Now().UTC()
	return func(mut ...func(map[string]any)) []byte {
		p := map[string]any{"v": 1, "license_id": "LIC-T-1", "customer": map[string]any{"name": "Example GmbH"},
			"issued_at": now.Add(-time.Hour).Format(time.RFC3339), "not_before": now.Add(-time.Hour).Format(time.RFC3339),
			"not_after": now.AddDate(1, 0, 0).Format(time.RFC3339), "grace_period_days": 14,
			"limits": map[string]any{"max_agents": 50}, "features": []string{"feature:fleet"}}
		for _, m := range mut {
			m(p)
		}
		b, _ := json.Marshal(p)
		e, err := sigenv.Seal(sigenv.ContextLicense, sigenv.TypeLicense, b, signer)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
}

func (c *client) raw(method, path, ctype string, body []byte) (int, []byte) {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.base+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", ctype)
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func serviceClient(t *testing.T, c *client, name, role, scope string) *client {
	t.Helper()
	p := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": name,
		"bindings": []map[string]string{{"role": role, "scope": scope}}})
	tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": p["id"], "name": "t"})
	return &client{t: t, base: c.base, hc: &http.Client{}, token: tok["token"].(string)}
}

func auditCount(t *testing.T, env *testEnv, action, outcome string) int {
	t.Helper()
	var n int
	env.srv.st.R.QueryRow("SELECT COUNT(*) FROM audit WHERE action = ? AND outcome = ?", action, outcome).Scan(&n)
	return n
}

func TestLicenseAPI(t *testing.T) {
	c, _, env := setupFull(t)
	// The real wiring: UNLICENSED, and only the built-in vendor keys count.
	got := c.must(200, "GET", "/v1/license", nil)["license"].(map[string]any)
	if got["state"] != "unlicensed" || got["trust_source"] != "built-in" {
		t.Fatalf("default: %v", got)
	}
	real := env.srv.license
	sign := withLicense(t, env)
	withTestKey := env.srv.license
	env.srv.license = real
	if code, b := c.raw("PUT", "/v1/license", "application/json", sign()); code != 400 || real.Status().State != license.Unlicensed {
		t.Fatalf("a license by a key that is not built in: %d %s", code, b)
	}
	env.srv.license = withTestKey

	viewer := serviceClient(t, c, "reader", "viewer", "*")
	admin := serviceClient(t, c, "ops", "admin", "*")

	// Anyone signed in may read the state; nobody anonymous.
	viewer.must(200, "GET", "/v1/license", nil)
	anon := &client{t: t, base: c.base, hc: &http.Client{}}
	anon.must(401, "GET", "/v1/license", nil)

	// Upload needs admin on "license"; the refusal is audited and nothing is stored.
	if code, _ := viewer.raw("PUT", "/v1/license", "application/json", sign()); code != 403 {
		t.Fatalf("viewer upload: %d", code)
	}
	if auditCount(t, env, "authz.admin", "deny") == 0 {
		t.Fatal("denied upload not audited")
	}
	// Bad files: 400, not stored.
	bad := sign()
	bad[len(bad)/2] ^= 1
	if code, b := c.raw("PUT", "/v1/license", "application/json", bad); code != 400 {
		t.Fatalf("tampered: %d %s", code, b)
	}
	if code, _ := c.raw("PUT", "/v1/license", "application/json", sign(func(p map[string]any) {
		p["instance"] = "sha256:" + strings.Repeat("00", 32)
	})); code != 400 {
		t.Fatalf("other instance: %d", code)
	}
	if code, _ := c.raw("PUT", "/v1/license", "application/json", make([]byte, sigenv.MaxEnvelopeSize+1)); code != 413 {
		t.Fatalf("oversized: %d", code)
	}
	var n int
	env.srv.st.R.QueryRow("SELECT COUNT(*) FROM licenses").Scan(&n)
	if n != 0 {
		t.Fatal("rejected license stored")
	}

	// Raw upload, bound to this installation.
	inst := env.certs.CAInfo().Fingerprint
	code, b := c.raw("PUT", "/v1/license", "application/json", sign(func(p map[string]any) { p["instance"] = inst }))
	if code != 200 || !strings.Contains(string(b), `"state":"active"`) {
		t.Fatalf("apply: %d %s", code, b)
	}
	// Multipart upload of a renewal, by a non-owner admin.
	var mb bytes.Buffer
	mw := multipart.NewWriter(&mb)
	fw, _ := mw.CreateFormFile("file", "renewal.cecilic")
	fw.Write(sign(func(p map[string]any) {
		p["license_id"] = "LIC-T-2"
		p["not_after"] = time.Now().UTC().AddDate(2, 0, 0).Format(time.RFC3339)
	}))
	mw.Close()
	if code, b := admin.raw("PUT", "/v1/license", mw.FormDataContentType(), mb.Bytes()); code != 200 {
		t.Fatalf("multipart: %d %s", code, b)
	}
	// Re-applying the older file needs force and a reason.
	old := sign(func(p map[string]any) { p["license_id"] = "LIC-T-3" })
	if code, _ := c.raw("PUT", "/v1/license", "application/json", old); code != 409 {
		t.Fatalf("older without force: %d", code)
	}
	if code, _ := c.raw("PUT", "/v1/license?force=1", "application/json", old); code != 400 {
		t.Fatalf("force without reason: %d", code)
	}
	st := c.must(200, "GET", "/v1/license", nil)["license"].(map[string]any)
	if st["license_id"] != "LIC-T-2" || st["envelope"] != nil {
		t.Fatalf("status: %v", st)
	}
	if bytes.Contains(c.mustRaw("GET", "/v1/license"), []byte("signatures")) {
		t.Fatal("GET /v1/license leaks the envelope")
	}
	if vs := viewer.must(200, "GET", "/v1/license", nil)["license"].(map[string]any); vs["state"] != "active" || vs["uploaded_by"] != nil {
		t.Fatalf("viewer view: %v", vs)
	}

	// History: audit permission.
	if code, _, _ := viewer.do("GET", "/v1/license/history", nil, nil); code != 403 {
		t.Fatalf("viewer history: %d", code)
	}
	h := c.must(200, "GET", "/v1/license/history", nil)["items"].([]any)
	if len(h) != 2 || strings.Contains(c.string("GET", "/v1/license/history"), "envelope") {
		t.Fatalf("history: %v", h)
	}

	// Metrics: one-hot state, expiry, seats max, info.
	_, _, mbody := anon.do("GET", "/metrics", nil, nil)
	for _, want := range []string{`ceci_license_state{state="active"} 1`, `ceci_license_state{state="expired"} 0`,
		`ceci_license_seats{kind="max"} 50`, `ceci_license_info{license_id="LIC-T-2"} 1`, "ceci_license_expiry_seconds ",
		"ceci_license_grace_end_seconds ", `ceci_denied_total{reason="license"} 0`} {
		if !strings.Contains(string(mbody), want) {
			t.Errorf("metrics lack %q", want)
		}
	}

	// Removing: owners only, with a reason.
	if code, _, _ := admin.do("DELETE", "/v1/license?reason=x", nil, nil); code != 403 {
		t.Fatalf("admin delete: %d", code)
	}
	if auditCount(t, env, "authz.owner", "deny") != 1 {
		t.Fatal("owner refusal not audited")
	}
	c.must(400, "DELETE", "/v1/license", nil)
	if st := c.must(200, "DELETE", "/v1/license?reason=contract+ended", nil)["license"].(map[string]any); st["state"] != "unlicensed" {
		t.Fatalf("after delete: %v", st)
	}
	c.must(404, "DELETE", "/v1/license?reason=again", nil)
	if auditCount(t, env, "license.apply", "allow") != 2 || auditCount(t, env, "license.remove", "allow") != 1 {
		t.Fatal("license changes not audited")
	}
	if v := c.must(200, "GET", "/v1/audit/verify", nil); v["ok"] != true {
		t.Fatalf("audit chain: %v", v)
	}
}

func (c *client) mustRaw(method, path string) []byte {
	c.t.Helper()
	code, _, b := c.do(method, path, nil, nil)
	if code != 200 {
		c.t.Fatalf("%s %s: %d", method, path, code)
	}
	return b
}

func (c *client) string(method, path string) string { return string(c.mustRaw(method, path)) }

func TestRequireLicense402(t *testing.T) {
	_, _, env := setupFull(t)
	sign := withLicense(t, env)
	s := env.srv
	call := func() (int, map[string]any) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/v1/fleet-tokens", nil)
		ok := s.requireLicense(w, r, "feature:fleet")
		var p map[string]any
		json.Unmarshal(w.Body.Bytes(), &p)
		if ok != (w.Code == 200) {
			t.Fatalf("return value %v with status %d", ok, w.Code)
		}
		return w.Code, p
	}
	code, p := call()
	if code != 402 || p["type"] != license.ProblemMissing || p["license_state"] != "unlicensed" || p["feature"] != "feature:fleet" {
		t.Fatalf("unlicensed: %d %v", code, p)
	}
	if auditCount(t, env, "license.deny", "deny") != 1 {
		t.Fatal("license denial not audited")
	}
	expired := sign(func(p map[string]any) {
		p["issued_at"] = time.Now().UTC().AddDate(-1, 0, -20).Format(time.RFC3339)
		p["not_before"] = p["issued_at"]
		p["not_after"] = time.Now().UTC().AddDate(0, 0, -10).Format(time.RFC3339)
		p["grace_period_days"] = 30
	})
	if _, err := s.license.Apply(context.Background(), s.ev(httptest.NewRequest("PUT", "/", nil), "", "", ""), expired, false, ""); err != nil {
		t.Fatal(err)
	}
	if code, _ := call(); code != 200 { // in GRACE: still allowed
		t.Fatalf("grace: %d", code)
	}
	if d := s.license.Require("feature:codesign"); d == nil || d.Type != license.ProblemFeature {
		t.Fatalf("unlisted feature: %+v", d)
	}
}
