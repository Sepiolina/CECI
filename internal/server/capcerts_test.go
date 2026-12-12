package server

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"ceci/internal/auth"
	"ceci/internal/certs"
	"ceci/internal/license"
	"ceci/internal/pki"
	"ceci/pkg/verify"
)

func certPEMOf(t *testing.T, c *client, name string) *x509.Certificate {
	t.Helper()
	code, _, b := c.do("GET", "/v1/certs/"+name+"/pem", nil, nil)
	if code != 200 {
		t.Fatalf("pem %s: %d", name, code)
	}
	blk, _ := pem.Decode(b)
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func capsOf(t *testing.T, leaf *x509.Certificate) *verify.Capabilities {
	t.Helper()
	caps, ok, err := verify.CertCapabilities(leaf)
	if err != nil || !ok {
		t.Fatalf("capabilities: ok=%v err=%v", ok, err)
	}
	return caps
}

// TestShortLivedCapabilityCerts: short-client-* profiles issue short-lived
// client certificates whose capabilities extension reflects the service's
// bindings and the license, refreshed on every renewal (RFC-005 section 6.1,
// 6.5).
func TestShortLivedCapabilityCerts(t *testing.T) {
	c, _, env := setupFull(t)
	ctx := context.Background()
	sign := withLicense(t, env)
	if code, b := c.raw("PUT", "/v1/license", "application/json", sign(func(p map[string]any) {
		p["features"] = []string{"feature:fleet", "feature:gigi:runtime"}
	})); code != 200 {
		t.Fatalf("license: %d %s", code, b)
	}
	svc := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "gigi", "bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/env/prod/**"}, {"role": "service", "scope": "feature/gigi/**"}}})
	pid := fmt.Sprint(svc["id"])

	// ---- the profile list ----
	profs := c.must(200, "GET", "/v1/cert-profiles", nil)["profiles"].([]any)
	var names []string
	for _, p := range profs {
		pm := p.(map[string]any)
		names = append(names, pm["name"].(string))
		if pm["name"] == "short-client-8h" && (pm["ttl"] != "8h" || pm["short_lived"] != true || pm["capabilities"] != true || pm["base"] != "client") {
			t.Errorf("short-client-8h: %v", pm)
		}
	}
	if want := "client,server,server+client,short-client-24h,short-client-4h,short-client-8h"; strings.Join(names, ",") != want {
		t.Fatalf("profiles: %v", names)
	}
	viewer := serviceClient(t, c, "reader", "viewer", "proj/default/**")
	viewer.must(200, "GET", "/v1/cert-profiles", nil)
	anon := &client{t: t, base: c.base, hc: &http.Client{}}
	anon.must(401, "GET", "/v1/cert-profiles", nil)

	// ---- refused requests ----
	c.must(400, "POST", "/v1/certs/issue", map[string]any{"name": "x", "profile": "short-client-8h", "service": "gigi", "ttl": "2h"})
	if code, _, b := c.do("POST", "/v1/certs/issue", map[string]any{"name": "x", "profile": "short-client-8h", "common_name": "no-service"}, nil); code != 400 || !strings.Contains(string(b), "identifies a service") {
		t.Fatalf("no service: %d %s", code, b)
	}
	c.must(400, "POST", "/v1/certs/issue", map[string]any{"name": "x", "profile": "short-client-1h", "service": "gigi"})
	c.must(400, "POST", "/v1/certs/issue", map[string]any{"name": "x", "profile": "short-client-8h", "service": "nobody"})

	// ---- issue ----
	before := time.Now().Add(-time.Minute)
	got := c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": "gigi-short", "profile": "short-client-8h", "service": "gigi", "auto_renew": true})
	if got["profile"] != "client" || got["params"].(map[string]any)["profile"] != "short-client-8h" || got["status"] != "ok" {
		t.Fatalf("issued: %v", got)
	}
	info := got["info"].(map[string]any)
	if info["short_lived"] != true || info["capabilities"] == nil {
		t.Fatalf("info: %v", info)
	}
	leaf := certPEMOf(t, c, "gigi-short")
	if left := time.Until(leaf.NotAfter); left > 8*time.Hour || left < 8*time.Hour-2*time.Minute {
		t.Errorf("valid for %v, want 8h", left)
	}
	if !verify.ShortLived(leaf) {
		t.Error("short-lived policy missing")
	}
	caps := capsOf(t, leaf)
	// A feature scope is not a place: every place binding is in default/prod.
	if caps.Subject != "ceci://svc/gigi" || caps.Project != "default" || caps.Environment != "prod" {
		t.Errorf("place: %+v", caps)
	}
	wantScopes := []string{"feature/gigi/**:read", "feature/gigi/**:reveal", "feature/gigi/**:use", "feature/gigi/**:write",
		"proj/default/env/prod/**:read", "proj/default/env/prod/**:reveal", "proj/default/env/prod/**:use", "proj/default/env/prod/**:write"}
	if !slices.Equal(caps.Scopes, wantScopes) || !slices.Equal(caps.Roles, []string{"service"}) {
		t.Errorf("scopes %v roles %v", caps.Scopes, caps.Roles)
	}
	// Only the licensed feature the service may use; feature:fleet is not.
	if !slices.Equal(caps.Entitlements, []string{"feature:gigi:runtime"}) {
		t.Errorf("entitlements %v", caps.Entitlements)
	}
	if caps.License == nil || caps.License.ID != "LIC-T-1" || caps.License.State != "active" || caps.License.NotAfter.Before(before.AddDate(1, 0, -1)) {
		t.Errorf("license claim %+v", caps.License)
	}
	for _, e := range leaf.Extensions {
		if e.Id.String() == pki.OIDExtCapabilities.String() && e.Critical {
			t.Error("the capabilities extension must not be critical")
		}
	}

	// ---- renewal refreshes the snapshot ----
	c.must(204, "PATCH", "/v1/principals/"+pid, map[string]any{"bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/env/prod/**"}, {"role": "viewer", "scope": "proj/default/env/prod/kv/**"}}})
	c.must(200, "POST", "/v1/certs/gigi-short/renew", nil)
	caps = capsOf(t, certPEMOf(t, c, "gigi-short"))
	if caps.Project != "default" || caps.Environment != "prod" || len(caps.Entitlements) != 0 || len(caps.Scopes) != 5 ||
		!slices.Equal(caps.Roles, []string{"service", "viewer"}) {
		t.Errorf("after the binding change: %+v", caps)
	}

	// ---- auto-renew at half the lifetime (not 2/3) ----
	cur := c.must(200, "GET", "/v1/certs/gigi-short", nil)
	life := int64(cur["not_after"].(float64) - cur["not_before"].(float64))
	shift := func(frac float64) { // move the certificate back so frac of its life has passed
		nb := time.Now().UnixMilli() - int64(float64(life)*frac)
		if _, err := env.srv.st.W.Exec("UPDATE certificates SET not_before = ?, not_after = ? WHERE name = 'gigi-short'", nb, nb+life); err != nil {
			t.Fatal(err)
		}
	}
	shift(0.45)
	env.certs.AutoRenew(ctx)
	if s := c.must(200, "GET", "/v1/certs/gigi-short", nil)["serial"]; s != cur["serial"] {
		t.Fatal("renewed before half its lifetime")
	}
	if st := c.must(200, "GET", "/v1/certs/gigi-short", nil)["status"]; st != "ok" {
		t.Errorf("status at 45%%: %v", st)
	}
	shift(0.55)
	env.certs.AutoRenew(ctx)
	if s := c.must(200, "GET", "/v1/certs/gigi-short", nil)["serial"]; s == cur["serial"] {
		t.Fatal("not renewed past half its lifetime")
	}
	// An M2 client certificate keeps 2/3.
	c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": "gigi-m2", "profile": "client", "service": "gigi", "auto_renew": true, "ttl": "30d"})
	m2 := c.must(200, "GET", "/v1/certs/gigi-m2", nil)
	m2life := int64(m2["not_after"].(float64) - m2["not_before"].(float64))
	nb := time.Now().UnixMilli() - m2life*6/10
	env.srv.st.W.Exec("UPDATE certificates SET not_before = ?, not_after = ? WHERE name = 'gigi-m2'", nb, nb+m2life)
	env.certs.AutoRenew(ctx)
	if c.must(200, "GET", "/v1/certs/gigi-m2", nil)["serial"] != m2["serial"] {
		t.Fatal("an M2 certificate was renewed at 60% of its lifetime")
	}

	// ---- a disabled service gets no new certificate ----
	c.must(204, "PATCH", "/v1/principals/"+pid, map[string]any{"disabled": true})
	c.must(403, "POST", "/v1/certs/gigi-short/renew", nil)
	c.must(403, "POST", "/v1/certs/issue", map[string]any{"name": "gigi-2", "profile": "short-client-4h", "service": "gigi"})
	c.must(204, "PATCH", "/v1/principals/"+pid, map[string]any{"disabled": false})

	// ---- too many bindings to fit ----
	var many []map[string]string
	for i := range 70 {
		many = append(many, map[string]string{"role": "viewer", "scope": fmt.Sprintf("proj/default/env/e%d/**", i)})
	}
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "wide", "bindings": many})
	if code, _, b := c.do("POST", "/v1/certs/issue", map[string]any{"name": "wide", "profile": "short-client-4h", "service": "wide"}, nil); code != 400 || !strings.Contains(string(b), "do not fit in a certificate") {
		t.Fatalf("too many bindings: %d %s", code, b)
	}
	c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": "wide", "profile": "client", "service": "wide"}) // M2 unchanged

	// ---- C3: a license in grace still renews, with its entitlements ----
	if code, b := c.raw("PUT", "/v1/license?force=1&reason=test", "application/json", sign(func(p map[string]any) {
		p["license_id"] = "LIC-T-2"
		p["not_before"] = time.Now().AddDate(-1, 0, 0).Format(time.RFC3339)
		p["issued_at"] = p["not_before"]
		p["not_after"] = time.Now().AddDate(0, 0, -2).Format(time.RFC3339)
		p["features"] = []string{"feature:gigi:runtime"}
	})); code != 200 {
		t.Fatalf("license in grace: %d %s", code, b)
	}
	c.must(204, "PATCH", "/v1/principals/"+pid, map[string]any{"bindings": []map[string]string{{"role": "service", "scope": "feature/gigi/**"}}})
	c.must(200, "POST", "/v1/certs/gigi-short/renew", nil)
	caps = capsOf(t, certPEMOf(t, c, "gigi-short"))
	if caps.License == nil || caps.License.State != "grace" || caps.License.ID != "LIC-T-2" ||
		!slices.Equal(caps.Entitlements, []string{"feature:gigi:runtime"}) || caps.Project != "" {
		t.Errorf("license in grace: %+v %+v", caps, caps.License)
	}
}

// TestCapabilitiesOf: what the extension asserts for each license state.
// Expired keeps (freezes) the entitlements: C3, nothing existing is cut.
func TestCapabilitiesOf(t *testing.T) {
	p := &auth.Principal{Name: "gigi", Bindings: []auth.Binding{
		{Role: "service", Scope: "proj/a/env/dev/**"}, {Role: "service", Scope: "proj/a/env/prod/kv/**"},
		{Role: "service", Scope: "feature/gigi/**"}, {Role: "nonsense", Scope: "proj/b/**"}}}
	features := []string{"feature:gigi:runtime", "feature:fleet", "bogus"}
	for _, tc := range []struct {
		state   license.State
		id      string
		ents    int
		claimed bool
	}{
		{license.Unlicensed, "", 0, false},
		{license.NotYetValid, "LIC-1", 0, false},
		{license.Active, "LIC-1", 1, true},
		{license.Grace, "LIC-1", 1, true},
		{license.Expired, "LIC-1", 1, true},
	} {
		c := capabilitiesOf(p, license.Status{State: tc.state, LicenseID: tc.id, Features: features, NotAfter: 1, GraceEnd: 2})
		if len(c.Entitlements) != tc.ents || (c.License != nil) != tc.claimed {
			t.Errorf("%s: entitlements %v, license %+v", tc.state, c.Entitlements, c.License)
		}
		if c.Project != "a" || c.Environment != "" || len(c.Roles) != 3 || len(c.Scopes) != 12 {
			t.Errorf("%s: %+v (an unknown role asserts nothing)", tc.state, c)
		}
	}
	for _, tc := range []struct {
		scopes  []string
		pj, env string
	}{
		{nil, "", ""},
		{[]string{"proj/a/env/dev/**"}, "a", "dev"},
		{[]string{"proj/a/env/dev/kv/x", "proj/a/env/dev/**"}, "a", "dev"},
		{[]string{"proj/a/env/dev/**", "proj/a/env/prod/**"}, "a", ""},
		{[]string{"proj/a/env/dev/**", "proj/b/env/dev/**"}, "", ""},
		{[]string{"proj/*/env/dev/**"}, "", ""},
		{[]string{"proj/a/env/*/**"}, "a", ""},
		{[]string{"proj/a/**"}, "a", ""},
		{[]string{"proj/a/env/dev/**", "**"}, "", ""},
		{[]string{"**"}, "", ""},
	} {
		if pj, env := commonPlace(tc.scopes); pj != tc.pj || env != tc.env {
			t.Errorf("commonPlace(%v) = %q %q, want %q %q", tc.scopes, pj, env, tc.pj, tc.env)
		}
	}
}

// TestShortLivedEnrollment: an enrollment token with a short profile; the
// host renews over mTLS with its own key and gets fresh capabilities.
func TestShortLivedEnrollment(t *testing.T) {
	c, _, env := setupFull(t)
	base := mtlsServer(t, env, false)
	_, _, rootPEM := c.do("GET", "/pki/ca.pem", nil, nil)
	svc := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "edge",
		"bindings": []map[string]string{{"role": "service", "scope": "proj/default/env/dev/**"}}})
	c.must(400, "POST", "/v1/enroll-tokens", map[string]any{"service": "edge", "profile": "short-client-8h", "ttl": "4h"})
	enr := c.must(201, "POST", "/v1/enroll-tokens", map[string]any{"service": "edge", "cert_name": "edge-id", "profile": "short-client-4h"})
	key, _ := pki.GenerateKey(pki.KeyECDSAP256)
	csr, _ := pki.NewCSR(key, "edge")
	anon := &client{t: t, base: c.base, hc: &http.Client{}}
	res := anon.must(201, "POST", "/v1/enroll", map[string]any{"token": enr["token"], "csr": string(csr)})
	leaf, err := pki.ParseCert(res["certificate"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(leaf.NotAfter); !pki.IsShortLived(leaf) || left > 4*time.Hour || left < 4*time.Hour-2*time.Minute {
		t.Fatalf("enrolled: short=%v left=%v", pki.IsShortLived(leaf), left)
	}
	if caps := capsOf(t, leaf); caps.Environment != "dev" || caps.License != nil {
		t.Errorf("enrolled caps: %+v (unlicensed: no license claim)", caps)
	}
	keyPEM, _ := pki.EncodeKey(key)
	host := tlsClient(t, base, rootPEM, []byte(res["certificate"].(string)), keyPEM)
	host.must(200, "GET", "/v1/auth/me", nil)

	c.must(204, "PATCH", "/v1/principals/"+fmt.Sprint(svc["id"]), map[string]any{"bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/env/prod/**"}}})
	nkey, _ := pki.GenerateKey(pki.KeyECDSAP256)
	ncsr, _ := pki.NewCSR(nkey, "edge")
	ren := host.must(200, "POST", "/v1/pki/renew", map[string]any{"csr": string(ncsr)})
	nleaf, _ := pki.ParseCert(ren["certificate"].(string))
	if caps := capsOf(t, nleaf); caps.Environment != "prod" || !pki.IsShortLived(nleaf) {
		t.Errorf("renewed caps: %+v", caps)
	}
	if got := c.must(200, "GET", "/v1/certs/edge-id", nil); got["params"].(map[string]any)["profile"] != "short-client-4h" {
		t.Errorf("stored profile: %v", got["params"])
	}
}

func TestShortStatusOf(t *testing.T) {
	now := time.Now().UnixMilli()
	h := time.Hour.Milliseconds()
	for _, tc := range []struct {
		nb, na  int64
		revoked bool
		want    string
	}{
		{now - h, now + 7*h, false, "ok"},                // 87% left
		{now - 5*h, now + 3*h, false, "warning"},         // 37% left: renewal at 50% is late
		{now - 7*h, now + h, false, "critical"},          // 12% left
		{now - 8*h, now - 1, false, "expired"},           // over
		{now - h, now + 7*h, true, "revoked"},            // revoked wins
		{now + h, now + h, false, "critical"},            // no lifetime at all
		{now - 6*h, now + 4*h, false, "ok"},              // 40% left
		{now - 85*h/10, now + 15*h/10, false, "warning"}, // 15% left
		{now - 851*h, now + 149*h, false, "critical"},    // 14.9% left
	} {
		if got := certs.ShortStatusOf(tc.nb, tc.na, tc.revoked); got != tc.want {
			t.Errorf("ShortStatusOf(%d, %d, %v) = %s, want %s", tc.nb-now, tc.na-now, tc.revoked, got, tc.want)
		}
	}
}

// TestPruneSerials: expired, never revoked serials that are no current
// certificate go; revoked ones stay for the CRL.
func TestPruneSerials(t *testing.T) {
	c, _, env := setupFull(t)
	ctx := context.Background()
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "p", "bindings": []map[string]string{{"role": "service", "scope": "proj/default/**"}}})
	c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": "p1", "profile": "short-client-4h", "service": "p", "keep_key": true})
	old := c.must(200, "GET", "/v1/certs/p1", nil)["serial"].(string)
	c.must(200, "POST", "/v1/certs/p1/renew", nil)
	c.must(201, "POST", "/v1/certs/issue", map[string]any{"name": "p2", "profile": "short-client-4h", "service": "p"})
	oldP2 := c.must(200, "GET", "/v1/certs/p2", nil)["serial"].(string)
	c.must(200, "POST", "/v1/certs/p2/renew", nil)
	revoked := c.must(200, "GET", "/v1/certs/p2", nil)["serial"].(string)
	c.must(200, "POST", "/v1/certs/p2/revoke", map[string]any{"reason": "superseded"})
	// A replaced serial that was revoked (it is no current certificate).
	env.srv.st.W.Exec("UPDATE cert_serials SET revoked_at = ? WHERE serial = ?", time.Now().UnixMilli(), oldP2)
	cur := c.must(200, "GET", "/v1/certs/p1", nil)["serial"].(string)
	long := time.Now().Add(-8 * 24 * time.Hour).UnixMilli()
	if _, err := env.srv.st.W.Exec("UPDATE cert_serials SET not_after = ?", long); err != nil {
		t.Fatal(err)
	}
	env.certs.PruneSerials(ctx)
	has := func(s string) bool {
		var n int
		env.srv.st.R.QueryRow("SELECT COUNT(*) FROM cert_serials WHERE serial = ?", s).Scan(&n)
		return n == 1
	}
	if has(old) || !has(cur) || !has(revoked) || !has(oldP2) {
		t.Fatalf("old %v (want gone), current %v, revoked %v %v", has(old), has(cur), has(revoked), has(oldP2))
	}
	// Recently expired serials stay a week.
	c.must(200, "POST", "/v1/certs/p1/renew", nil)
	env.srv.st.W.Exec("UPDATE cert_serials SET not_after = ? WHERE serial = ?", time.Now().Add(-time.Hour).UnixMilli(), cur)
	env.certs.PruneSerials(ctx)
	if !has(cur) {
		t.Fatal("a serial that expired an hour ago was pruned")
	}
}
