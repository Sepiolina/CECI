package server

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"ceci/internal/certs"
	"ceci/internal/fleet"
	"ceci/internal/pki"
	"ceci/internal/store"
)

// machine returns a machine_hash as `ceci enroll` sends it.
func machine(n string) string {
	s := sha256.Sum256([]byte("machine-" + n))
	return hex.EncodeToString(s[:])
}

type fleetHost struct {
	id      int64
	leaf    *x509.Certificate
	certPEM []byte
	keyPEM  []byte
	body    map[string]any
}

// fleetEnroll posts a fleet enrollment and returns the status and, on
// 201, the host.
func fleetEnroll(t *testing.T, base, token, mach, hostname string) (int, map[string]any, *fleetHost) {
	t.Helper()
	key, _ := pki.GenerateKey(pki.KeyECDSAP256)
	csr, _ := pki.NewCSR(key, "enroll")
	anon := &client{t: t, base: base, hc: &http.Client{}}
	code, _, b := anon.do("POST", "/v1/enroll", map[string]any{"token": token, "csr": string(csr), "hostname": hostname,
		"machine_hash": mach, "os": "windows", "arch": "amd64", "agent_version": "1.9.0"}, nil)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if code != 201 {
		return code, out, nil
	}
	keyPEM, _ := pki.EncodeKey(key)
	certPEM := []byte(out["certificate"].(string))
	leaf, err := pki.ParseCert(string(certPEM))
	if err != nil {
		t.Fatal(err)
	}
	return code, out, &fleetHost{id: int64(out["host_id"].(float64)), leaf: leaf, certPEM: certPEM, keyPEM: keyPEM, body: out}
}

func mustEnroll(t *testing.T, base, token, mach, hostname string) *fleetHost {
	t.Helper()
	code, out, h := fleetEnroll(t, base, token, mach, hostname)
	if code != 201 {
		t.Fatalf("enroll %s: %d %v", hostname, code, out)
	}
	return h
}

func applyLicense(t *testing.T, c *client, lic []byte) {
	t.Helper()
	if code, b := c.raw("PUT", "/v1/license?force=1&reason=test", "application/json", lic); code != 200 {
		t.Fatalf("apply license: %d %s", code, b)
	}
}

func listOf(t *testing.T, c *client, path string) []map[string]any {
	t.Helper()
	code, _, b := c.do("GET", path, nil, nil)
	if code != 200 {
		t.Fatalf("GET %s: %d %s", path, code, b)
	}
	var out []map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestFleetEnrollment covers fleet tokens and ceci_flt_ enrollment (RFC-005
// section 9.1, PR 10): token rules, the license and seat cap, reinstalls,
// revoked machines, and the service-containment rule.
func TestFleetEnrollment(t *testing.T) {
	c, _, env := setupFull(t)
	base := mtlsServer(t, env, false)
	_, _, rootPEM := c.do("GET", "/pki/ca.pem", nil, nil)
	sign := withLicense(t, env)

	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "audit-agent", "bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/**"}, {"role": "viewer", "scope": "trust"}, {"role": "viewer", "scope": "feature/fleet"}}})
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "wide", "bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/**"}, {"role": "viewer", "scope": "proj/*"}}})
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "boss", "bindings": []map[string]string{
		{"role": "admin", "scope": "proj/default"}}})
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "elsewhere", "bindings": []map[string]string{
		{"role": "service", "scope": "proj/other/**"}}})
	// proj/default2 is another project, not inside proj/default.
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "lookalike", "bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/**"}, {"role": "editor", "scope": "proj/default2"}}})
	// Only viewer on trust is allowed outside the project.
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "trusty", "bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/**"}, {"role": "service", "scope": "trust"}}})
	tokenIn := func(mut ...func(map[string]any)) map[string]any {
		in := map[string]any{"name": "plant2", "service": "audit-agent", "env": "prod", "cert_profile": "short-client-8h",
			"allow_cidrs": []string{"127.0.0.0/8"}, "max_uses": 3, "expires_in": "14d"}
		for _, m := range mut {
			m(in)
		}
		return in
	}
	const tp = "/v1/projects/default/fleet-tokens"

	// ---- license (C3): creating a token is a new use ----
	c.must(402, "POST", tp, tokenIn())
	applyLicense(t, c, sign())

	// ---- token rules ----
	for name, mut := range map[string]func(map[string]any){
		"no networks":       func(m map[string]any) { m["allow_cidrs"] = []string{} },
		"every v4 address":  func(m map[string]any) { m["allow_cidrs"] = []string{"0.0.0.0/0"} },
		"every v6 address":  func(m map[string]any) { m["allow_cidrs"] = []string{"10.0.0.0/8", "::/0"} },
		"bad network":       func(m map[string]any) { m["allow_cidrs"] = []string{"10.0.0.0/33"} },
		"zero uses":         func(m map[string]any) { m["max_uses"] = 0 },
		"too many uses":     func(m map[string]any) { m["max_uses"] = 100001 },
		"too long":          func(m map[string]any) { m["expires_in"] = "91d" },
		"server profile":    func(m map[string]any) { m["cert_profile"] = "server" },
		"unknown profile":   func(m map[string]any) { m["cert_profile"] = "nope" },
		"unknown env":       func(m map[string]any) { m["env"] = "nope" },
		"bad name":          func(m map[string]any) { m["name"] = "Plant 2" },
		"user, not service": func(m map[string]any) { m["service"] = "admin" },
		"no service":        func(m map[string]any) { m["service"] = "ghost" },
		"unknown field":     func(m map[string]any) { m["uses"] = 5 },
	} {
		if code, _, b := c.do("POST", tp, tokenIn(mut), nil); code != 400 {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}
	// A project admin must not mint identities with wider rights.
	for _, svc := range []string{"wide", "boss", "elsewhere", "lookalike", "trusty"} {
		if code, _, b := c.do("POST", tp, tokenIn(func(m map[string]any) { m["service"] = svc }), nil); code != 403 {
			t.Errorf("service %s: %d %s", svc, code, b)
		}
	}
	viewer := serviceClient(t, c, "watcher", "viewer", "proj/default")
	viewer.must(403, "POST", tp, tokenIn())
	viewer.must(403, "GET", tp, nil)
	c.must(404, "POST", "/v1/projects/nope/fleet-tokens", tokenIn())

	created := c.must(201, "POST", tp, tokenIn())
	tok := created["token"].(string)
	if !strings.HasPrefix(tok, fleet.TokenPrefix) || !strings.Contains(created["commands"].(map[string]any)["windows"].(string), tok) {
		t.Fatalf("created: %v", created)
	}
	c.must(409, "POST", tp, tokenIn())
	ts := listOf(t, c, tp)
	if len(ts) != 1 || ts[0]["uses"].(float64) != 0 || ts[0]["status"] != "active" || ts[0]["secret_hash"] != nil {
		t.Fatalf("tokens: %v", ts)
	}
	// SplitN: the secret itself may contain "_", and a short first piece of it could match anything.
	if b, _ := json.Marshal(ts); strings.Contains(string(b), strings.SplitN(tok, "_", 4)[3]) {
		t.Fatal("the token list shows the secret")
	}
	far := c.must(201, "POST", tp, tokenIn(func(m map[string]any) { m["name"] = "far"; m["allow_cidrs"] = []string{"10.9.0.0/16", "fd00::/8"} }))["token"].(string)

	// ---- enrollment ----
	h1 := mustEnroll(t, c.base, tok, machine("1"), "PC-0001")
	if h1.body["name"] != certs.HostCertName(h1.id) || h1.body["reinstall"] != false {
		t.Fatalf("enroll: %v", h1.body)
	}
	if pki.ServiceFromCert(h1.leaf) != "audit-agent" || pki.HostFromCert(h1.leaf) != h1.id {
		t.Fatalf("identity URIs: %v", h1.leaf.URIs)
	}
	caps, _, err := pki.ParseCapabilities(h1.leaf)
	if err != nil || caps == nil || caps.Host != pki.HostURI(h1.id).String() || caps.Project != "default" || caps.Environment != "prod" {
		t.Fatalf("capabilities: %+v %v", caps, err)
	}
	if d := h1.leaf.NotAfter.Sub(h1.leaf.NotBefore); d > 8*time.Hour+10*time.Minute {
		t.Fatalf("profile short-client-8h gave %s", d)
	}
	hp := fmt.Sprintf("/v1/projects/default/hosts/%d", h1.id)
	if h := c.must(200, "GET", hp, nil); h["hostname"] != "PC-0001" || h["serial"] != h1.body["serial"] || h["fleet_token"] != "plant2" ||
		h["last_ip"] != "127.0.0.1" || h["status"] != "ok" {
		t.Fatalf("host: %v", h)
	}
	// The host is its certificate: heartbeats match, renewals keep the identity.
	hc := tlsClient(t, base, rootPEM, h1.certPEM, h1.keyPEM)
	beat := map[string]any{"agent_version": "1.9.0", "os": "windows", "arch": "amd64", "hostname": "PC-0001", "uptime_s": 5, "check_every_s": 600}
	if got := hc.must(200, "POST", "/v1/agent/heartbeat", beat); got["host_id"].(float64) != float64(h1.id) {
		t.Fatalf("heartbeat: %v", got)
	}
	key2, _ := pki.GenerateKey(pki.KeyECDSAP256)
	csr2, _ := pki.NewCSR(key2, "renew")
	ren := hc.must(200, "POST", "/v1/pki/renew", map[string]any{"csr": string(csr2)})
	renewed, _ := pki.ParseCert(ren["certificate"].(string))
	if pki.HostFromCert(renewed) != h1.id || pki.ServiceFromCert(renewed) != "audit-agent" {
		t.Fatalf("renewed URIs: %v", renewed.URIs)
	}
	if rc, _, _ := pki.ParseCapabilities(renewed); rc == nil || rc.Host != caps.Host || rc.Environment != "prod" {
		t.Fatalf("renewed capabilities: %+v", rc)
	}
	if countRows(t, env, "SELECT COUNT(*) FROM audit WHERE action = 'cert.renew' AND class = 'read' AND resource = ?",
		"cert/"+certs.HostCertName(h1.id)) != 1 {
		t.Fatal("a fleet host renewal belongs in the read chain (C19)")
	}
	if h := c.must(200, "GET", hp, nil); h["serial"] != pki.SerialHex(renewed.SerialNumber) {
		t.Fatalf("host serial after renewal: %v", h["serial"])
	}
	renewedKey, _ := pki.EncodeKey(key2)
	hc = tlsClient(t, base, rootPEM, []byte(ren["certificate"].(string)), renewedKey)

	// Reinstall: same machine, same host; the previous serial is revoked.
	again := mustEnroll(t, c.base, tok, machine("1"), "PC-0001-NEW")
	if again.id != h1.id || again.body["reinstall"] != true {
		t.Fatalf("reinstall: %v", again.body)
	}
	var reason string
	env.srv.st.R.QueryRow("SELECT reason FROM cert_serials WHERE serial = ?", pki.SerialHex(renewed.SerialNumber)).Scan(&reason)
	if reason != "superseded" {
		t.Fatalf("the previous serial after a reinstall: %q", reason)
	}
	if heartbeatWorks(hc, beat) {
		t.Fatal("the superseded certificate still works")
	}
	if h := c.must(200, "GET", hp, nil); h["hostname"] != "PC-0001-NEW" || h["serial"] != again.body["serial"] {
		t.Fatalf("host after reinstall: %v", h)
	}

	// ---- refusals, each audited ----
	denies := auditCount(t, env, "fleet.enroll", "deny")
	if code, _, _ := fleetEnroll(t, c.base, far, machine("2"), "PC-0002"); code != 403 {
		t.Fatalf("outside allow_cidrs: %d", code)
	}
	id, secret, _ := fleet.ParseToken(tok)
	for name, bad := range map[string]string{
		"wrong secret": fleet.TokenPrefix + id + "_" + strings.Repeat("A", len(secret)),
		"unknown id":   fleet.TokenPrefix + "abcdefgh12345678_" + secret,
		"malformed":    fleet.TokenPrefix + "x",
	} {
		if code, _, _ := fleetEnroll(t, c.base, bad, machine("2"), "PC-0002"); code != 401 {
			t.Errorf("%s: %d", name, code)
		}
	}
	for name, m := range map[string]string{"short": "abc", "not hex": strings.Repeat("z", 64)} {
		if code, _, _ := fleetEnroll(t, c.base, tok, m, "PC-0002"); code != 400 {
			t.Errorf("machine_hash %s: %d", name, code)
		}
	}
	if code, _, _ := fleetEnroll(t, c.base, tok, machine("2"), "bad\nname"); code != 400 {
		t.Error("hostname with a newline")
	}
	if got := auditCount(t, env, "fleet.enroll", "deny"); got != denies+4 {
		t.Fatalf("audited denials: %d, want %d", got, denies+4)
	}
	if countRows(t, env, "SELECT COUNT(*) FROM audit WHERE action = 'fleet.enroll' AND resource = 'fleet/invalid'") != 1 {
		t.Fatal("a malformed token is audited as fleet/invalid")
	}

	// ---- max_uses: two used (h1 and its reinstall), one left ----
	h3 := mustEnroll(t, c.base, tok, machine("3"), "PC-0003")
	if code, _, _ := fleetEnroll(t, c.base, tok, machine("4"), "PC-0004"); code != 401 {
		t.Fatalf("used-up token: %d", code)
	}
	if ts := listOf(t, c, tp); ts[len(ts)-1]["status"] != "used-up" && ts[0]["status"] != "used-up" {
		t.Fatalf("token status: %v", ts)
	}
	// Expired: same answer, the audit row says why.
	exp := c.must(201, "POST", tp, tokenIn(func(m map[string]any) { m["name"] = "expired" }))["token"].(string)
	expID, _, _ := fleet.ParseToken(exp)
	env.srv.st.W.Exec("UPDATE fleet_tokens SET expires_at = ? WHERE id = ?", time.Now().Add(-time.Second).UnixMilli(), expID)
	if code, _, _ := fleetEnroll(t, c.base, exp, machine("4"), "PC-0004"); code != 401 {
		t.Fatalf("expired token: %d", code)
	}
	for _, why := range []string{"token used up", "token expired", "wrong secret", "unknown token", "malformed token", "source address not allowed"} {
		if countRows(t, env, "SELECT COUNT(*) FROM audit WHERE action = 'fleet.enroll' AND outcome = 'deny' AND reason = ?", why) == 0 {
			t.Errorf("no fleet.enroll denial audited with reason %q", why)
		}
	}

	// Concurrent enrollments never exceed max_uses.
	race := c.must(201, "POST", tp, tokenIn(func(m map[string]any) { m["name"] = "race"; m["max_uses"] = 5 }))["token"].(string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code, _, _ := fleetEnroll(t, c.base, race, machine(fmt.Sprint("r", i)), fmt.Sprint("R-", i)); code == 201 {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 5 {
		t.Fatalf("%d of 12 concurrent enrollments succeeded with max_uses 5", ok)
	}

	// ---- seat cap (402 seat-limit), reinstalls exempt ----
	used := countRows(t, env, "SELECT COUNT(*) FROM hosts WHERE revoked_at IS NULL")
	applyLicense(t, c, sign(func(p map[string]any) {
		p["license_id"] = "LIC-T-SEATS"
		p["limits"] = map[string]any{"max_agents": used}
	}))
	more := c.must(201, "POST", tp, tokenIn(func(m map[string]any) { m["name"] = "more"; m["max_uses"] = 50 }))["token"].(string)
	code, prob, _ := fleetEnroll(t, c.base, more, machine("5"), "PC-0005")
	if code != 402 || prob["type"] != "urn:ceci:problem:seat-limit" || prob["limit"].(float64) != float64(used) || prob["used"].(float64) != float64(used) {
		t.Fatalf("seat cap: %d %v", code, prob)
	}
	mustEnroll(t, c.base, more, machine("3"), "PC-0003") // a reinstall takes no new seat
	if lic := c.must(200, "GET", "/v1/license", nil)["license"].(map[string]any); lic["seats_used"].(float64) != float64(used) {
		t.Fatalf("seats_used: %v", lic["seats_used"])
	}

	// ---- license without feature:fleet: new hosts and tokens 402, existing ones fine ----
	applyLicense(t, c, sign(func(p map[string]any) {
		p["license_id"] = "LIC-T-NOFLEET"
		p["features"] = []string{"feature:codesign"}
	}))
	code, prob, _ = fleetEnroll(t, c.base, more, machine("6"), "PC-0006")
	if code != 402 || prob["type"] != "urn:ceci:problem:license-feature" {
		t.Fatalf("no feature: %d %v", code, prob)
	}
	c.must(402, "POST", tp, tokenIn(func(m map[string]any) { m["name"] = "late" }))
	mustEnroll(t, c.base, more, machine("3"), "PC-0003")
	c.must(200, "GET", tp, nil)
	if n := auditCount(t, env, "license.deny", "deny"); n < 3 {
		t.Fatalf("license denials audited: %d", n)
	}
	applyLicense(t, c, sign(func(p map[string]any) { p["license_id"] = "LIC-T-AGAIN" }))

	// ---- a machine enrolled as one service cannot switch to another ----
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "backup-agent", "bindings": []map[string]string{
		{"role": "viewer", "scope": "proj/default"}}})
	bk := c.must(201, "POST", tp, tokenIn(func(m map[string]any) { m["name"] = "backup"; m["service"] = "backup-agent" }))["token"].(string)
	if code, _, _ := fleetEnroll(t, c.base, bk, machine("3"), "PC-0003"); code != 409 {
		t.Fatalf("switching service: %d", code)
	}

	// ---- the containment rule is checked again at enrollment ----
	svcID := fmt.Sprint(principalID(t, env, "audit-agent"))
	c.must(204, "PATCH", "/v1/principals/"+svcID, map[string]any{"bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/**"}, {"role": "editor", "scope": "proj/shop"}}})
	if code, _, _ := fleetEnroll(t, c.base, more, machine("7"), "PC-0007"); code != 403 {
		t.Fatalf("service widened after the token: %d", code)
	}
	c.must(204, "PATCH", "/v1/principals/"+svcID, map[string]any{"bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/**"}, {"role": "viewer", "scope": "trust"}}})

	// ---- revoking a token stops enrollment, not its hosts ----
	moreID, _, _ := fleet.ParseToken(more)
	viewer.must(403, "POST", tp+"/"+moreID+"/revoke", map[string]any{"reason": "x"})
	c.must(400, "POST", tp+"/"+moreID+"/revoke", map[string]any{"reason": " "})
	c.must(200, "POST", tp+"/"+moreID+"/revoke", map[string]any{"reason": "rollout done"})
	c.must(409, "POST", tp+"/"+moreID+"/revoke", map[string]any{"reason": "again"})
	c.must(404, "POST", tp+"/nosuchtoken/revoke", map[string]any{"reason": "x"})
	c.must(201, "POST", "/v1/projects", map[string]any{"name": "plant9", "title": "Plant 9"})
	c.must(404, "POST", "/v1/projects/plant9/fleet-tokens/"+moreID+"/revoke", map[string]any{"reason": "x"}) // another project's token
	if code, _, _ := fleetEnroll(t, c.base, more, machine("8"), "PC-0008"); code != 401 {
		t.Fatalf("revoked token: %d", code)
	}
	if countRows(t, env, "SELECT COUNT(*) FROM audit WHERE action = 'fleet.enroll' AND reason = 'token revoked'") != 1 {
		t.Fatal("a revoked token's use is audited as such")
	}
	ac := tlsClient(t, base, rootPEM, again.certPEM, again.keyPEM)
	ac.must(200, "POST", "/v1/agent/heartbeat", beat)

	// ---- a revoked machine stays revoked until its record is deleted ----
	viewer.must(403, "POST", "/v1/projects/default/hosts/revoke", map[string]any{"ids": []int64{h1.id}, "reason": "x"})
	c.must(400, "POST", "/v1/projects/default/hosts/revoke", map[string]any{"ids": []int64{h1.id}})
	c.must(200, "POST", "/v1/projects/default/hosts/revoke", map[string]any{"ids": []int64{h1.id}, "reason": "stolen laptop"})
	if heartbeatWorks(ac, beat) {
		t.Fatal("a revoked host still authenticates")
	}
	again2 := c.must(201, "POST", tp, tokenIn(func(m map[string]any) { m["name"] = "again"; m["max_uses"] = 10 }))["token"].(string)
	if code, _, _ := fleetEnroll(t, c.base, again2, machine("1"), "PC-0001"); code != 403 {
		t.Fatalf("a revoked machine re-enrolled: %d", code)
	}
	viewer.must(403, "DELETE", hp, nil)
	c.must(409, "DELETE", fmt.Sprintf("/v1/projects/default/hosts/%d", h3.id), nil) // active
	c.must(204, "DELETE", hp, nil)
	c.must(404, "GET", hp, nil)
	back := mustEnroll(t, c.base, again2, machine("1"), "PC-0001")
	if back.id <= h1.id || back.reinstall() {
		t.Fatalf("re-enrolled after delete: id %d (old %d)", back.id, h1.id)
	}

	// ---- revoking a host's certificate from the Certificates page marks the host ----
	var certID int64
	env.srv.st.R.QueryRow("SELECT id FROM certificates WHERE name = ?", certs.HostCertName(back.id)).Scan(&certID)
	c.must(200, "POST", fmt.Sprintf("/v1/certs/%d/revoke", certID), map[string]any{"reason": "key leaked"})
	if h := c.must(200, "GET", fmt.Sprintf("/v1/projects/default/hosts/%d", back.id), nil); h["status"] != "revoked" || h["revoke_reason"] != "key leaked" {
		t.Fatalf("host after its certificate was revoked: %v", h)
	}
	if countRows(t, env, "SELECT COUNT(*) FROM trust_events WHERE type = 'host.revoked' AND json_extract(data, '$.host_id') = ?", back.id) != 1 {
		t.Fatal("host.revoked not emitted for a certificate revoke")
	}

	// ---- ids are never reused, even after deleting the newest host ----
	newest := mustEnroll(t, c.base, again2, machine("9"), "PC-0009")
	c.must(200, "POST", "/v1/projects/default/hosts/revoke", map[string]any{"ids": []int64{newest.id}, "reason": "gone"})
	c.must(204, "DELETE", fmt.Sprintf("/v1/projects/default/hosts/%d", newest.id), nil)
	if next := mustEnroll(t, c.base, again2, machine("10"), "PC-0010"); next.id <= newest.id {
		t.Fatalf("host id %d reused (newest was %d)", next.id, newest.id)
	}

	// ---- the single-use M2 enrollment is unchanged ----
	enrollService(t, c, base, rootPEM, "audit-agent")
	verifyChain(t, env)
}

// heartbeatWorks reports whether c's certificate is still accepted (a
// refused certificate fails the TLS handshake or gets 401).
func heartbeatWorks(c *client, beat map[string]any) bool {
	b, _ := json.Marshal(beat)
	resp, err := c.hc.Post(c.base+"/v1/agent/heartbeat", "application/json", strings.NewReader(string(b)))
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}

func (h *fleetHost) reinstall() bool { return h.body["reinstall"] == true }

func verifyChain(t *testing.T, env *testEnv) {
	t.Helper()
	res, err := env.srv.audit.Verify(context.Background())
	if err != nil || !res.OK {
		t.Fatalf("audit chain: %+v %v", res, err)
	}
}

// TestFleetEnrollRateLimit: failed enrollments are limited per address
// with the login limiter; then even a valid token is refused for a while.
func TestFleetEnrollRateLimit(t *testing.T) {
	c, _, env := setupFull(t)
	sign := withLicense(t, env)
	applyLicense(t, c, sign())
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "agent", "bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/**"}}})
	tok := c.must(201, "POST", "/v1/projects/default/fleet-tokens", map[string]any{"name": "t", "service": "agent",
		"allow_cidrs": []string{"127.0.0.1"}, "max_uses": 10})["token"].(string)
	id, _, _ := fleet.ParseToken(tok)
	for range 10 {
		if code, _, _ := fleetEnroll(t, c.base, fleet.TokenPrefix+id+"_wrongwrongwrong", machine("1"), "PC"); code != 401 {
			t.Fatalf("wrong secret: %d", code)
		}
	}
	if code, _, _ := fleetEnroll(t, c.base, tok, machine("1"), "PC"); code != 429 {
		t.Fatalf("after 10 failures: %d", code)
	}
	if countRows(t, env, "SELECT COUNT(*) FROM hosts") != 0 {
		t.Fatal("enrolled while rate-limited")
	}
}

// addFleetHosts creates n hosts in project the way enrollment does (one
// transaction, real certificates), much faster than n HTTP enrollments.
func addFleetHosts(t *testing.T, env *testEnv, project, service, prefix string, n int) []int64 {
	t.Helper()
	ctx := context.Background()
	pj, svc := projectID(t, env, project), principalID(t, env, service)
	key, _ := pki.GenerateKey(pki.KeyECDSAP256)
	pub := key.(crypto.Signer).Public()
	var ids []int64
	err := env.srv.st.Tx(ctx, func(tx *store.Tx) error {
		var next int64
		tx.QueryRowContext(ctx, "SELECT IFNULL(MAX(id), 0) + 1 FROM hosts").Scan(&next)
		for i := range n {
			id := next + int64(i)
			name := fmt.Sprintf("%s-%04d", prefix, i)
			if _, err := tx.ExecContext(ctx, `INSERT INTO hosts(id, project_id, principal_id, hostname, hostname_norm, machine_hash, enrolled_at)
				VALUES(?,?,?,?,?,?,?)`, id, pj, svc, name, strings.ToLower(name), machine(prefix+fmt.Sprint(i)), store.Now()); err != nil {
				return err
			}
			r, certID, err := env.certs.IssueHostTx(ctx, tx, pub, certs.HostIssue{HostID: id, Project: project, PrincipalID: svc,
				Service: service, Profile: "client", CreatedBy: "test"})
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "UPDATE hosts SET cert_id = ?, serial = ?, not_after = ? WHERE id = ?", certID, r.Serial,
				r.NotAfter, id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

// TestFleetBulkRevoke: one call revokes 2,000 hosts in one transaction, with
// an event per host, one crl.updated, one fleet.revoke audit event and a
// read-chain row per host (RFC-005 section 9.3).
func TestFleetBulkRevoke(t *testing.T) {
	c, _, env := setupFull(t)
	c.must(201, "POST", "/v1/projects", map[string]any{"name": "plant2", "title": "Plant 2"})
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "agent", "bindings": []map[string]string{
		{"role": "service", "scope": "proj/default/**"}, {"role": "service", "scope": "proj/plant2/**"}}})
	ids := addFleetHosts(t, env, "default", "agent", "pc", 2000)
	other := addFleetHosts(t, env, "plant2", "agent", "pc", 3)
	const rp = "/v1/projects/default/hosts/revoke"

	// ---- refusals ----
	c.must(400, "POST", rp, map[string]any{"reason": "x"})
	c.must(400, "POST", rp, map[string]any{"ids": ids[:1], "filter": map[string]any{}, "reason": "x"})
	big := make([]int64, fleet.MaxRevoke+1)
	for i := range big {
		big[i] = int64(i + 1)
	}
	c.must(400, "POST", rp, map[string]any{"ids": big, "reason": "x"})
	c.must(404, "POST", rp, map[string]any{"ids": []int64{ids[0], other[0]}, "reason": "x"}) // another project's host
	c.must(404, "POST", rp, map[string]any{"ids": []int64{999999}, "reason": "x"})
	c.must(400, "POST", rp, map[string]any{"filter": map[string]any{"state": "revoked"}, "reason": "x"})
	c.must(400, "POST", rp, map[string]any{"filter": map[string]any{"ip": "nope"}, "reason": "x"})
	c.must(400, "POST", rp, map[string]any{"filter": map[string]any{"q": "pc"}, "reason": "x", "cursor": "x"})
	viewer := serviceClient(t, c, "watcher", "viewer", "proj/default")
	viewer.must(403, "POST", rp, map[string]any{"filter": map[string]any{}, "reason": "x"})
	// Admin of plant2 only: default is not even visible.
	p2 := serviceClient(t, c, "p2admin", "admin", "proj/plant2")
	p2.must(404, "POST", rp, map[string]any{"filter": map[string]any{}, "reason": "x"})

	// ---- dry run changes nothing ----
	before := countRows(t, env, "SELECT COUNT(*) FROM trust_events")
	dry := c.must(200, "POST", rp, map[string]any{"filter": map[string]any{"q": "pc-00"}, "reason": "preview", "dry_run": true})
	if dry["count"].(float64) != 100 || dry["dry_run"] != true {
		t.Fatalf("dry run: %v", dry)
	}
	if countRows(t, env, "SELECT COUNT(*) FROM hosts WHERE revoked_at IS NOT NULL") != 0 || countRows(t, env, "SELECT COUNT(*) FROM trust_events") != before {
		t.Fatal("a dry run changed something")
	}
	// A plain search counts active hosts only (a few are revoked first).
	c.must(200, "POST", rp, map[string]any{"ids": []int64{ids[10], ids[11]}, "reason": "early"})
	if d := c.must(200, "POST", rp, map[string]any{"filter": map[string]any{"q": "pc-001"}, "reason": "p", "dry_run": true}); d["count"].(float64) != 8 {
		t.Fatalf("search with revoked hosts: %v", d)
	}
	c.must(404, "DELETE", fmt.Sprintf("/v1/projects/default/hosts/%d", other[0]), nil) // plant2's host
	// The count the operator confirmed must still hold.
	c.must(409, "POST", rp, map[string]any{"filter": map[string]any{"q": "pc-00"}, "reason": "x", "expect_count": 99})

	// ---- a few by id, then everything left by filter ----
	r := c.must(200, "POST", rp, map[string]any{"ids": []int64{ids[0], ids[1], ids[1]}, "reason": "returned"})
	if r["count"].(float64) != 2 {
		t.Fatalf("by id: %v", r)
	}
	if r := c.must(200, "POST", rp, map[string]any{"ids": []int64{ids[0], ids[2]}, "reason": "again"}); r["count"].(float64) != 1 {
		t.Fatalf("already revoked ids are skipped: %v", r)
	}
	c.must(409, "POST", rp, map[string]any{"ids": []int64{ids[0]}, "reason": "again"})

	before = countRows(t, env, "SELECT COUNT(*) FROM trust_events")
	start := time.Now()
	r = c.must(200, "POST", rp, map[string]any{"filter": map[string]any{"state": "active"}, "reason": "plant closed", "expect_count": 1995})
	took := time.Since(start)
	t.Logf("revoked 1995 hosts in %s", took)
	if r["count"].(float64) != 1995 {
		t.Fatalf("bulk: %v", r)
	}
	if took > 60*time.Second {
		t.Fatalf("bulk revoke took %s", took)
	}
	events := map[string]int{}
	rows, _ := env.srv.st.R.Query("SELECT type, COUNT(*) FROM trust_events WHERE seq > (SELECT MAX(seq) FROM trust_events) - ? GROUP BY type",
		countRows(t, env, "SELECT COUNT(*) FROM trust_events")-before)
	for rows.Next() {
		var typ string
		var n int
		rows.Scan(&typ, &n)
		events[typ] = n
	}
	rows.Close()
	if events["host.revoked"] != 1995 || events["cert.revoked"] != 1995 || events["crl.updated"] != 1 || len(events) != 3 {
		t.Fatalf("trust events: %v", events)
	}
	var detail string
	env.srv.st.R.QueryRow("SELECT detail FROM audit WHERE action = 'fleet.revoke' AND reason = 'plant closed'").Scan(&detail)
	var d map[string]any
	json.Unmarshal([]byte(detail), &d)
	var rest []int64
	for i, id := range ids {
		if i >= 3 && i != 10 && i != 11 {
			rest = append(rest, id)
		}
	}
	sort.Slice(rest, func(i, j int) bool { return rest[i] < rest[j] })
	parts := make([]string, len(rest))
	for i, id := range rest {
		parts[i] = fmt.Sprint(id)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, ",")))
	if d["count"].(float64) != 1995 || d["ids_sha256"] != hex.EncodeToString(sum[:]) || d["by"] != "filter" {
		t.Fatalf("fleet.revoke detail: %v", d)
	}
	if n := countRows(t, env, "SELECT COUNT(*) FROM audit WHERE action = 'host.revoke' AND class = 'read'"); n != 2000 {
		t.Fatalf("read-chain rows: %d", n)
	}
	if countRows(t, env, "SELECT COUNT(*) FROM hosts WHERE project_id = ? AND revoked_at IS NULL", projectID(t, env, "default")) != 0 ||
		countRows(t, env, "SELECT COUNT(*) FROM hosts WHERE project_id = ? AND revoked_at IS NULL", projectID(t, env, "plant2")) != 3 {
		t.Fatal("bulk revoke crossed projects")
	}
	if countRows(t, env, `SELECT COUNT(*) FROM cert_serials s JOIN hosts h ON h.cert_id = s.cert_id WHERE h.project_id = ? AND s.revoked_at IS NULL`,
		projectID(t, env, "default")) != 0 {
		t.Fatal("a revoked host kept an active serial")
	}
	if lic := c.must(200, "GET", "/v1/license", nil)["license"].(map[string]any); lic["seats_used"].(float64) != 3 {
		t.Fatalf("seats after revoke: %v", lic["seats_used"])
	}

	// The per-issuer CRL, fetched as a verifier would, lists the serials and
	// is signed by their issuer.
	inter := currentIntermediate(t, c)
	crl, code := fetchCRL(t, c, "/pki/crl/"+pki.IssuerKID(inter)+".pem")
	if code != 200 || crl.CheckSignatureFrom(inter) != nil {
		t.Fatalf("issuer CRL: %d", code)
	}
	onCRL := map[string]bool{}
	for _, e := range crl.RevokedCertificateEntries {
		onCRL[pki.SerialHex(e.SerialNumber)] = true
	}
	for _, i := range []int{0, 1, 2, 999, 1500, 1999} {
		var serial string
		env.srv.st.R.QueryRow("SELECT serial FROM hosts WHERE id = ?", ids[i]).Scan(&serial)
		if !onCRL[serial] {
			t.Fatalf("host %d serial %s is not on the CRL", ids[i], serial)
		}
	}

	// The host list reflects it; the counts agree.
	page := c.must(200, "GET", "/v1/projects/default/hosts?state=revoked&limit=1&counts=1", nil)
	if cn := page["counts"].(map[string]any); cn["revoked"].(float64) != 2000 || cn["ok"].(float64) != 0 {
		t.Fatalf("counts: %v", cn)
	}
	verifyChain(t, env)
}
