package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ceci/internal/attest"
	"ceci/internal/pki"
	"ceci/internal/sigenv"
	"ceci/internal/store"
	"ceci/internal/trust"
	"ceci/pkg/verify"
)

// signingSetup: a codesign license, signing enabled with the given
// four-eyes setting, and the people and services the tests use.
type signingPeople struct {
	admin, bea, dan, viewer, ci, ci2 *client
	ciID                             any
}

func signingSetup(t *testing.T, fourEyes bool) (*signingPeople, *testEnv) {
	t.Helper()
	c, _, env := setupFull(t)
	sign := withLicense(t, env)
	if code, b := c.raw("PUT", "/v1/license", "application/json", sign(func(p map[string]any) {
		p["features"] = []string{"feature:codesign"}
	})); code != 200 {
		t.Fatalf("license: %d %s", code, b)
	}
	c.must(200, "PUT", sp+"/policy", map[string]any{"enabled": true, "four_eyes": fourEyes})
	user := func(name, role, scope string) *client {
		c.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": name, "password": name + "-long-password",
			"bindings": []map[string]string{{"role": role, "scope": scope}}})
		return loginAs(t, c.base, name, name+"-long-password")
	}
	p := &signingPeople{admin: c}
	p.bea = user("bea", "signer", "proj/default/signing")
	p.dan = user("dan", "signer", "proj/default/signing")
	p.viewer = user("vic", "viewer", "proj/default/**")
	p.ci = serviceClient(t, c, "ci", "signer", "proj/default/signing")
	p.ci2 = serviceClient(t, c, "ci2", "signer", "proj/default/signing")
	var id int64
	if err := env.srv.st.R.QueryRow("SELECT id FROM principals WHERE name = 'ci'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	p.ciID = id
	return p, env
}

func reqOf(t *testing.T, m map[string]any) (map[string]any, string) {
	t.Helper()
	r, ok := m["request"].(map[string]any)
	if !ok {
		t.Fatalf("no request in %v", m)
	}
	return r, fmt.Sprint(r["id"])
}

func countRows(t *testing.T, env *testEnv, q string, args ...any) int {
	t.Helper()
	var n int
	if err := env.srv.st.R.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestFourEyesSigning: with four_eyes, signer certificates and digest
// signatures wait for a second person (RFC-005 section 7.2, PR 8).
func TestFourEyesSigning(t *testing.T) {
	p, env := signingSetup(t, true)
	rq := sp + "/requests/"
	csr, _ := newCSR(t, pki.KeyECDSAP256)

	// ---- a signer certificate waits ----
	code, hdr, b := p.ci.do("POST", sp+"/certs", map[string]any{"csr": csr, "ttl": "30m", "reason": "release 3.4.1"}, nil)
	if code != 202 {
		t.Fatalf("four-eyes issue: %d %s", code, b)
	}
	var res map[string]any
	json.Unmarshal(b, &res)
	r, id := reqOf(t, res)
	if r["status"] != "pending" || r["kind"] != "cert" || r["requested_by"] != "ci" || r["reason"] != "release 3.4.1" ||
		hdr.Get("Location") != rq+id || r["certificate"] != nil {
		t.Fatalf("request: %v %v", r, hdr)
	}
	if n := countRows(t, env, "SELECT COUNT(*) FROM cert_serials WHERE purpose = 'codesign'"); n != 0 {
		t.Fatalf("issued before approval: %d", n)
	}
	if auditCount(t, env, "codesign.request.create", "allow") != 1 {
		t.Fatal("request not audited")
	}
	// Bad input is refused before a request is stored.
	p.ci.must(400, "POST", sp+"/certs", map[string]any{"csr": csr, "ttl": "25h"})
	p.ci.must(400, "POST", sp+"/certs", map[string]any{"csr": "nope"})

	// ---- who may decide ----
	p.ci.must(403, "POST", rq+id+"/approve", nil)     // the requester, and a service
	p.ci2.must(403, "POST", rq+id+"/approve", nil)    // a service
	p.viewer.must(403, "POST", rq+id+"/approve", nil) // no sign
	p.viewer.must(403, "POST", rq+id+"/reject", nil)  // no sign
	p.admin.must(404, "POST", rq+"9999/approve", nil) // unknown
	p.admin.must(404, "POST", rq+"abc/approve", nil)  // not an id
	p.admin.must(404, "POST", "/v1/projects/nope/signing/requests/"+id+"/approve", nil)
	if auditCount(t, env, "codesign.request.approve", "deny") != 2 || auditCount(t, env, "authz.sign", "deny") < 2 {
		t.Fatal("refused approvals not audited")
	}
	// Visible with read or sign, and says who may decide.
	if g := p.bea.must(200, "GET", rq+id, nil); g["can_decide"] != true {
		t.Fatalf("bea: %v", g)
	}
	if g := p.ci.must(200, "GET", rq+id, nil); g["can_decide"] != false {
		t.Fatalf("ci: %v", g)
	}
	if g := p.viewer.must(200, "GET", rq+id, nil); g["can_decide"] != false {
		t.Fatalf("viewer: %v", g)
	}
	if l := p.bea.must(200, "GET", sp+"/requests?status=pending", nil)["requests"].([]any); len(l) != 1 {
		t.Fatalf("pending: %v", l)
	}
	p.bea.must(400, "GET", sp+"/requests?status=weird", nil)

	// ---- approval issues it, for the requester ----
	ok := p.bea.must(200, "POST", rq+id+"/approve", map[string]any{"note": "checked the release notes"})
	r, _ = reqOf(t, ok)
	if r["status"] != "issued" || r["decided_by"] != "bea" || r["result"] == "" || r["certificate"] == nil {
		t.Fatalf("approved: %v", r)
	}
	leaf := parsePEMs(t, r["certificate"].(string))[0]
	chain := parsePEMs(t, r["chain"].(string))
	req, _ := pki.ParseCSR(csr)
	if pki.SerialHex(leaf.SerialNumber) != r["result"] || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, req.RawSubjectPublicKeyInfo) || len(chain) != 2 {
		t.Fatal("the issued certificate is not the requested one")
	}
	if leaf.URIs[0].String() != "ceci://svc/ci" {
		t.Fatalf("issued for %v, not the requester", leaf.URIs)
	}
	if left := time.Until(leaf.NotAfter); left > 30*time.Minute || left < 29*time.Minute {
		t.Fatalf("ttl: %v", left)
	}
	var detail string
	env.srv.st.R.QueryRow("SELECT detail FROM audit WHERE action = 'codesign.cert.issue'").Scan(&detail)
	if !strings.Contains(detail, `"approved_by":"ceci://user/bea"`) || auditCount(t, env, "codesign.request.approve", "allow") != 1 {
		t.Fatalf("issue audit: %s", detail)
	}
	// The requester fetches it; a second decision is refused.
	if g := p.ci.must(200, "GET", rq+id, nil); g["request"].(map[string]any)["certificate"] != r["certificate"] {
		t.Fatal("the requester cannot fetch the certificate")
	}
	p.dan.must(409, "POST", rq+id+"/approve", nil)
	p.dan.must(409, "POST", rq+id+"/reject", map[string]any{"note": "late"})
	p.ci.must(409, "POST", rq+id+"/cancel", nil)

	newReq := func() string {
		_, id := reqOf(t, p.ci.must(202, "POST", sp+"/certs", map[string]any{"csr": csr}))
		return id
	}

	// ---- reject needs a note; cancel is the requester's ----
	id = newReq()
	p.bea.must(400, "POST", rq+id+"/reject", nil)
	p.bea.must(400, "POST", rq+id+"/reject", map[string]any{"note": "  "})
	p.bea.must(400, "POST", rq+id+"/reject", map[string]any{"note": "x", "extra": 1})
	if g := p.bea.must(200, "POST", rq+id+"/reject", map[string]any{"note": "wrong key"}); g["request"].(map[string]any)["status"] != "rejected" {
		t.Fatal(g)
	}
	p.dan.must(409, "POST", rq+id+"/approve", nil)
	id = newReq()
	p.bea.must(403, "POST", rq+id+"/cancel", nil)
	p.ci.must(200, "POST", rq+id+"/cancel", nil)
	p.ci.must(409, "POST", rq+id+"/cancel", nil)
	p.bea.must(409, "POST", rq+id+"/approve", nil)
	if auditCount(t, env, "codesign.request.reject", "allow") != 1 || auditCount(t, env, "codesign.request.cancel", "allow") != 1 ||
		auditCount(t, env, "codesign.request.cancel", "deny") != 1 {
		t.Fatal("reject and cancel audits")
	}

	// ---- expired ----
	id = newReq()
	env.srv.st.W.Exec("UPDATE signing_requests SET expires_at = ? WHERE id = ?", time.Now().Add(-time.Second).UnixMilli(), id)
	if g := p.bea.must(200, "GET", rq+id, nil); g["request"].(map[string]any)["status"] != "expired" || g["can_decide"] != false {
		t.Fatalf("expired: %v", g)
	}
	p.bea.must(409, "POST", rq+id+"/approve", nil)
	p.ci.must(409, "POST", rq+id+"/cancel", nil)
	if l := p.bea.must(200, "GET", sp+"/requests?status=expired", nil)["requests"].([]any); len(l) != 1 {
		t.Fatalf("expired list: %v", l)
	}
	if l := p.bea.must(200, "GET", sp+"/requests?status=pending", nil)["requests"].([]any); len(l) != 0 {
		t.Fatalf("pending list: %v", l)
	}

	// ---- checks run again when approved; a failed one leaves it pending ----
	id = newReq()
	p.admin.must(204, "PATCH", fmt.Sprintf("/v1/principals/%v", p.ciID), map[string]any{"disabled": true})
	p.bea.must(409, "POST", rq+id+"/approve", nil)
	p.admin.must(204, "PATCH", fmt.Sprintf("/v1/principals/%v", p.ciID), map[string]any{"disabled": false})
	p.admin.must(200, "PUT", sp+"/policy", map[string]any{"enabled": false, "four_eyes": true})
	p.bea.must(409, "POST", rq+id+"/approve", nil)
	p.admin.must(200, "PUT", sp+"/policy", map[string]any{"enabled": true, "four_eyes": true, "max_ttl": "15m"})
	p.bea.must(400, "POST", rq+id+"/approve", nil) // asked for 1h, the project now allows 15m
	p.admin.must(200, "PUT", sp+"/policy", map[string]any{"enabled": true, "four_eyes": true})
	if g := p.bea.must(200, "GET", rq+id, nil); g["request"].(map[string]any)["status"] != "pending" {
		t.Fatalf("a failed approval changed the request: %v", g)
	}
	if n := countRows(t, env, "SELECT COUNT(*) FROM cert_serials WHERE purpose = 'codesign'"); n != 1 {
		t.Fatalf("a failed approval issued: %d", n)
	}

	// ---- exactly one of two concurrent approvals wins ----
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i, who := range []*client{p.bea, p.dan} {
		wg.Add(1)
		go func(i int, who *client) {
			defer wg.Done()
			codes[i], _, _ = who.do("POST", rq+id+"/approve", nil, nil)
		}(i, who)
	}
	wg.Wait()
	if !(codes[0] == 200 && codes[1] == 409 || codes[0] == 409 && codes[1] == 200) {
		t.Fatalf("concurrent approvals: %v", codes)
	}
	if n := countRows(t, env, "SELECT COUNT(*) FROM cert_serials WHERE purpose = 'codesign'"); n != 2 {
		t.Fatalf("concurrent approvals issued %d", n-1)
	}

	// ---- C3: approving issues, so it needs the license; rejecting does not ----
	id = newReq()
	id2 := newReq()
	p.admin.must(200, "DELETE", "/v1/license?reason=test", nil)
	p.bea.must(402, "POST", rq+id+"/approve", nil)
	p.bea.must(200, "POST", rq+id2+"/reject", map[string]any{"note": "no license"})
	p.ci.must(200, "POST", rq+id+"/cancel", nil)
	p.ci.must(402, "POST", sp+"/certs", map[string]any{"csr": csr})

	v, err := env.srv.audit.Verify(context.Background())
	if err != nil || !v.OK {
		t.Fatalf("audit chain: %+v %v", v, err)
	}
}

func releaseKeys(t *testing.T, c *client) []byte {
	t.Helper()
	anon := &client{t: t, base: c.base, hc: &http.Client{}}
	code, hdr, b := anon.do("GET", "/pki/release-keys.json", nil, nil)
	if code != 200 || hdr.Get("Content-Type") != "application/json" {
		t.Fatalf("release-keys.json: %d %s", code, b)
	}
	return b
}

func attestationOf(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m["attestation"])
	if err != nil || len(b) < 10 {
		t.Fatalf("attestation: %v", m)
	}
	return b
}

// TestReleaseAttestations: path B, the release keys and their file
// (RFC-005 section 7.3, PR 8).
func TestReleaseAttestations(t *testing.T) {
	p, env := signingSetup(t, false)
	ctx := context.Background()
	digest := strings.Repeat("cd", 32)
	in := map[string]any{"name": "payroll-sync.gigipkg", "version": "3.4.1", "digest_alg": "blake3-256", "digest": digest,
		"reason": "release"}

	// Nothing is published before the first attestation.
	if rk, _ := verify.ParseReleaseKeys(releaseKeys(t, p.admin)); len(rk.Sets) != 0 {
		t.Fatalf("keys before first use: %+v", rk)
	}
	p.viewer.must(403, "POST", sp+"/digests", in)
	for _, bad := range []map[string]any{{"digest": digest[:10]}, {"digest_alg": "md5"}, {"name": ""}, {"version": strings.Repeat("v", 65)}, {"cert_serial": "ab"}} {
		m := map[string]any{}
		for k, v := range in {
			m[k] = v
		}
		for k, v := range bad {
			m[k] = v
		}
		p.ci.must(400, "POST", sp+"/digests", m)
	}

	st, code := openStream(t, p.admin, "/v1/trust/events", nil)
	if code != 200 {
		t.Fatal(code)
	}
	res := p.ci.must(201, "POST", sp+"/digests", in)
	a := res["artifact"].(map[string]any)
	if a["attested"] != true || a["cert_serial"] != "" || a["signer"] != "ci" || a["approved_by"] != "" {
		t.Fatalf("receipt: %v", a)
	}
	env1 := attestationOf(t, res)
	if again := p.ci.must(200, "POST", sp+"/digests", in); again["artifact"].(map[string]any)["id"] != a["id"] {
		t.Fatal("signing the same artifact twice made a second receipt")
	}
	if ev := st.next(true); ev.event != trust.ReleaseKeysRotated || !strings.Contains(ev.data, `"reason":"created"`) {
		t.Fatalf("release key creation: %+v", ev)
	}
	keys1 := releaseKeys(t, p.admin)
	att, set1, err := verify.VerifyAttestation(env1, keys1, "blake3-256", digest)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if att.Signer != "ceci://svc/ci" || att.Project != "default" || att.Name != "payroll-sync.gigipkg" || att.Version != "3.4.1" ||
		fmt.Sprint(att.Receipt) != fmt.Sprint(a["id"]) || att.ApprovedBy != "" || att.SignedAt == "" {
		t.Fatalf("attestation: %+v", att)
	}
	// audit_hash is the hash of the audit row written with it, in a chain that verifies.
	var hash string
	env.srv.st.R.QueryRow("SELECT hash FROM audit WHERE action = 'codesign.digest.sign' AND json_extract(detail, '$.receipt') = ?",
		att.Receipt).Scan(&hash)
	if hash == "" || hash != att.AuditHash {
		t.Fatalf("audit_hash %q, audit row %q", att.AuditHash, hash)
	}
	if v, err := env.srv.audit.Verify(ctx); err != nil || !v.OK {
		t.Fatalf("audit chain: %+v %v", v, err)
	}

	// ---- what does not verify ----
	if _, _, err := verify.VerifyAttestation(env1, keys1, "blake3-256", strings.Repeat("ce", 32)); err == nil {
		t.Fatal("another digest verified")
	}
	if _, _, err := verify.VerifyAttestation(env1, keys1, "sha-256", digest); err == nil {
		t.Fatal("another digest algorithm verified")
	}
	var e sigenv.Envelope
	json.Unmarshal(env1, &e)
	payload, _ := base64.RawURLEncoding.DecodeString(e.Payload)
	e.Payload = base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(payload), "3.4.1", "3.4.2", 1)))
	tampered, _ := json.Marshal(e)
	if _, _, err := verify.VerifyAttestation(tampered, keys1, "", ""); err == nil {
		t.Fatal("a tampered payload verified")
	}
	rs, err := env.srv.release.Signers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	asLicense, _ := sigenv.Seal(sigenv.ContextLicense, sigenv.TypeAttestation, payload, rs...)
	if _, _, err := verify.VerifyAttestation(asLicense, keys1, "", ""); err == nil {
		t.Fatal("an envelope of another context verified")
	}
	v2, _ := json.Marshal(verify.Attestation{V: 2, Project: "default", Name: "x", Digest: verify.AttestationDigest{Alg: "blake3-256", Value: digest}})
	if env, _ := attest.Seal(v2, rs...); env == nil {
		t.Fatal("seal")
	} else if _, _, err := verify.VerifyAttestation(env, keys1, "", ""); err == nil || !strings.Contains(err.Error(), "version 2") {
		t.Fatalf("an attestation of an unknown version: %v", err)
	}
	if _, _, err := verify.VerifyAttestation(env1, []byte(`{"format":"ceci-trust/v1"}`), "", ""); err == nil {
		t.Fatal("a file that is not a release key file was accepted")
	}

	// Both signatures count: neither may be missing (RFC-005 section 4.3).
	if !slices.Equal(att.Algs, []string{sigenv.AlgEd25519, sigenv.AlgMLDSA65}) {
		t.Fatalf("verified algorithms: %v", att.Algs)
	}
	for i := range 2 {
		var e sigenv.Envelope
		json.Unmarshal(env1, &e)
		e.Signatures = slices.Delete(e.Signatures, i, i+1)
		b, _ := json.Marshal(e)
		if _, _, err := verify.VerifyAttestation(b, keys1, "", ""); err == nil || !strings.Contains(err.Error(), "missing the required signature") {
			t.Fatalf("without signature %d: %v", i, err)
		}
	}

	// ---- release keys are never JWT keys ----
	for _, k := range fetchJWKS(t, p.admin).Keys {
		if k.KeyID == rs[0].KeyID() || k.KeyID == rs[1].KeyID() {
			t.Fatal("a release key is in the JWKS")
		}
	}

	// ---- downloads ----
	aid := fmt.Sprint(a["id"])
	code, hdr, file := p.viewer.do("GET", sp+"/artifacts/"+aid+"/attestation", nil, nil)
	if code != 200 || !strings.Contains(hdr.Get("Content-Disposition"), "receipt-"+aid+".ceciatt") {
		t.Fatalf("download: %d %s", code, file)
	}
	var e1, f1 sigenv.Envelope
	json.Unmarshal(env1, &e1)
	json.Unmarshal(file, &f1)
	if f1.Payload != e1.Payload || len(f1.Signatures) != 2 || !slices.Equal(f1.Signatures, e1.Signatures) {
		t.Fatal("the download is not the attestation that was returned")
	}
	p.ci.must(200, "GET", sp+"/artifacts/"+aid+"/attestation", nil) // sign is enough
	envOnly := serviceClient(t, p.admin, "env-only", "viewer", "proj/default/env/prod")
	envOnly.must(403, "GET", sp+"/artifacts/"+aid+"/attestation", nil)
	envOnly.must(403, "GET", sp+"/requests", nil)
	outsider := serviceClient(t, p.admin, "outsider", "viewer", "proj/other/**")
	outsider.must(404, "GET", sp+"/artifacts/"+aid+"/attestation", nil) // the project is hidden
	p.admin.must(404, "GET", sp+"/artifacts/9999/attestation", nil)

	// ---- rotation: old attestations keep verifying ----
	p.ci.must(403, "POST", "/v1/pki/release-keys/rotate", map[string]any{"reason": "x"})
	p.bea.must(403, "POST", "/v1/pki/release-keys/rotate", map[string]any{"reason": "x"})
	p.admin.must(400, "POST", "/v1/pki/release-keys/rotate", map[string]any{})
	if auditCount(t, env, "authz.owner", "deny") != 2 {
		t.Fatal("refused rotation not audited")
	}
	rot := p.admin.must(200, "POST", "/v1/pki/release-keys/rotate", map[string]any{"reason": "yearly"})
	if rot["active"] == rs[0].KeyID() {
		t.Fatal("rotation kept the key")
	}
	if ev := st.next(true); ev.event != trust.ReleaseKeysRotated || !strings.Contains(ev.data, `"active":"`+rot["active"].(string)+`"`) {
		t.Fatalf("rotation event: %+v", ev)
	}
	st.close()
	keys2 := releaseKeys(t, p.admin)
	rk, _ := verify.ParseReleaseKeys(keys2)
	if len(rk.Sets) != 2 || rk.Sets[0].State != attest.StateActive || rk.Sets[1].State != attest.StateRetiring {
		t.Fatalf("release keys after rotation: %s", keys2)
	}
	if _, set, err := verify.VerifyAttestation(env1, keys2, "blake3-256", digest); err != nil || set != set1 {
		t.Fatalf("old attestation after rotation: %v %s", err, set)
	}
	in["version"] = "3.4.2"
	env2 := attestationOf(t, p.ci.must(201, "POST", sp+"/digests", in))
	if _, set, err := verify.VerifyAttestation(env2, keys2, "blake3-256", digest); err != nil || set == set1 {
		t.Fatalf("new attestation: %v %s", err, set)
	}
	if _, _, err := verify.VerifyAttestation(env2, keys1, "", ""); err == nil {
		t.Fatal("a new attestation verified against the old file")
	}
	if l := p.admin.must(200, "GET", "/v1/pki/release-keys", nil)["keys"].([]any); len(l) != 4 {
		t.Fatalf("list: %v", l)
	}
	p.bea.must(403, "GET", "/v1/pki/release-keys", nil)

	// ---- withdrawal: its attestations stop verifying ----
	p.admin.must(404, "POST", "/v1/pki/release-keys/nope/withdraw", map[string]any{"reason": "x"})
	p.admin.must(400, "POST", "/v1/pki/release-keys/"+rs[0].KeyID()+"/withdraw", map[string]any{})
	p.admin.must(200, "POST", "/v1/pki/release-keys/"+rs[0].KeyID()+"/withdraw", map[string]any{"reason": "key leaked"})
	p.admin.must(404, "POST", "/v1/pki/release-keys/"+rs[0].KeyID()+"/withdraw", map[string]any{"reason": "again"})
	keys3 := releaseKeys(t, p.admin)
	if _, _, err := verify.VerifyAttestation(env1, keys3, "", ""); err == nil {
		t.Fatal("an attestation of a withdrawn key verified")
	}
	if _, _, err := verify.VerifyAttestation(env2, keys3, "", ""); err != nil {
		t.Fatalf("withdrawing a retired key broke the active one: %v", err)
	}
	// The whole set goes: its ML-DSA-65 key too.
	if n := countRows(t, env, "SELECT COUNT(*) FROM signing_keys WHERE state = 'retired' AND length(private_enc) = 0 AND length(dek) = 0"); n != 2 {
		t.Fatalf("%d withdrawn keys lost their private half, want 2", n)
	}
	// Withdrawing the active set, here by its ML-DSA-65 key, makes a new one.
	var pqKid string
	env.srv.st.R.QueryRow("SELECT kid FROM signing_keys WHERE set_id = ? AND alg = 'ML-DSA-65'", rot["active"]).Scan(&pqKid)
	p.admin.must(200, "POST", "/v1/pki/release-keys/"+pqKid+"/withdraw", map[string]any{"reason": "drill"})
	if rk, _ := verify.ParseReleaseKeys(releaseKeys(t, p.admin)); len(rk.Sets) != 1 || rk.Sets[0].State != attest.StateActive ||
		rk.Sets[0].SetID == rot["active"] {
		t.Fatalf("after withdrawing the active key: %+v", rk)
	}
	in["version"] = "3.4.3"
	env3 := attestationOf(t, p.ci.must(201, "POST", sp+"/digests", in))
	if _, _, err := verify.VerifyAttestation(env3, releaseKeys(t, p.admin), "blake3-256", digest); err != nil {
		t.Fatalf("after withdrawing the active key: %v", err)
	}

	// ---- path A receipts have no attestation; revoking a path B one works as before ----
	csr, _ := newCSR(t, pki.KeyECDSAP256)
	serial := p.ci.must(201, "POST", sp+"/certs", map[string]any{"csr": csr})["serial"]
	recA := p.ci.must(201, "POST", sp+"/artifacts", map[string]any{"name": "a", "digest_alg": "sha-256", "digest": digest, "cert_serial": serial})
	if recA["attested"] != false {
		t.Fatal(recA)
	}
	p.admin.must(404, "GET", sp+"/artifacts/"+fmt.Sprint(recA["id"])+"/attestation", nil)
	p.admin.must(200, "POST", sp+"/artifacts/"+aid+"/revoke", map[string]any{"reason": "bad build"})
	in["version"] = "3.4.1"
	if again := p.ci.must(201, "POST", sp+"/digests", in); again["artifact"].(map[string]any)["id"] == a["id"] {
		t.Fatal("a revoked receipt was handed out again")
	}

	p.admin.must(200, "PUT", sp+"/policy", map[string]any{"enabled": false})
	p.ci.must(409, "POST", sp+"/digests", in)
	p.admin.must(200, "PUT", sp+"/policy", map[string]any{"enabled": true})

	// ---- C3: without a license new digests stop; downloads do not ----
	p.admin.must(200, "DELETE", "/v1/license?reason=test", nil)
	p.ci.must(402, "POST", sp+"/digests", in)
	p.viewer.must(200, "GET", sp+"/artifacts/"+aid+"/attestation", nil)
	if v, err := env.srv.audit.Verify(ctx); err != nil || !v.OK {
		t.Fatalf("audit chain: %+v %v", v, err)
	}
}

// TestReleaseKeyUpgrade: a set from before ML-DSA-65 keeps signing until an
// owner rotates it, and its attestations keep verifying afterwards.
func TestReleaseKeyUpgrade(t *testing.T) {
	p, env := signingSetup(t, false)
	digest := strings.Repeat("ab", 32)
	sign := func(version string) []byte {
		t.Helper()
		return attestationOf(t, p.ci.must(201, "POST", sp+"/digests", map[string]any{"name": "app", "version": version,
			"digest_alg": "sha-256", "digest": digest}))
	}
	algs := func(att []byte) []string {
		t.Helper()
		a, _, err := verify.VerifyAttestation(att, releaseKeys(t, p.admin), "sha-256", digest)
		if err != nil {
			t.Fatal(err)
		}
		return a.Algs
	}
	rotate := func() { p.admin.must(200, "POST", "/v1/pki/release-keys/rotate", map[string]any{"reason": "x"}) }
	edOnly, both := []string{sigenv.AlgEd25519}, []string{sigenv.AlgEd25519, sigenv.AlgMLDSA65}

	env.srv.release.UseEd25519Only(true)
	old := sign("1")
	env.srv.release.UseEd25519Only(false)
	if got := algs(sign("2")); !slices.Equal(got, edOnly) {
		t.Fatalf("the set changed without a rotation: %v", got)
	}
	rotate()
	if got := algs(sign("3")); !slices.Equal(got, both) {
		t.Fatalf("after the rotation: %v", got)
	}
	if got := algs(old); !slices.Equal(got, edOnly) {
		t.Fatalf("old attestation: %v", got)
	}

	// Rotations at the same moment leave one active set of two keys.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { rotate() })
	}
	wg.Wait()
	if n := countRows(t, env, "SELECT COUNT(DISTINCT set_id) * 10 + COUNT(*) FROM signing_keys WHERE purpose = 'release' AND state = 'active'"); n != 12 {
		t.Fatalf("active sets and keys: %d, want 12 (one set, two keys)", n)
	}

	// An older CECI on this database rotates only the Ed25519 key. Signing
	// then stops with the way out, instead of making attestations that do
	// not verify.
	if err := env.srv.st.Tx(context.Background(), func(tx *store.Tx) error {
		_, err := tx.Exec("UPDATE signing_keys SET set_id = 'ed25519:other' WHERE state = 'active' AND alg = 'Ed25519'")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.srv.release.Signers(context.Background()); err == nil || !strings.Contains(err.Error(), "rotate the release keys") {
		t.Fatalf("mixed sets: %v", err)
	}
	rotate()
	if got := algs(sign("4")); !slices.Equal(got, both) {
		t.Fatalf("after repairing: %v", got)
	}

	// Back to Ed25519 only, for a verifier that cannot check ML-DSA-65.
	env.srv.release.UseEd25519Only(true)
	rotate()
	if got := algs(sign("5")); !slices.Equal(got, edOnly) {
		t.Fatalf("pki.release_keys ed25519: %v", got)
	}
}

// TestFourEyesDigest: a digest signature waits, and the attestation names
// the approver and the request.
func TestFourEyesDigest(t *testing.T) {
	p, env := signingSetup(t, true)
	digest := strings.Repeat("0a", 32)
	_, id := reqOf(t, p.admin.must(202, "POST", sp+"/digests", map[string]any{"name": "tool", "digest_alg": "sha-256", "digest": digest}))
	if n := countRows(t, env, "SELECT COUNT(*) FROM signed_artifacts"); n != 0 {
		t.Fatal("signed before approval")
	}
	p.admin.must(403, "POST", sp+"/requests/"+id+"/approve", nil) // owner, but the requester
	r, _ := reqOf(t, p.bea.must(200, "POST", sp+"/requests/"+id+"/approve", nil))
	if r["status"] != "issued" || r["result"] == "" || r["certificate"] != nil {
		t.Fatalf("approved: %v", r)
	}
	a := p.admin.must(200, "GET", sp+"/artifacts/"+r["result"].(string), nil)
	if a["approved_by"] != "ceci://user/bea" || a["request_id"] != id || a["signer"] != "admin" {
		t.Fatalf("receipt: %v", a)
	}
	b := p.admin.mustRaw("GET", sp+"/artifacts/"+r["result"].(string)+"/attestation")
	att, _, err := verify.VerifyAttestation(b, releaseKeys(t, p.admin), "sha-256", digest)
	if err != nil || att.Signer != "ceci://user/admin" || att.ApprovedBy != "ceci://user/bea" {
		t.Fatalf("attestation: %+v %v", att, err)
	}
	var hash string
	env.srv.st.R.QueryRow("SELECT hash FROM audit WHERE action = 'codesign.digest.sign'").Scan(&hash)
	if hash != att.AuditHash {
		t.Fatal("audit_hash")
	}
}

// TestVerifySignerSignature: path A signatures checked offline.
func TestVerifySignerSignature(t *testing.T) {
	p, env := signingSetup(t, false)
	anon := &client{t: t, base: p.admin.base, hc: &http.Client{}}
	key, _ := pki.GenerateKey(pki.KeyECDSAP256)
	csrB, _ := pki.NewCSR(key, "x")
	sg := p.ci.must(201, "POST", sp+"/certs", map[string]any{"csr": string(csrB)})
	leaf := parsePEMs(t, sg["certificate"].(string))[0]
	_, _, caPEM := anon.do("GET", "/pki/codesign-ca.pem", nil, nil)
	_, _, rootPEM := anon.do("GET", "/pki/ca.pem", nil, nil)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(rootPEM)
	inters := parsePEMs(t, string(caPEM))
	digest := strings.Repeat("5e", 32)
	sig, err := verify.SignDigest(key, "sha-256", digest)
	if err != nil {
		t.Fatal(err)
	}
	crlOf := func(path string) *x509.RevocationList {
		c, code := fetchCRL(t, anon, path)
		if code != 200 {
			t.Fatal(path, code)
		}
		return c
	}
	check := verify.SignerCheck{Signature: sig, Leaf: leaf, Intermediates: inters, Roots: roots,
		CRLs: []*x509.RevocationList{crlOf("/pki/codesign-crl.pem")}, DigestAlg: "sha-256", Digest: digest}
	if err := verify.VerifySignerSignature(check); err != nil {
		t.Fatalf("valid: %v", err)
	}
	bad := func(why string, edit func(c *verify.SignerCheck)) {
		t.Helper()
		c := check
		edit(&c)
		if err := verify.VerifySignerSignature(c); err == nil {
			t.Errorf("%s verified", why)
		}
	}
	bad("another digest", func(c *verify.SignerCheck) { c.Digest = strings.Repeat("5f", 32) })
	bad("another algorithm", func(c *verify.SignerCheck) { c.DigestAlg = "sha-512" })
	bad("uppercase hex", func(c *verify.SignerCheck) { c.Digest = strings.ToUpper(digest) })
	other, _ := pki.GenerateKey(pki.KeyECDSAP256)
	otherSig, _ := verify.SignDigest(other, "sha-256", digest)
	bad("another key", func(c *verify.SignerCheck) { c.Signature = otherSig })
	bad("no intermediates", func(c *verify.SignerCheck) { c.Intermediates = nil })
	bad("the mTLS CRL only", func(c *verify.SignerCheck) { c.CRLs = []*x509.RevocationList{crlOf("/pki/crl.pem")} })
	bad("no root", func(c *verify.SignerCheck) { c.Roots = nil })
	// An mTLS client certificate is not a signer, whatever it signs.
	p.admin.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "web", "bindings": []map[string]string{{"role": "service", "scope": "proj/default/**"}}})
	mt := issueClient(t, p.admin, "web-client", "web")
	_, _, chainPEM := anon.do("GET", "/pki/chain.pem", nil, nil)
	bad("an mTLS certificate", func(c *verify.SignerCheck) {
		c.Leaf, c.Intermediates, c.CRLs = mt, parsePEMs(t, string(chainPEM)), nil
	})
	// Revoked.
	p.admin.must(200, "POST", sp+"/certs/"+sg["serial"].(string)+"/revoke", map[string]any{"reason": "leak"})
	check.CRLs = []*x509.RevocationList{crlOf("/pki/codesign-crl.pem")}
	if err := verify.VerifySignerSignature(check); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked: %v", err)
	}
	_ = env
}
