package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"ceci/internal/audit"
	"ceci/internal/pki"
	"ceci/internal/trust"
)

const sp = "/v1/projects/default/signing"

func newCSR(t *testing.T, kt string) (string, []byte) {
	t.Helper()
	key, err := pki.GenerateKey(kt)
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := pki.NewCSR(key, "anything")
	kp, _ := pki.EncodeKey(key)
	return string(csr), kp
}

func parsePEMs(t *testing.T, s string) []*x509.Certificate {
	t.Helper()
	cs, err := pki.ParseCerts([]byte(s))
	if err != nil || len(cs) == 0 {
		t.Fatalf("pem: %v", err)
	}
	return cs
}

// TestCodeSigningPathA: the code-signing CA, signer certificates, artifact
// receipts, revocation and the license gate (RFC-005 section 7, PR 7).
func TestCodeSigningPathA(t *testing.T) {
	c, _, env := setupFull(t)
	ctx := context.Background()
	anon := &client{t: t, base: c.base, hc: &http.Client{}}
	ci := serviceClient(t, c, "ci", "signer", "proj/default/signing")
	watcher := serviceClient(t, c, "watcher", "viewer", "proj/default/**")
	csr, _ := newCSR(t, pki.KeyECDSAP256)

	// Nothing exists before the first signer certificate.
	anon.must(404, "GET", "/pki/codesign-ca.pem", nil)
	anon.must(404, "GET", "/pki/codesign-crl.pem", nil)
	if c.must(200, "GET", "/v1/pki", nil)["codesign_ca"] != nil {
		t.Fatal("codesign_ca before first use")
	}
	// Routes exist only under an explicit project.
	c.must(404, "GET", "/v1/signing/certs", nil)

	// ---- policy ----
	if pol := c.must(200, "GET", sp+"/policy", nil); pol["enabled"] != false {
		t.Fatalf("default policy: %v", pol)
	}
	ci.must(403, "PUT", sp+"/policy", map[string]any{"enabled": true})
	watcher.must(403, "PUT", sp+"/policy", map[string]any{"enabled": true})
	c.must(400, "PUT", sp+"/policy", map[string]any{"enabled": true, "four_eyes": "yes"})
	c.must(400, "PUT", sp+"/policy", map[string]any{"enabled": true, "max_ttl": "10m"})
	c.must(400, "PUT", sp+"/policy", map[string]any{"enabled": true, "max_ttl": "25h"})
	c.must(400, "PUT", sp+"/policy", map[string]any{"enabled": true, "surprise": 1})

	// ---- the license gate (402) comes after permission, before the policy ----
	watcher.must(403, "POST", sp+"/certs", map[string]any{"csr": csr})
	if auditCount(t, env, "authz.sign", "deny") == 0 {
		t.Fatal("refused signing not audited")
	}
	if code, _, b := ci.do("POST", sp+"/certs", map[string]any{"csr": csr}, nil); code != 402 || !strings.Contains(string(b), "license-missing") {
		t.Fatalf("unlicensed: %d %s", code, b)
	}
	sign := withLicense(t, env)
	if code, b := c.raw("PUT", "/v1/license", "application/json", sign()); code != 200 { // feature:fleet only
		t.Fatalf("license: %d %s", code, b)
	}
	if code, _, b := ci.do("POST", sp+"/certs", map[string]any{"csr": csr}, nil); code != 402 || !strings.Contains(string(b), "license-feature") {
		t.Fatalf("without feature:codesign: %d %s", code, b)
	}
	if code, b := c.raw("PUT", "/v1/license?force=1&reason=test", "application/json", sign(func(p map[string]any) {
		p["license_id"] = "LIC-T-2"
		p["features"] = []string{"feature:codesign"}
	})); code != 200 {
		t.Fatalf("license: %d %s", code, b)
	}
	ci.must(409, "POST", sp+"/certs", map[string]any{"csr": csr}) // policy disabled
	c.must(200, "PUT", sp+"/policy", map[string]any{"enabled": true, "max_ttl": "2h", "four_eyes": false})

	// ---- signer certificates ----
	ci.must(400, "POST", sp+"/certs", map[string]any{"csr": csr, "ttl": "14m"})
	ci.must(400, "POST", sp+"/certs", map[string]any{"csr": csr, "ttl": "25h"})
	ci.must(400, "POST", sp+"/certs", map[string]any{"csr": csr, "ttl": "3h"}) // above the project's max_ttl
	ci.must(400, "POST", sp+"/certs", map[string]any{"csr": csr, "ttl": "soon"})
	ci.must(400, "POST", sp+"/certs", map[string]any{"csr": "not a csr"})
	rsaCSR, _ := newCSR(t, pki.KeyRSA2048)
	ci.must(400, "POST", sp+"/certs", map[string]any{"csr": rsaCSR})
	sg := ci.must(201, "POST", sp+"/certs", map[string]any{"csr": csr, "reason": "release 3.4.1"})
	leaf := parsePEMs(t, sg["certificate"].(string))[0]
	chain := parsePEMs(t, sg["chain"].(string))
	if sg["subject"] != "ceci://svc/ci" || len(chain) != 2 || !pki.IsArtifactSigner(leaf) || !pki.HasCodeSigningPolicy(leaf) {
		t.Fatalf("signer: %v", sg)
	}
	if left := time.Until(leaf.NotAfter); left > time.Hour || left < 58*time.Minute {
		t.Errorf("default lifetime: %v", left)
	}
	caps, ok, err := pki.ParseCapabilities(leaf)
	if !ok || err != nil || caps.Project != "default" || caps.License == nil || caps.License.ID != "LIC-T-2" {
		t.Fatalf("capabilities %+v", caps)
	}
	if auditCount(t, env, "codesign.cert.issue", "allow") != 1 {
		t.Error("issue not audited")
	}
	_, _, caPEM := anon.do("GET", "/pki/codesign-ca.pem", nil, nil)
	csCA := parsePEMs(t, string(caPEM))
	_, _, rootPEM := anon.do("GET", "/pki/ca.pem", nil, nil)
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AppendCertsFromPEM(rootPEM)
	inters.AddCert(csCA[0])
	if len(csCA) != 1 || !csCA[0].Equal(chain[0]) {
		t.Fatal("codesign-ca.pem")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		t.Fatalf("verify for code signing: %v", err)
	}
	// A user signs as ceci://user/<name>.
	csr2, _ := newCSR(t, pki.KeyECDSAP384)
	mine := c.must(201, "POST", sp+"/certs", map[string]any{"csr": csr2, "ttl": "15m"})
	if mine["subject"] != "ceci://user/admin" {
		t.Fatalf("user signer: %v", mine)
	}

	// ---- never an mTLS identity ----
	if _, err := env.certs.ClientPrincipal(ctx, leaf); err == nil {
		t.Fatal("a signer certificate maps to a principal")
	}
	if _, err := env.certs.RenewWithCSR(ctx, audit.Event{}, leaf, 0, csr); err == nil {
		t.Fatal("a signer certificate renewed over mTLS")
	}
	if err := env.certs.VerifyClient([]*x509.Certificate{leaf, csCA[0]}); err == nil {
		t.Fatal("VerifyClient accepted a signer certificate")
	}
	base := mtlsServer(t, env, false)
	{ // presented in a real handshake: refused (incompatible key usage)
		k, _ := pki.GenerateKey(pki.KeyECDSAP256)
		cr, _ := pki.NewCSR(k, "x")
		r := ci.must(201, "POST", sp+"/certs", map[string]any{"csr": string(cr)})
		signerKey, _ := pki.EncodeKey(k)
		sc := tlsClient(t, base, rootPEM, []byte(r["certificate"].(string)+r["chain"].(string)), signerKey)
		if resp, err := sc.hc.Get(base + "/v1/auth/me"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				t.Fatal("a signer certificate authenticated over mTLS")
			}
		}
	}

	// ---- artifact receipts ----
	serial := sg["serial"].(string)
	digest := strings.Repeat("ab", 32)
	art := map[string]any{"name": "payroll-sync.gigipkg", "version": "3.4.1", "digest_alg": "blake3-256", "digest": digest, "cert_serial": serial}
	rec := ci.must(201, "POST", sp+"/artifacts", art)
	if rec["signer"] != "ci" || rec["cert_serial"] != serial || rec["revoked_at"] != nil {
		t.Fatalf("receipt: %v", rec)
	}
	if again := ci.must(200, "POST", sp+"/artifacts", art); again["id"] != rec["id"] {
		t.Fatal("recording twice made a second receipt")
	}
	for _, bad := range []map[string]any{
		{"digest": strings.ToUpper(digest)}, {"digest": digest[:62]}, {"digest_alg": "md5"}, {"digest": strings.Repeat("zz", 32)},
		{"name": ""}, {"name": "a\nb"}, {"version": strings.Repeat("v", 65)}, {"cert_serial": ""},
	} {
		in := map[string]any{}
		for k, v := range art {
			in[k] = v
		}
		for k, v := range bad {
			in[k] = v
		}
		ci.must(400, "POST", sp+"/artifacts", in)
	}
	sha512 := map[string]any{"name": "x", "digest_alg": "sha-512", "digest": strings.Repeat("0f", 64), "cert_serial": serial}
	ci.must(201, "POST", sp+"/artifacts", sha512)
	// Someone else's, an unknown and an mTLS serial are refused.
	other := map[string]any{"name": "x", "digest_alg": "sha-256", "digest": digest, "cert_serial": mine["serial"]}
	ci.must(403, "POST", sp+"/artifacts", other)
	other["cert_serial"] = "00ff"
	ci.must(403, "POST", sp+"/artifacts", other)
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "web", "bindings": []map[string]string{{"role": "service", "scope": "proj/default/**"}}})
	mtlsLeaf := issueClient(t, c, "web-client", "web")
	other["cert_serial"] = pki.SerialHex(mtlsLeaf.SerialNumber)
	c.must(403, "POST", sp+"/artifacts", other)
	watcher.must(403, "POST", sp+"/artifacts", art)
	// A signer certificate of another project does not record here.
	c.must(201, "POST", "/v1/projects", map[string]any{"name": "plant2", "title": "Plant 2"})
	c.must(200, "PUT", "/v1/projects/plant2/signing/policy", map[string]any{"enabled": true})
	p2 := c.must(201, "POST", "/v1/projects/plant2/signing/certs", map[string]any{"csr": csr})
	other["cert_serial"] = p2["serial"]
	c.must(403, "POST", sp+"/artifacts", other)
	c.must(201, "POST", "/v1/projects/plant2/signing/artifacts", other)
	// Expired.
	env.srv.st.W.Exec("UPDATE cert_serials SET not_after = ? WHERE serial = ?", time.Now().Add(-time.Second).UnixMilli(), mine["serial"])
	other["cert_serial"] = mine["serial"]
	c.must(403, "POST", sp+"/artifacts", other)

	// ---- lists ----
	ci.must(403, "GET", sp+"/artifacts", nil) // signer: sign only, no read
	watcher.must(200, "GET", sp+"/certs", nil)
	list := watcher.must(200, "GET", sp+"/artifacts?digest=blake3-256:"+digest, nil)["artifacts"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["id"] != rec["id"] {
		t.Fatalf("by digest: %v", list)
	}
	watcher.must(400, "GET", sp+"/artifacts?digest="+digest, nil)
	recID := fmt.Sprint(rec["id"])
	watcher.must(200, "GET", sp+"/artifacts/"+recID, nil)
	c.must(404, "GET", "/v1/projects/plant2/signing/artifacts/"+recID, nil)
	signers := watcher.must(200, "GET", sp+"/certs", nil)["certs"].([]any)
	if len(signers) != 3 {
		t.Fatalf("signers: %d", len(signers))
	}

	// ---- revocation ----
	st, code := openStream(t, c, "/v1/trust/events", nil)
	if code != 200 {
		t.Fatal(code)
	}
	ci.must(403, "POST", sp+"/certs/"+serial+"/revoke", map[string]any{"reason": "x"}) // signer cannot revoke
	c.must(400, "POST", sp+"/certs/"+serial+"/revoke", map[string]any{})
	c.must(404, "POST", "/v1/projects/plant2/signing/certs/"+serial+"/revoke", map[string]any{"reason": "x"})
	c.must(404, "POST", sp+"/certs/"+pki.SerialHex(mtlsLeaf.SerialNumber)+"/revoke", map[string]any{"reason": "x"})
	c.must(200, "POST", sp+"/certs/"+strings.ToUpper(serial)+"/revoke", map[string]any{"reason": "key leaked"})
	c.must(409, "POST", sp+"/certs/"+serial+"/revoke", map[string]any{"reason": "again"})
	ev := st.next(true)
	var d map[string]any
	json.Unmarshal([]byte(ev.data), &d)
	if ev.event != trust.CertRevoked || d["purpose"] != "codesign" || d["serial"] != serial || d["sub"] != "ceci://svc/ci" || d["project"] != "default" {
		t.Fatalf("cert.revoked: %+v", ev)
	}
	if ev := st.next(true); ev.event != trust.CRLUpdated || !strings.Contains(ev.data, `"purpose":"codesign"`) {
		t.Fatalf("crl.updated: %+v", ev)
	}
	crl, _ := fetchCRL(t, anon, "/pki/codesign-crl.pem")
	if !crlHas(crl, leaf) || crl.CheckSignatureFrom(csCA[0]) != nil {
		t.Fatal("codesign CRL")
	}
	kidCRL, code := fetchCRL(t, anon, "/pki/crl/"+pki.IssuerKID(csCA[0])+".pem")
	if code != 200 || !crlHas(kidCRL, leaf) {
		t.Fatal("per-issuer CRL of the code-signing CA")
	}
	if mt, _ := fetchCRL(t, anon, "/pki/crl.pem"); crlHas(mt, leaf) {
		t.Fatal("the mTLS CRL lists a code-signing serial")
	}
	ci.must(403, "POST", sp+"/artifacts", map[string]any{"name": "y", "digest_alg": "sha-256", "digest": digest, "cert_serial": serial})

	ci.must(403, "POST", sp+"/artifacts/"+recID+"/revoke", map[string]any{"reason": "x"})
	c.must(404, "POST", sp+"/artifacts/99999/revoke", map[string]any{"reason": "x"})
	c.must(404, "POST", "/v1/projects/plant2/signing/artifacts/"+recID+"/revoke", map[string]any{"reason": "x"})
	if got := c.must(200, "POST", sp+"/artifacts/"+recID+"/revoke", map[string]any{"reason": "bad build"}); got["revoked_at"] == nil {
		t.Fatalf("artifact revoke: %v", got)
	}
	c.must(409, "POST", sp+"/artifacts/"+recID+"/revoke", map[string]any{"reason": "again"})
	if ev := st.next(true); ev.event != trust.ArtifactRevoked || !strings.Contains(ev.data, `"digest_alg":"blake3-256"`) ||
		!strings.Contains(ev.data, `"digest":"`+digest+`"`) || !strings.Contains(ev.data, `"receipt":`+recID) {
		t.Fatalf("artifact.revoked: %+v", ev)
	}
	st.close()

	// ---- C3: without a license only new signer certificates stop ----
	fresh, _ := newCSR(t, pki.KeyECDSAP256)
	live := ci.must(201, "POST", sp+"/certs", map[string]any{"csr": fresh})
	c.must(200, "DELETE", "/v1/license?reason=test", nil)
	ci.must(402, "POST", sp+"/certs", map[string]any{"csr": fresh})
	ci.must(201, "POST", sp+"/artifacts", map[string]any{"name": "late", "digest_alg": "sha-256", "digest": digest, "cert_serial": live["serial"]})
	c.must(200, "POST", sp+"/certs/"+live["serial"].(string)+"/revoke", map[string]any{"reason": "rotate"})
	watcher.must(200, "GET", sp+"/certs", nil)

	// ---- rotation keeps old signers verifiable and old CRLs served ----
	ci.must(403, "POST", "/v1/pki/rotate-codesign", nil)
	rot := c.must(200, "POST", "/v1/pki/rotate-codesign", nil)
	if rot["fingerprint"] == nil {
		t.Fatalf("rotate: %v", rot)
	}
	_, _, caPEM = anon.do("GET", "/pki/codesign-ca.pem", nil, nil)
	both := parsePEMs(t, string(caPEM))
	if len(both) != 2 || !both[1].Equal(csCA[0]) || both[0].Equal(csCA[0]) {
		t.Fatal("codesign-ca.pem after rotation")
	}
	if c2, code := fetchCRL(t, anon, "/pki/crl/"+pki.IssuerKID(csCA[0])+".pem"); code != 200 || !crlHas(c2, leaf) {
		t.Fatal("the old code-signing CA's CRL")
	}
	if cur, _ := fetchCRL(t, anon, "/pki/codesign-crl.pem"); cur.CheckSignatureFrom(both[0]) != nil || crlHas(cur, leaf) {
		t.Fatal("codesign-crl.pem follows the current CA")
	}
	// The mTLS trust never learns the code-signing CAs.
	if code, _, b := c.do("GET", "/pki/chain.pem", nil, nil); code != 200 || strings.Contains(string(b), string(caPEM)) {
		t.Fatal("chain.pem")
	}
	if err := env.certs.VerifyClient([]*x509.Certificate{mtlsLeaf}); err != nil {
		t.Fatalf("mTLS unaffected: %v", err)
	}

	v, err := env.srv.audit.Verify(ctx)
	if err != nil || !v.OK {
		t.Fatalf("audit chain: %+v %v", v, err)
	}
}

// TestPruneKeepsSignerSerials: an expired signer serial named by a receipt stays.
func TestPruneKeepsSignerSerials(t *testing.T) {
	c, _, env := setupFull(t)
	sign := withLicense(t, env)
	c.raw("PUT", "/v1/license", "application/json", sign(func(p map[string]any) { p["features"] = []string{"feature:codesign"} }))
	c.must(200, "PUT", sp+"/policy", map[string]any{"enabled": true})
	csr, _ := newCSR(t, pki.KeyECDSAP256)
	kept := c.must(201, "POST", sp+"/certs", map[string]any{"csr": csr})["serial"].(string)
	gone := c.must(201, "POST", sp+"/certs", map[string]any{"csr": csr})["serial"].(string)
	c.must(201, "POST", sp+"/artifacts", map[string]any{"name": "a", "digest_alg": "sha-256", "digest": strings.Repeat("1", 64), "cert_serial": kept})
	env.srv.st.W.Exec("UPDATE cert_serials SET not_after = ? WHERE purpose = 'codesign'", time.Now().Add(-8*24*time.Hour).UnixMilli())
	env.certs.PruneSerials(context.Background())
	has := func(s string) bool {
		var n int
		env.srv.st.R.QueryRow("SELECT COUNT(*) FROM cert_serials WHERE serial = ?", s).Scan(&n)
		return n == 1
	}
	if !has(kept) || has(gone) {
		t.Fatalf("kept %v, gone %v", has(kept), has(gone))
	}
}
