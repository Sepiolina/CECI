package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/crypto/acme"

	"ceci/internal/pki"
)

// fakeACME is a small RFC 8555 CA for tests: it registers accounts, creates
// orders with http-01 challenges, validates them by fetching the answer from
// CECI (every name resolves to CECI's test server), and signs the CSR.
// Signatures on requests are not checked; everything else is.
type fakeACME struct {
	t       *testing.T
	srv     *httptest.Server
	ceci    string // base URL the validator fetches challenges from
	ca      *pki.CA
	terms   string
	eabReq  bool
	profile map[string]string

	mu       sync.Mutex
	thumbs   map[string]string // account URL -> JWK thumbprint
	eabSeen  map[string]bool
	deact    map[string]bool
	orders   map[int]*fakeOrder
	fail     map[string]bool // names whose challenge answer is ignored (validation fails)
	nonce    int
	profiles []string // profile of each order, in order

	dns       func(name string) []string // TXT lookup for dns-01 validation
	ariStart  time.Time                  // renewal window served by ARI (zero: no window yet)
	ariEnd    time.Time
	ariIDs    []string
	revokedAZ int // authorizations given back (solver dry runs)

	revoked    map[string]int // serial (hex) -> RFC 5280 reason
	revokeFail string         // ACME error type answered to every revocation
}

type fakeOrder struct {
	acct     string
	names    []string
	chal     []string // challenge type used per name
	status   string
	authz    []string // per name: pending | valid | invalid
	token    []string
	certPEM  []byte
	problems []string
}

func newFakeACME(t *testing.T, ceciURL string) *fakeACME {
	root, err := pki.NewRoot("Fake ACME Root", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeACME{t: t, ceci: ceciURL, ca: root, thumbs: map[string]string{}, eabSeen: map[string]bool{},
		deact: map[string]bool{}, orders: map[int]*fakeOrder{}, fail: map[string]bool{}, revoked: map[string]int{},
		profile: map[string]string{"classic": "90 days", "tlsserver": "45 days"}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	f.terms = f.srv.URL + "/terms-v1"
	return f
}

func (f *fakeACME) url(p string) string { return f.srv.URL + p }

func (f *fakeACME) problem(w http.ResponseWriter, code int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]any{"type": "urn:ietf:params:acme:error:" + typ, "detail": detail})
}

func (f *fakeACME) reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (f *fakeACME) orderJSON(id int) map[string]any {
	o := f.orders[id]
	var authz []string
	for i := range o.names {
		authz = append(authz, f.url(fmt.Sprintf("/authz/%d/%d", id, i)))
	}
	var ids []map[string]string
	for _, n := range o.names {
		ids = append(ids, map[string]string{"type": "dns", "value": n})
	}
	out := map[string]any{"status": o.status, "identifiers": ids, "authorizations": authz,
		"finalize": f.url(fmt.Sprintf("/finalize/%d", id))}
	if o.certPEM != nil {
		out["certificate"] = f.url(fmt.Sprintf("/cert/%d", id))
	}
	if o.status == "invalid" {
		out["error"] = map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": strings.Join(o.problems, "; ")}
	}
	return out
}

func (f *fakeACME) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nonce++
	w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", f.nonce))
	if r.URL.Path == "/dir" {
		f.reply(w, 200, map[string]any{"newNonce": f.url("/nonce"), "newAccount": f.url("/new-account"),
			"newOrder": f.url("/new-order"), "revokeCert": f.url("/revoke"), "keyChange": f.url("/key-change"),
			"renewalInfo": f.url("/renewal-info"),
			"meta":        map[string]any{"termsOfService": f.terms, "externalAccountRequired": f.eabReq, "profiles": f.profile}})
		return
	}
	if r.URL.Path == "/nonce" {
		w.WriteHeader(200)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/renewal-info/") {
		f.ariIDs = append(f.ariIDs, strings.TrimPrefix(r.URL.Path, "/renewal-info/"))
		start, end := f.ariStart, f.ariEnd
		if start.IsZero() {
			start, end = time.Now().Add(30*24*time.Hour), time.Now().Add(31*24*time.Hour)
		}
		w.Header().Set("Retry-After", "21600")
		f.reply(w, 200, map[string]any{"suggestedWindow": map[string]string{"start": start.Format(time.RFC3339), "end": end.Format(time.RFC3339)}})
		return
	}
	if r.Method != http.MethodPost {
		f.problem(w, 405, "malformed", "POST only")
		return
	}
	var jws struct{ Protected, Payload string }
	json.NewDecoder(r.Body).Decode(&jws)
	ph, _ := base64.RawURLEncoding.DecodeString(jws.Protected)
	payload, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	var hdr struct {
		KID string          `json:"kid"`
		JWK json.RawMessage `json:"jwk"`
		URL string          `json:"url"`
	}
	json.Unmarshal(ph, &hdr)
	if hdr.URL != f.url(r.URL.Path) {
		f.problem(w, 400, "malformed", "url header does not match")
		return
	}
	var id, i int
	switch {
	case r.URL.Path == "/new-account":
		var req struct {
			TermsAgreed bool            `json:"termsOfServiceAgreed"`
			EAB         json.RawMessage `json:"externalAccountBinding"`
		}
		json.Unmarshal(payload, &req)
		if !req.TermsAgreed {
			f.problem(w, 403, "userActionRequired", "agree to the terms")
			return
		}
		if f.eabReq && len(req.EAB) == 0 {
			f.problem(w, 403, "externalAccountRequired", "EAB needed")
			return
		}
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(hdr.JWK); err != nil {
			f.problem(w, 400, "malformed", "jwk: "+err.Error())
			return
		}
		tp, _ := acme.JWKThumbprint(k.Key)
		u := f.url(fmt.Sprintf("/acct/%d", len(f.thumbs)+1))
		f.thumbs[u] = tp
		f.eabSeen[u] = len(req.EAB) > 0
		w.Header().Set("Location", u)
		f.reply(w, 201, map[string]any{"status": "valid", "orders": u + "/orders"})
	case strings.HasPrefix(r.URL.Path, "/acct/"):
		var req struct{ Status string }
		json.Unmarshal(payload, &req)
		if req.Status == "deactivated" {
			f.deact[f.url(r.URL.Path)] = true
		}
		f.reply(w, 200, map[string]any{"status": "deactivated"})
	case r.URL.Path == "/revoke":
		var req struct {
			Certificate string
			Reason      int
		}
		json.Unmarshal(payload, &req)
		der, _ := base64.RawURLEncoding.DecodeString(req.Certificate)
		leaf, err := x509.ParseCertificate(der)
		if _, ok := f.thumbs[hdr.KID]; !ok || err != nil {
			f.problem(w, 403, "unauthorized", "not an account that may revoke this")
			return
		}
		if f.revokeFail != "" {
			f.problem(w, 400, f.revokeFail, "refused by the test")
			return
		}
		f.revoked[pki.SerialHex(leaf.SerialNumber)] = req.Reason
		w.WriteHeader(200)
	case r.URL.Path == "/new-order":
		if _, ok := f.thumbs[hdr.KID]; !ok || f.deact[hdr.KID] {
			f.problem(w, 401, "accountDoesNotExist", "unknown account "+hdr.KID)
			return
		}
		var req struct {
			Identifiers []struct{ Type, Value string }
			Profile     string
		}
		json.Unmarshal(payload, &req)
		o := &fakeOrder{acct: hdr.KID, status: "pending"}
		for _, x := range req.Identifiers {
			o.names = append(o.names, x.Value)
			o.chal = append(o.chal, "")
			o.authz = append(o.authz, "pending")
			b := make([]byte, 16)
			rand.Read(b)
			o.token = append(o.token, base64.RawURLEncoding.EncodeToString(b))
		}
		f.profiles = append(f.profiles, req.Profile)
		id = len(f.orders) + 1
		f.orders[id] = o
		w.Header().Set("Location", f.url(fmt.Sprintf("/order/%d", id)))
		f.reply(w, 201, f.orderJSON(id))
	case scan(r.URL.Path, "/order/%d", &id):
		f.reply(w, 200, f.orderJSON(id))
	case scan(r.URL.Path, "/authz/%d/%d", &id, &i):
		o := f.orders[id]
		if len(payload) > 0 { // {"status":"deactivated"}
			o.authz[i] = "deactivated"
			f.revokedAZ++
		}
		base, wild := strings.CutPrefix(o.names[i], "*.")
		chals := []map[string]any{{"type": "dns-01", "status": o.authz[i], "token": o.token[i],
			"url": f.url(fmt.Sprintf("/chal-dns/%d/%d", id, i))}}
		if !wild {
			chals = append(chals, map[string]any{"type": "http-01", "status": o.authz[i], "token": o.token[i],
				"url": f.url(fmt.Sprintf("/chal-http/%d/%d", id, i))})
		}
		f.reply(w, 200, map[string]any{"status": o.authz[i], "identifier": map[string]string{"type": "dns", "value": base},
			"wildcard": wild, "challenges": chals})
	case scan(r.URL.Path, "/chal-http/%d/%d", &id, &i), scan(r.URL.Path, "/chal-dns/%d/%d", &id, &i):
		o := f.orders[id]
		o.chal[i] = map[bool]string{true: "dns-01", false: "http-01"}[strings.HasPrefix(r.URL.Path, "/chal-dns/")]
		o.authz[i] = f.validate(o, i)
		if o.authz[i] == "invalid" {
			o.status = "invalid"
		} else if !strings.Contains(strings.Join(o.authz, ","), "pending") {
			o.status = "ready"
		}
		f.reply(w, 200, map[string]any{"type": o.chal[i], "status": o.authz[i], "token": o.token[i],
			"url": f.url(r.URL.Path)})
	case scan(r.URL.Path, "/finalize/%d", &id):
		o := f.orders[id]
		if o.status != "ready" {
			f.problem(w, 403, "orderNotReady", "order is "+o.status)
			return
		}
		var req struct{ CSR string }
		json.Unmarshal(payload, &req)
		der, _ := base64.RawURLEncoding.DecodeString(req.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || strings.Join(csr.DNSNames, ",") != strings.Join(o.names, ",") {
			f.problem(w, 400, "badCSR", "CSR names do not match the order")
			return
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(1000 + id)), Subject: pkix.Name{},
			DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(45 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		leaf, err := x509.CreateCertificate(rand.Reader, tmpl, f.ca.Cert, csr.PublicKey, f.ca.Key)
		if err != nil {
			f.problem(w, 500, "serverInternal", err.Error())
			return
		}
		o.certPEM = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}), pki.EncodeCerts(f.ca.Cert)...)
		o.status = "valid"
		f.reply(w, 200, f.orderJSON(id))
	case scan(r.URL.Path, "/cert/%d", &id):
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(f.orders[id].certPEM)
	default:
		f.problem(w, 404, "malformed", "no such resource "+r.URL.Path)
	}
}

func scan(path, format string, a ...any) bool {
	n, err := fmt.Sscanf(path, format, a...)
	return err == nil && n == len(a)
}

// validate checks the answer as a CA would: http-01 by fetching it from CECI
// (every name resolves to CECI), dns-01 by reading the TXT record.
func (f *fakeACME) validate(o *fakeOrder, i int) string {
	want := o.token[i] + "." + f.thumbs[o.acct]
	if o.chal[i] == "dns-01" {
		sum := sha256.Sum256([]byte(want))
		rec := base64.RawURLEncoding.EncodeToString(sum[:])
		name := "_acme-challenge." + strings.TrimPrefix(o.names[i], "*.") + "."
		if f.dns != nil && !f.fail[o.names[i]] {
			f.mu.Unlock() // the lookup may take a moment; nothing else runs meanwhile in these tests
			vals := f.dns(name)
			f.mu.Lock()
			for _, v := range vals {
				if v == rec {
					return "valid"
				}
			}
		}
		o.problems = append(o.problems, fmt.Sprintf("%s: no TXT record %s", o.names[i], rec))
		return "invalid"
	}
	resp, err := http.Get(f.ceci + "/.well-known/acme-challenge/" + o.token[i])
	if err != nil {
		o.problems = append(o.problems, err.Error())
		return "invalid"
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if f.fail[o.names[i]] || resp.StatusCode != 200 || string(b) != want {
		o.problems = append(o.problems, fmt.Sprintf("%s: got %d %q", o.names[i], resp.StatusCode, b))
		return "invalid"
	}
	return "valid"
}

// TestACMEOrderRenew: an owner registers an account (terms must be repeated),
// orders a certificate answered over http-01, renews it, sees a failed order
// recorded with the CA's problem, and cannot delete an account in use.
func TestACMEOrderRenew(t *testing.T) {
	c, a, env := setupFull(t)
	ceci := httptest.NewServer(env.handler)
	t.Cleanup(ceci.Close)
	f := newFakeACME(t, ceci.URL)
	env.certs.SetACMEHTTPClient(f.srv.Client())
	t.Cleanup(env.certs.WaitACME)
	dir := f.url("/dir")

	info := c.must(200, "GET", "/v1/acme/directory?url="+dir, nil)
	if info["terms"] != f.terms || info["profiles"].(map[string]any)["tlsserver"] == nil {
		t.Fatalf("directory: %v", info)
	}
	c.must(400, "POST", "/v1/acme/accounts", map[string]any{"name": "le", "directory": dir})
	c.must(400, "POST", "/v1/acme/accounts", map[string]any{"name": "le", "directory": "http://insecure.example/dir", "agree_terms": f.terms})
	c.must(400, "POST", "/v1/acme/accounts", map[string]any{"name": "le", "directory": dir, "agree_terms": f.terms, "contact": "not mail"})
	acct := c.must(201, "POST", "/v1/acme/accounts", map[string]any{"name": "le", "directory": dir, "agree_terms": f.terms,
		"contact": "ops@example.com"})
	if acct["account_url"] != f.url("/acct/1") || acct["terms_url"] != f.terms || acct["contact"] != "ops@example.com" {
		t.Fatalf("account: %v", acct)
	}
	c.must(409, "POST", "/v1/acme/accounts", map[string]any{"name": "le", "directory": dir, "agree_terms": f.terms})
	var stored []byte
	a.Store.R.QueryRow("SELECT key_enc FROM acme_accounts WHERE name = 'le'").Scan(&stored)
	if len(stored) == 0 || strings.Contains(string(stored), "PRIVATE KEY") {
		t.Fatal("account key not encrypted")
	}

	// Bad requests are refused before anything reaches the CA.
	for _, in := range []map[string]any{
		{"name": "w", "account": "le", "names": []string{"*.example.com"}},
		{"name": "ip", "account": "le", "names": []string{"192.0.2.1"}},
		{"name": "x", "account": "le", "names": []string{"localhost"}},
		{"name": "x", "account": "le", "names": []string{"www.example.com"}, "profile": "nope"},
		{"name": "x", "account": "nobody", "names": []string{"www.example.com"}},
		{"name": "ceci-x", "account": "le", "names": []string{"www.example.com"}},
	} {
		code, _, b := c.do("POST", "/v1/certs/acme", in, nil)
		if code < 400 || code >= 500 {
			t.Fatalf("%v: %d %s", in, code, b)
		}
	}

	out := c.must(201, "POST", "/v1/certs/acme?wait=20s", map[string]any{"name": "www", "account": "le",
		"names": []string{"WWW.example.com", "example.com", "www.example.com"}})
	if out["warning"] == nil {
		t.Fatal("no CT warning")
	}
	cert := out["cert"].(map[string]any)
	params := cert["params"].(map[string]any)
	if cert["source"] != "acme" || params["acme_account"] != "le" || params["acme_profile"] != "tlsserver" || cert["has_key"] != true {
		t.Fatalf("cert: %v", cert)
	}
	if sans := params["sans"].([]any); len(sans) != 2 || sans[0] != "www.example.com" {
		t.Fatalf("names: %v", sans)
	}
	if f.profiles[0] != "tlsserver" {
		t.Fatalf("profile sent: %q", f.profiles[0])
	}
	if _, ok := env.certs.ACMEChallenge(f.orders[1].token[0]); ok {
		t.Fatal("challenge answer left behind")
	}
	serial1 := cert["serial"]
	c.must(409, "POST", "/v1/certs/acme", map[string]any{"name": "www", "account": "le", "names": []string{"www.example.com"}})

	// Renewal: new key and serial, same parameters.
	ren := c.must(200, "POST", "/v1/certs/www/renew?wait=20s", nil)
	rc := ren["cert"].(map[string]any)
	if rc["serial"] == serial1 || ren["order"].(map[string]any)["kind"] != "renew" {
		t.Fatalf("renew: %v", ren)
	}

	// A failed validation is recorded with the CA's problem.
	f.mu.Lock()
	f.fail["api.example.com"] = true
	f.mu.Unlock()
	bad := c.must(502, "POST", "/v1/certs/acme?wait=20s", map[string]any{"name": "api", "account": "le",
		"names": []string{"api.example.com"}, "profile": "classic"})
	bo := bad["order"].(map[string]any)
	if bo["status"] != "invalid" || !strings.Contains(bo["problem"].(string), "api.example.com") {
		t.Fatalf("failed order: %v", bo)
	}
	c.must(404, "GET", "/v1/certs/api", nil)
	list := c.must(200, "GET", "/v1/certs/api/acme", nil)["orders"].([]any)
	if len(list) != 1 {
		t.Fatalf("orders: %v", list)
	}
	got := c.must(200, "GET", fmt.Sprintf("/v1/acme/orders/%v", bo["id"]), nil)
	if got["order"].(map[string]any)["status"] != "invalid" {
		t.Fatalf("order: %v", got)
	}

	// Audit trail.
	for _, action := range []string{"acme.account.create", "cert.acme.order", "cert.acme.issue", "cert.acme.renew",
		"cert.acme.renewed", "cert.acme.fail"} {
		var n int
		a.Store.R.QueryRow("SELECT COUNT(*) FROM audit WHERE action = ?", action).Scan(&n)
		if n == 0 {
			t.Errorf("no %s audit event", action)
		}
	}

	// The account is in use; once the certificate is gone it can be deleted
	// and is deactivated at the CA.
	c.must(409, "DELETE", "/v1/acme/accounts/le", nil)
	c.must(204, "DELETE", "/v1/certs/www?confirm=www", nil)
	c.must(204, "DELETE", "/v1/acme/accounts/le", nil)
	if !f.deact[f.url("/acct/1")] {
		t.Fatal("account not deactivated at the CA")
	}
}

// TestACMEPermissions: accounts are owner-only, ordering needs admin on the
// certificate, and the challenge path is public but only knows live tokens.
func TestACMEPermissions(t *testing.T) {
	c, _, env := setupFull(t)
	ceci := httptest.NewServer(env.handler)
	t.Cleanup(ceci.Close)
	f := newFakeACME(t, ceci.URL)
	f.eabReq = true
	env.certs.SetACMEHTTPClient(f.srv.Client())
	t.Cleanup(env.certs.WaitACME)

	c.must(400, "POST", "/v1/acme/accounts", map[string]any{"name": "zs", "directory": f.url("/dir"), "agree_terms": f.terms})
	c.must(201, "POST", "/v1/acme/accounts", map[string]any{"name": "zs", "directory": f.url("/dir"), "agree_terms": f.terms,
		"eab_kid": "kid-1", "eab_hmac": base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))})
	if !f.eabSeen[f.url("/acct/1")] {
		t.Fatal("EAB not sent")
	}

	pr := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "editor-svc",
		"bindings": []map[string]string{{"role": "editor", "scope": "*"}}})
	tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": pr["id"], "name": "t"})
	r := &client{t: t, base: c.base, hc: &http.Client{}, token: tok["token"].(string)}
	r.must(403, "POST", "/v1/acme/accounts", map[string]any{"name": "x", "directory": f.url("/dir"), "agree_terms": f.terms})
	r.must(403, "DELETE", "/v1/acme/accounts/zs", nil)
	r.must(403, "GET", "/v1/acme/directory?url="+f.url("/dir"), nil)
	r.must(403, "POST", "/v1/certs/acme", map[string]any{"name": "www", "account": "zs", "names": []string{"www.example.com"}})
	if l := r.must(200, "GET", "/v1/acme/accounts", nil)["accounts"].([]any); len(l) != 1 {
		t.Fatalf("accounts: %v", l)
	}

	resp, err := http.Get(ceci.URL + "/.well-known/acme-challenge/unknown")
	if err != nil || resp.StatusCode != 404 {
		t.Fatalf("unknown token: %v %v", resp, err)
	}
	resp.Body.Close()
}
