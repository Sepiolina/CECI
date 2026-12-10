package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"ceci/internal/config"
)

// fakeIdP is a minimal OpenID Connect provider: discovery, JWKS, a token
// endpoint that checks PKCE and signs ID tokens, and userinfo.
type fakeIdP struct {
	t      *testing.T
	srv    *httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	claims map[string]any // for the next sign-in
	codes  map[string]string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &fakeIdP{t: t, key: key, codes: map[string]string{}}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/auth",
			"token_endpoint": f.srv.URL + "/token", "jwks_uri": f.srv.URL + "/keys", "userinfo_endpoint": f.srv.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"}, "response_types_supported": []string{"code"},
			"subject_types_supported": []string{"public"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		challenge, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		claims := f.claims
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, nil)
		b, _ := json.Marshal(claims)
		jws, _ := signer.Sign(b)
		tok, _ := jws.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": tok})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"sub": "x"})
	})
	return f
}

// signIn runs one browser sign-in and returns the browser and the final response.
func (f *fakeIdP) signIn(base string, claims map[string]any, tamper func(q url.Values)) (*client, int, string) {
	f.t.Helper()
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(base + "/v1/auth/oidc/start")
	if err != nil || resp.StatusCode != 302 {
		f.t.Fatalf("start: %v %v", resp.StatusCode, err)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("state") == "" {
		f.t.Fatalf("authorize request lacks PKCE/nonce/state: %s", loc)
	}
	// The provider signs the user in and sends the browser back with a code.
	code := "code-" + q.Get("state")[:8]
	full := map[string]any{"iss": f.srv.URL, "aud": "ceci", "exp": time.Now().Add(5 * time.Minute).Unix(),
		"iat": time.Now().Unix(), "nonce": q.Get("nonce")}
	for k, v := range claims {
		full[k] = v
	}
	f.mu.Lock()
	f.claims, f.codes[code] = full, q.Get("code_challenge")
	f.mu.Unlock()
	back := url.Values{"code": {code}, "state": {q.Get("state")}}
	if tamper != nil {
		tamper(back)
	}
	resp, err = hc.Get(q.Get("redirect_uri") + "?" + back.Encode())
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	body := new(strings.Builder)
	b := make([]byte, 4096)
	n, _ := resp.Body.Read(b)
	body.Write(b[:n])
	c := &client{t: f.t, base: base, hc: &http.Client{Jar: jar}}
	return c, resp.StatusCode, body.String()
}

func TestOIDC(t *testing.T) {
	c, _, env := setupFull(t)
	idp := newFakeIdP(t)
	env.cfg.Auth.OIDC = config.OIDCConfig{Enabled: true, Name: "Test IdP", Issuer: idp.srv.URL, ClientID: "ceci", ClientSecret: "s3cret",
		Scopes: []string{"openid", "email"}, GroupsClaim: "groups", AllowedDomains: []string{"example.com"},
		GroupBindings: map[string][]config.RoleBinding{"devs": {{Role: "editor", Scope: "proj/default/env/dev/**"}}}}

	m := c.must(200, "GET", "/v1/auth/methods", nil)
	if m["oidc"].(map[string]any)["name"] != "Test IdP" || m["local"] != true {
		t.Fatalf("methods: %v", m)
	}

	alice := map[string]any{"sub": "u-1", "email": "alice@example.com", "email_verified": true, "name": "Alice A",
		"preferred_username": "alice", "groups": []string{"/devs", "staff"}}
	br, code, body := idp.signIn(c.base, alice, nil)
	if code != 200 || !strings.Contains(body, `http-equiv="refresh"`) {
		t.Fatalf("callback: %d %s", code, body)
	}
	me := br.must(200, "GET", "/v1/auth/me", nil)
	pr := me["principal"].(map[string]any)
	if pr["name"] != "alice" || pr["display_name"] != "Alice A" || len(pr["groups"].([]any)) != 2 {
		t.Fatalf("me: %v", me)
	}
	br.csrf = me["csrf"].(string)
	// The group binding gives editor on dev, nothing on prod.
	br.must(201, "PUT", "/v1/envs/dev/configs/x.env", map[string]any{"content": "A=1\n"})
	br.must(403, "PUT", "/v1/envs/prod/configs/x.env", map[string]any{"content": "A=1\n", "reason": "x"})

	// Signing in again finds the same user; group bindings follow the provider.
	alice["groups"] = []string{"staff"}
	br2, code, _ := idp.signIn(c.base, alice, nil)
	if code != 200 {
		t.Fatalf("second sign-in: %d", code)
	}
	me2 := br2.must(200, "GET", "/v1/auth/me", nil)
	if me2["principal"].(map[string]any)["id"] != pr["id"] {
		t.Fatal("second sign-in created another user")
	}
	br2.csrf = me2["csrf"].(string)
	br2.must(404, "PUT", "/v1/envs/dev/configs/x.env", map[string]any{"content": "A=2\n"}) // no access left: the project looks missing

	// A local user named alice is never taken over: another subject with the
	// same username gets its own account.
	_, code, _ = idp.signIn(c.base, map[string]any{"sub": "u-2", "email": "eve@example.com", "email_verified": true, "preferred_username": "alice"}, nil)
	if code != 200 {
		t.Fatalf("second subject: %d", code)
	}
	_, _, b := c.do("GET", "/v1/principals", nil, nil)
	if strings.Count(string(b), `"name":"alice`) != 2 {
		t.Fatalf("expected two separate alice accounts: %s", b)
	}

	// Refusals: wrong domain, unverified e-mail, tampered state, bad nonce.
	for name, tc := range map[string]struct {
		claims map[string]any
		tamper func(url.Values)
		want   int
	}{
		"domain":     {map[string]any{"sub": "u-3", "email": "mallory@evil.test", "email_verified": true}, nil, 403},
		"unverified": {map[string]any{"sub": "u-4", "email": "bob@example.com", "email_verified": false}, nil, 403},
		"state":      {alice, func(q url.Values) { q.Set("state", "forged") }, 400},
		"nonce":      {map[string]any{"sub": "u-1", "email": "alice@example.com", "nonce": "replayed"}, nil, 401},
		"code":       {alice, func(q url.Values) { q.Set("code", "stolen") }, 401},
	} {
		br, code, body := idp.signIn(c.base, tc.claims, tc.tamper)
		if code != tc.want {
			t.Errorf("%s: got %d want %d: %s", name, code, tc.want, body)
		}
		if code, _, _ := br.do("GET", "/v1/auth/me", nil, nil); code != 401 {
			t.Errorf("%s: a session was created", name)
		}
	}

	// allowed_groups.
	env.cfg.Auth.OIDC.AllowedDomains, env.cfg.Auth.OIDC.AllowedGroups = nil, []string{"ceci-users"}
	if _, code, _ := idp.signIn(c.base, alice, nil); code != 403 {
		t.Errorf("not in an allowed group: %d", code)
	}
	alice["groups"] = []string{"ceci-users"}
	if _, code, _ := idp.signIn(c.base, alice, nil); code != 200 {
		t.Errorf("in an allowed group: %d", code)
	}

	// local_login: false keeps password sign-in for owners only.
	off := false
	env.cfg.Auth.LocalLogin = &off
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": "carl", "password": "another-long-password",
		"bindings": []map[string]string{{"role": "viewer", "scope": "*"}}})
	anon := &client{t: t, base: c.base, hc: &http.Client{}}
	anon.must(403, "POST", "/v1/auth/login", map[string]string{"username": "carl", "password": "another-long-password"})
	anon.must(200, "POST", "/v1/auth/login", map[string]string{"username": "admin", "password": "correct-horse-battery"})

	au := c.must(200, "GET", "/v1/audit?action=auth.login&outcome=deny", nil)
	if len(au["items"].([]any)) < 5 {
		t.Errorf("refused sign-ins are not all audited: %d", len(au["items"].([]any)))
	}
}
