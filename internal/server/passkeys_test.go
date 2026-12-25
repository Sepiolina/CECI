package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"ceci/internal/auth"
)

const testOrigin = "https://ceci.internal:8080"

var b64 = base64.RawURLEncoding

// softKey is a software authenticator holding one ES256 passkey.
type softKey struct {
	key    *ecdsa.PrivateKey
	id     []byte
	handle []byte
	flags  byte // user present, user verified, backup eligible, backed up
	count  uint32
	origin string // where the browser is
	rpID   string // what the browser hashes
}

func newSoftKey(t *testing.T, origin string) *softKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	rand.Read(id)
	u, _ := url.Parse(origin)
	return &softKey{key: k, id: id, flags: 0x01 | 0x04 | 0x08 | 0x10, origin: origin, rpID: u.Hostname()}
}

func (k *softKey) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": k.origin, "crossOrigin": false})
	return b
}

func (k *softKey) authData(flags byte) []byte {
	h := sha256.Sum256([]byte(k.rpID))
	return binary.BigEndian.AppendUint32(append(h[:], flags), k.count)
}

// create answers navigator.credentials.create.
func (k *softKey) create(t *testing.T, opts map[string]any) map[string]any {
	t.Helper()
	o := opts["publicKey"].(map[string]any)
	var err error
	if k.handle, err = b64.DecodeString(o["user"].(map[string]any)["id"].(string)); err != nil {
		t.Fatal(err)
	}
	pub, err := k.key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	// COSE key {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: X, -3: Y}
	cose := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, pub[1:33]...)
	cose = append(append(cose, 0x22, 0x58, 0x20), pub[33:]...)
	ad := append(k.authData(k.flags|0x40), make([]byte, 16)...) // attested data; AAGUID zeros
	ad = append(binary.BigEndian.AppendUint16(ad, uint16(len(k.id))), k.id...)
	ad = append(ad, cose...)
	// {"fmt": "none", "attStmt": {}, "authData": bytes}
	att := append([]byte{0xa3, 0x63}, "fmt"...)
	att = append(append(att, 0x64), "none"...)
	att = append(append(att, 0x67), "attStmt"...)
	att = append(append(att, 0xa0, 0x68), "authData"...)
	att = append(binary.BigEndian.AppendUint16(append(att, 0x59), uint16(len(ad))), ad...)
	return map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(k.clientData("webauthn.create", o["challenge"].(string))),
			"attestationObject": b64.EncodeToString(att), "transports": []string{"internal"}}}
}

// get answers navigator.credentials.get.
func (k *softKey) get(t *testing.T, opts map[string]any) map[string]any {
	t.Helper()
	cd := k.clientData("webauthn.get", opts["publicKey"].(map[string]any)["challenge"].(string))
	ad := k.authData(k.flags)
	cdh := sha256.Sum256(cd)
	sum := sha256.Sum256(append(bytes.Clone(ad), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(k.handle)}}
}

func addPasskeyFor(t *testing.T, c *client, k *softKey, name, pw, totp string) map[string]any {
	t.Helper()
	o := c.must(200, "POST", "/v1/auth/passkeys/start", map[string]string{"name": name, "password": pw, "totp": totp, "origin": k.origin})
	return c.must(201, "POST", "/v1/auth/passkeys/finish", k.create(t, o))
}

// passkeyLogin signs in with k in a new browser that says it is at origin.
func passkeyLogin(t *testing.T, base, origin string, k *softKey) (int, map[string]any, *client) {
	t.Helper()
	c := anonClient(t, base)
	o := c.must(200, "POST", "/v1/auth/passkey/login/start", map[string]string{"origin": origin})
	code, _, b := c.do("POST", "/v1/auth/passkey/login/finish", k.get(t, o), nil)
	m := decodeMap(b)
	if code == 200 {
		c.csrf = m["csrf"].(string)
	}
	return code, m, c
}

func listPasskeys(t *testing.T, c *client) []map[string]any {
	t.Helper()
	code, _, b := c.do("GET", "/v1/auth/passkeys", nil, nil)
	if code != 200 {
		t.Fatalf("list passkeys: %d %s", code, b)
	}
	var out []map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func newUser(t *testing.T, admin *client, name, role string) *client {
	t.Helper()
	admin.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": name, "password": name + "-long-password",
		"bindings": []map[string]string{{"role": role, "scope": "*"}}})
	return loginAs(t, admin.base, name, name+"-long-password")
}

func TestPasskeySignIn(t *testing.T) {
	admin, _, _ := setupFull(t)
	cara := newUser(t, admin, "cara", "editor")
	if m := admin.must(200, "GET", "/v1/auth/methods", nil); m["passkeys"] != false {
		t.Fatalf("methods without passkeys: %v", m)
	}

	// Several passkeys for one user, each signs in as them.
	phone, bitwarden := newSoftKey(t, testOrigin), newSoftKey(t, testOrigin)
	if k := addPasskeyFor(t, cara, phone, " phone ", "cara-long-password", ""); k["name"] != "phone" || k["synced"] != true || k["origin"] != testOrigin {
		t.Fatalf("added: %v", k)
	}
	addPasskeyFor(t, cara, bitwarden, "Bitwarden", "cara-long-password", "")
	if !bytes.Equal(phone.handle, bitwarden.handle) || len(phone.handle) != 64 {
		t.Fatal("a user's passkeys must share one 64-byte user handle")
	}
	if m := admin.must(200, "GET", "/v1/auth/methods", nil); m["passkeys"] != true {
		t.Fatalf("methods: %v", m)
	}
	for _, k := range []*softKey{phone, bitwarden, phone} {
		code, me, c := passkeyLogin(t, admin.base, testOrigin, k)
		if code != 200 || me["principal"].(map[string]any)["name"] != "cara" {
			t.Fatalf("passkey sign-in: %d %v", code, me)
		}
		c.must(200, "GET", "/v1/envs", nil)
		if code, _, _ := c.do("GET", "/v1/audit", nil, nil); code != 403 {
			t.Fatalf("a passkey session has more access than its user: %d", code)
		}
	}

	// Adding the same one again is refused, for its owner and for others.
	o := cara.must(200, "POST", "/v1/auth/passkeys/start", map[string]string{"name": "x", "password": "cara-long-password", "origin": testOrigin})
	if ex := o["publicKey"].(map[string]any)["excludeCredentials"].([]any); len(ex) != 2 {
		t.Fatalf("excludeCredentials: %v", ex)
	}
	cara.must(409, "POST", "/v1/auth/passkeys/finish", phone.create(t, o))
	caraHandle := phone.handle
	o = admin.must(200, "POST", "/v1/auth/passkeys/start", map[string]string{"name": "x", "password": "correct-horse-battery", "origin": testOrigin})
	admin.must(409, "POST", "/v1/auth/passkeys/finish", phone.create(t, o))
	// A passkey cannot name another user than its owner.
	if code, _, _ := passkeyLogin(t, admin.base, testOrigin, phone); code != 401 {
		t.Fatalf("cara's passkey with the admin's handle: %d", code)
	}
	phone.handle = caraHandle

	// Rename and remove; nobody else can.
	list := listPasskeys(t, cara)
	if len(list) != 2 || list[0]["last_used_at"] == nil {
		t.Fatalf("list: %v", list)
	}
	path := "/v1/auth/passkeys/" + jsonNum(list[0]["id"])
	admin.must(404, "PATCH", path, map[string]string{"name": "stolen"})
	admin.must(404, "DELETE", path, nil)
	cara.must(400, "PATCH", path, map[string]string{"name": "  "})
	cara.must(204, "PATCH", path, map[string]string{"name": "old phone"})
	if l := listPasskeys(t, cara); l[0]["name"] != "old phone" {
		t.Fatalf("renamed: %v", l)
	}
	cara.must(204, "DELETE", path, nil)
	if code, _, _ := passkeyLogin(t, admin.base, testOrigin, phone); code != 401 {
		t.Fatalf("removed passkey signed in: %d", code)
	}
	if code, _, _ := passkeyLogin(t, admin.base, testOrigin, bitwarden); code != 200 {
		t.Fatalf("the other passkey stopped working: %d", code)
	}

	// Disabled users cannot use theirs.
	admin.must(204, "PATCH", "/v1/principals/"+findPrincipal(t, admin, "cara"), map[string]any{"disabled": true})
	if code, _, _ := passkeyLogin(t, admin.base, testOrigin, bitwarden); code != 401 {
		t.Fatalf("disabled user signed in: %d", code)
	}

	au := admin.must(200, "GET", "/v1/audit?action=auth.passkey", nil)
	if n := len(au["items"].([]any)); n != 4 { // 2 added, 1 renamed, 1 removed
		t.Fatalf("passkey events: %d", n)
	}
}

// What an attacker, or a broken browser, could send instead.
func TestPasskeyRefusals(t *testing.T) {
	admin, _, env := setupFull(t)
	cara := newUser(t, admin, "cara", "editor")
	good := newSoftKey(t, testOrigin)
	good.count = 5
	addPasskeyFor(t, cara, good, "key", "cara-long-password", "")
	// Failed sign-ins count towards the limit for this address: start afresh.
	fresh := func() { env.srv.auth = auth.NewService(env.srv.st, time.Hour) }
	variant := func(change func(k *softKey)) *softKey { k := *good; k.count = 9; change(&k); return &k }

	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, c := range map[string]struct {
		origin string
		key    *softKey
	}{
		"another private key":       {testOrigin, variant(func(k *softKey) { k.key = other })},
		"no user verification":      {testOrigin, variant(func(k *softKey) { k.flags &^= 0x04 })},
		"collected at another port": {testOrigin, variant(func(k *softKey) { k.origin = "https://ceci.internal:9999" })},
		// The same, by a service that also starts the sign-in for its own address.
		"another port, start too": {"https://ceci.internal:9999", variant(func(k *softKey) { k.origin = "https://ceci.internal:9999" })},
		"another host":            {"https://evil.example", variant(func(k *softKey) { k.origin, k.rpID = "https://evil.example", "evil.example" })},
		"counter went backwards":  {testOrigin, variant(func(k *softKey) { k.count = 4 })},
		"unknown passkey":         {testOrigin, variant(func(k *softKey) { k.id = []byte("nobody-has-this-id") })},
	} {
		fresh()
		if code, m, _ := passkeyLogin(t, admin.base, c.origin, c.key); code != 401 {
			t.Errorf("%s: %d %v", name, code, m)
		}
	}
	fresh()

	// An answer works once, and only in the browser that asked.
	c := anonClient(t, admin.base)
	o := c.must(200, "POST", "/v1/auth/passkey/login/start", map[string]string{"origin": testOrigin})
	good.count = 6
	ans := good.get(t, o)
	anonClient(t, admin.base).must(400, "POST", "/v1/auth/passkey/login/finish", ans)
	c.must(200, "POST", "/v1/auth/passkey/login/finish", ans)
	c2 := anonClient(t, admin.base)
	c2.must(200, "POST", "/v1/auth/passkey/login/start", map[string]string{"origin": testOrigin})
	c2.must(401, "POST", "/v1/auth/passkey/login/finish", ans) // an old answer to a new question

	// Addresses where browsers have no passkeys.
	for _, origin := range []string{"", "https://192.168.1.20:8080", "http://127.0.0.1:8080", "https://[::1]:8080", "http://ceci.internal:8080",
		"https://ceci.internal/", "https://CECI.internal", "https://a@ceci.internal", "ceci.internal", "javascript://x"} {
		anonClient(t, admin.base).must(400, "POST", "/v1/auth/passkey/login/start", map[string]string{"origin": origin})
	}
	for _, origin := range []string{"http://localhost:8080", "https://ceci.example.com"} {
		anonClient(t, admin.base).must(200, "POST", "/v1/auth/passkey/login/start", map[string]string{"origin": origin})
	}

	// Adding: needs the password, the same session, and user verification.
	start := func(c *client, pw string) (int, map[string]any) {
		code, _, b := c.do("POST", "/v1/auth/passkeys/start", map[string]string{"name": "k", "password": pw, "origin": testOrigin}, nil)
		return code, decodeMap(b)
	}
	if code, _ := start(cara, "wrong"); code != 403 {
		t.Fatalf("added without the password: %d", code)
	}
	if code, _ := start(anonClient(t, admin.base), "cara-long-password"); code != 401 {
		t.Fatalf("added without signing in: %d", code)
	}
	_, o = start(cara, "cara-long-password")
	noUV := newSoftKey(t, testOrigin)
	noUV.flags &^= 0x04
	cara.must(400, "POST", "/v1/auth/passkeys/finish", noUV.create(t, o))
	cara.must(400, "POST", "/v1/auth/passkeys/finish", newSoftKey(t, testOrigin).create(t, o)) // the flow is used up
	_, o = start(cara, "cara-long-password")
	again := loginAs(t, admin.base, "cara", "cara-long-password")
	cookies := cara.hc.Jar.Cookies(mustURL(t, admin.base+"/v1/auth/passkeys/finish"))
	for _, ck := range cookies {
		if ck.Name == passkeyCookie {
			again.hc.Jar.SetCookies(mustURL(t, admin.base), []*http.Cookie{{Name: ck.Name, Value: ck.Value, Path: "/v1/auth"}})
		}
	}
	again.must(400, "POST", "/v1/auth/passkeys/finish", newSoftKey(t, testOrigin).create(t, o))
	// A flow for adding cannot sign in.
	_, o = start(cara, "cara-long-password")
	cara.must(400, "POST", "/v1/auth/passkey/login/finish", good.get(t, o))
	// API tokens cannot manage passkeys.
	tok := cara.must(201, "POST", "/v1/tokens", map[string]any{"name": "t"})["token"].(string)
	api := anonClient(t, admin.base)
	api.token = tok
	api.must(400, "GET", "/v1/auth/passkeys", nil)
	if code, _ := start(api, "cara-long-password"); code != 400 {
		t.Fatalf("a token added a passkey: %d", code)
	}

	// Ten failures from one address block it for a while.
	fresh()
	bad := variant(func(k *softKey) { k.key = other })
	for range 10 {
		passkeyLogin(t, admin.base, testOrigin, bad)
	}
	if code, _, _ := passkeyLogin(t, admin.base, testOrigin, variant(func(*softKey) {})); code != 429 {
		t.Fatalf("after 10 failures: %d", code)
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestPasskeyAndTwoFactor(t *testing.T) {
	admin, _, env := setupFull(t)
	secret, now, recovery := enableTOTPFor(t, admin, "dana", "dana-long-password")
	dana := loginAs2(t, admin.base, "dana", "dana-long-password", codeFor(t, secret, now+1))

	// A passkey replaces password and code, so adding one needs both.
	body := map[string]string{"name": "k", "password": "dana-long-password", "origin": testOrigin}
	dana.must(403, "POST", "/v1/auth/passkeys/start", body)
	body["totp"] = "000000"
	dana.must(403, "POST", "/v1/auth/passkeys/start", body)
	k := newSoftKey(t, testOrigin)
	addPasskeyFor(t, dana, k, "k", "dana-long-password", recovery[0].(string))

	// It then signs in without a code, also when codes are required.
	env.cfg.Auth.TOTP = "required"
	code, me, c := passkeyLogin(t, admin.base, testOrigin, k)
	if code != 200 || me["principal"].(map[string]any)["setup_only"] == true {
		t.Fatalf("passkey with two-factor on: %d %v", code, me)
	}
	c.must(200, "GET", "/v1/envs", nil)
	// A session that must first set up two-factor sign-in cannot add one instead.
	lim := newUser(t, admin, "finn", "editor")
	lim.must(403, "POST", "/v1/auth/passkeys/start", map[string]string{"name": "k", "password": "finn-long-password", "origin": testOrigin})
}

// With password sign-in off, passkeys are off too, except for owners.
func TestPasskeyLocalLoginOff(t *testing.T) {
	admin, _, env := setupFull(t)
	cara := newUser(t, admin, "cara", "admin")
	ck, ak := newSoftKey(t, testOrigin), newSoftKey(t, testOrigin)
	addPasskeyFor(t, cara, ck, "k", "cara-long-password", "")
	addPasskeyFor(t, admin, ak, "k", "correct-horse-battery", "")
	off := false
	env.cfg.Auth.LocalLogin = &off
	if code, _, _ := passkeyLogin(t, admin.base, testOrigin, ck); code != 403 {
		t.Fatalf("non-owner: %d", code)
	}
	if code, _, _ := passkeyLogin(t, admin.base, testOrigin, ak); code != 200 {
		t.Fatalf("owner: %d", code)
	}
}

func TestPasskeyLimit(t *testing.T) {
	admin, a, _ := setupFull(t)
	for i := range maxPasskeys {
		if _, err := a.Store.W.Exec(`INSERT INTO passkeys(principal_id, name, origin, cred_id, public_key, aaguid, flags, created_at)
			VALUES((SELECT id FROM principals WHERE name = 'admin'), 'k', ?, ?, x'', x'', 0, 0)`, testOrigin, "id"+strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	admin.must(400, "POST", "/v1/auth/passkeys/start", map[string]string{"name": "k", "password": "correct-horse-battery", "origin": testOrigin})
}
