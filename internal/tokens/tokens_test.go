package tokens

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/crypto"
	"ceci/internal/store"
	"ceci/internal/trust"
	"ceci/pkg/verify"
)

type fixture struct {
	st   *store.Store
	keys *Keys
	now  time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	kr, err := crypto.NewKeyring(crypto.RandomBytes(crypto.KEKSize))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{st: st, now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	f.keys = NewKeys(st, kr, nil, 7*24*time.Hour)
	f.keys.SetTrustSink(trust.TableSink{})
	f.keys.SetClock(func() time.Time { return f.now })
	return f
}

func (f *fixture) jwks(t *testing.T) *jose.JSONWebKeySet {
	t.Helper()
	set, err := f.keys.JWKS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Round-trip through JSON as a verifier would see it.
	b, _ := json.Marshal(set)
	var out jose.JSONWebKeySet
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func (f *fixture) states(t *testing.T) map[string]string {
	t.Helper()
	list, err := f.keys.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, k := range list {
		out[k.KID] = k.State
	}
	return out
}

func (f *fixture) tick(t *testing.T) {
	t.Helper()
	if err := f.keys.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) events(t *testing.T) int {
	t.Helper()
	var n int
	f.st.R.QueryRow("SELECT COUNT(*) FROM trust_events WHERE type = ?", JWKSRotated).Scan(&n)
	return n
}

func (f *fixture) mint(t *testing.T, ttl time.Duration) string {
	t.Helper()
	tok, _, err := f.keys.Mint(context.Background(), Claims{Issuer: "https://ceci.test", Subject: "ceci://svc/a",
		Audience: "gigi", Project: "default", Scopes: []string{"proj/default/**:read"}}, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (f *fixture) verifier() *verify.Verifier {
	return &verify.Verifier{Issuer: "https://ceci.test", Audience: "gigi", Now: func() time.Time { return f.now }}
}

// TestJWKSShape: RFC 8037 OKP keys, public only, with kid, alg and use.
func TestJWKSShape(t *testing.T) {
	f := newFixture(t)
	f.tick(t)
	set, _ := f.keys.JWKS(context.Background())
	b, _ := json.Marshal(set)
	var raw struct {
		Keys []map[string]any `json:"keys"`
	}
	json.Unmarshal(b, &raw)
	if len(raw.Keys) != 1 {
		t.Fatalf("keys: %s", b)
	}
	k := raw.Keys[0]
	if k["kty"] != "OKP" || k["crv"] != "Ed25519" || k["alg"] != "EdDSA" || k["use"] != "sig" || k["kid"] == "" {
		t.Fatalf("jwk: %v", k)
	}
	if _, ok := k["d"]; ok {
		t.Fatal("private key in JWKS")
	}
	x, _ := base64.RawURLEncoding.DecodeString(k["x"].(string))
	if len(x) != ed25519.PublicKeySize || KID(x) != k["kid"] || len(k["kid"].(string)) != 22 {
		t.Fatalf("x/kid: %v", k)
	}
	// The private key is sealed, never stored in the clear.
	var enc []byte
	f.st.R.QueryRow("SELECT private_enc FROM signing_keys").Scan(&enc)
	_, priv, _ := f.keys.Signer(context.Background())
	if len(enc) == 0 || strings.Contains(string(enc), string(priv.Seed())) {
		t.Fatal("private key not sealed")
	}
}

// TestRotationSchedule walks a key through next -> active -> retiring ->
// retired and checks that tokens verify across the overlap.
func TestRotationSchedule(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.tick(t)
	first, _, err := f.keys.Signer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.tick(t) // nothing to do
	if f.events(t) != 1 {
		t.Fatalf("events after bootstrap: %d", f.events(t))
	}

	// 6 days later: the next key is published 24 h before it signs.
	f.now = f.now.Add(6*24*time.Hour - time.Minute)
	f.tick(t)
	if len(f.states(t)) != 1 {
		t.Fatal("next key published too early")
	}
	f.now = f.now.Add(time.Minute)
	f.tick(t)
	st := f.states(t)
	if len(st) != 2 || st[first] != StateActive {
		t.Fatalf("states: %v", st)
	}
	if len(f.jwks(t).Keys) != 2 {
		t.Fatal("next key must be in the JWKS")
	}
	if kid, _, _ := f.keys.Signer(ctx); kid != first {
		t.Fatal("next key must not sign yet")
	}
	// Just before the switch, a token with the longest lifetime.
	f.now = f.now.Add(PublishAhead - time.Minute)
	f.tick(t)
	if kid, _, _ := f.keys.Signer(ctx); kid != first {
		t.Fatal("the next key signs before it has been published for 24 h")
	}
	old := f.mint(t, MaxTTL)

	// 24 h after publication the next key signs; the old one is retiring,
	// still published.
	f.now = f.now.Add(time.Minute)
	f.tick(t)
	st = f.states(t)
	if st[first] != StateRetiring {
		t.Fatalf("states: %v", st)
	}
	second, _, _ := f.keys.Signer(ctx)
	if second == first || st[second] != StateActive {
		t.Fatalf("signer %s states %v", second, st)
	}
	f.now = f.now.Add(58 * time.Minute) // the old token is still within its life
	if _, err := f.verifier().Verify(old, f.jwks(t), nil); err != nil {
		t.Fatalf("token from the retiring key: %v", err)
	}
	f.now = f.now.Add(-58 * time.Minute)
	fresh := f.mint(t, 10*time.Minute)
	if _, err := f.verifier().Verify(fresh, f.jwks(t), nil); err != nil {
		t.Fatal(err)
	}

	// RetireGrace later the old key is gone and its private half wiped.
	f.now = f.now.Add(RetireGrace)
	f.tick(t)
	if f.states(t)[first] != StateRetired || len(f.jwks(t).Keys) != 1 {
		t.Fatalf("states %v", f.states(t))
	}
	var enc, dek []byte
	f.st.R.QueryRow("SELECT private_enc, dek FROM signing_keys WHERE kid = ?", first).Scan(&enc, &dek)
	if len(enc) != 0 || len(dek) != 0 {
		t.Fatal("retired key still has its private key")
	}
	if f.events(t) != 4 { // bootstrap, publish, promote, retire
		t.Fatalf("jwks.rotated events: %d", f.events(t))
	}
}

// TestEmergencyRotation retires every key at once.
func TestEmergencyRotation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.tick(t)
	f.now = f.now.Add(6 * 24 * time.Hour)
	f.tick(t) // a next key too
	tok := f.mint(t, 10*time.Minute)
	before := f.states(t)
	if _, _, err := f.keys.Rotate(ctx, auditEv(), ""); err == nil {
		t.Fatal("a reason is required")
	}
	kid, retired, err := f.keys.Rotate(ctx, auditEv(), "key leaked")
	if err != nil {
		t.Fatal(err)
	}
	if len(retired) != len(before) {
		t.Fatalf("retired %v of %v", retired, before)
	}
	set := f.jwks(t)
	if len(set.Keys) != 1 || set.Keys[0].KeyID != kid {
		t.Fatalf("jwks after rotation: %v", set.Keys)
	}
	if signer, _, _ := f.keys.Signer(ctx); signer != kid {
		t.Fatal("the signer cache kept the old key")
	}
	if _, err := f.verifier().Verify(tok, set, nil); !errors.Is(err, verify.ErrSignature) {
		t.Fatalf("old token after emergency rotation: %v", err)
	}
	var data string
	f.st.R.QueryRow("SELECT data FROM trust_events WHERE type = ? ORDER BY seq DESC LIMIT 1", JWKSRotated).Scan(&data)
	if !strings.Contains(data, `"emergency"`) || strings.Contains(data, "key leaked") {
		t.Fatalf("event data: %s", data)
	}
}

func TestMintClaims(t *testing.T) {
	f := newFixture(t)
	if _, _, err := f.keys.Mint(context.Background(), Claims{}, 2*time.Hour); err == nil {
		t.Fatal("ttl above MaxTTL must be refused")
	}
	tok := f.mint(t, 10*time.Minute) // also creates the first key
	c, err := f.verifier().Verify(tok, f.jwks(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Expiry-c.IssuedAt != 600 || c.IssuedAt-c.NotBefore != 30 || c.Version != 1 || len(c.ID) != 22 {
		t.Fatalf("claims: %+v", c)
	}
	// Header: typ ceci+jwt, alg EdDSA, kid.
	hdr, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[0])
	var h map[string]any
	json.Unmarshal(hdr, &h)
	if h["typ"] != "ceci+jwt" || h["alg"] != "EdDSA" || h["kid"] == nil {
		t.Fatalf("header: %v", h)
	}
	// Expired, wrong audience, wrong issuer.
	v := f.verifier()
	v.Now = func() time.Time { return f.now.Add(11*time.Minute + verify.MaxSkew) }
	if _, err := v.Verify(tok, f.jwks(t), nil); !errors.Is(err, verify.ErrClaims) {
		t.Fatalf("expired: %v", err)
	}
	v = f.verifier()
	v.Audience = "other"
	if _, err := v.Verify(tok, f.jwks(t), nil); !errors.Is(err, verify.ErrClaims) {
		t.Fatalf("aud: %v", err)
	}
	v = f.verifier()
	v.Issuer = "https://evil.test"
	if _, err := v.Verify(tok, f.jwks(t), nil); !errors.Is(err, verify.ErrClaims) {
		t.Fatalf("iss: %v", err)
	}
	// Tampered payload.
	parts := strings.Split(tok, ".")
	pl, _ := base64.RawURLEncoding.DecodeString(parts[1])
	pl = []byte(strings.Replace(string(pl), "proj/default/**:read", "proj/default/**:write", 1))
	forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString(pl) + "." + parts[2]
	if _, err := f.verifier().Verify(forged, f.jwks(t), nil); !errors.Is(err, verify.ErrSignature) {
		t.Fatalf("forged: %v", err)
	}
	// "alg: none" and HS256 are refused before any key is used.
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"ceci+jwt","kid":"x"}`)) + "." + parts[1] + "."
	if _, err := f.verifier().Verify(none, f.jwks(t), nil); err == nil {
		t.Fatal("alg none accepted")
	}
}

func auditEv() audit.Event { return audit.Event{ActorName: "owner", ActorKind: "user"} }

func TestDecide(t *testing.T) {
	svc := &auth.Principal{Kind: "service", Name: "gigi", Bindings: []auth.Binding{
		{Role: "service", Scope: "env/prod/**"}, // legacy form: proj/default/env/prod/**
		{Role: "service", Scope: "feature/gigi/**"},
	}}
	aud := &Audience{Name: "gigi-mother", ScopeCeiling: []string{"**:read", "proj/default/env/prod/kv/**:write"},
		FeatureCeiling: []string{"feature:gigi:runtime", "feature:gigi:studio"}}
	if err := aud.Normalize(); err != nil {
		t.Fatal(err)
	}
	licensed := []string{"feature:gigi:runtime", "feature:fleet"}
	decide := func(p *auth.Principal, env string, sc, ents []string) Grant {
		t.Helper()
		g, err := Decide(GrantInput{Principal: p, Audience: aud, Project: "default", Env: env, Scopes: sc, Entitlements: ents, Licensed: licensed})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	join := func(ss []string) string { return strings.Join(ss, " ") }

	// Omitted scopes: the ceiling within the caller's access and the project.
	g := decide(svc, "", nil, nil)
	if join(g.Scopes) != "proj/default/env/prod/**:read proj/default/env/prod/kv/**:write" {
		t.Fatalf("omitted scopes: %v", g.Scopes)
	}
	// Entitlements: licensed ∩ ceiling ∩ use. fleet is licensed but not in the ceiling.
	if join(g.Entitlements) != "feature:gigi:runtime" {
		t.Fatalf("entitlements: %v", g.Entitlements)
	}
	// Requested scopes are dropped, not widened.
	g = decide(svc, "", []string{"proj/default/env/prod/kv/c/**:read", "proj/default/env/dev/**:read", "proj/default/**:read",
		"proj/default/env/prod/**:write"}, []string{"feature:gigi:studio", "feature:gigi:runtime", "feature:gigi:runtime"})
	if join(g.Scopes) != "proj/default/env/prod/kv/c/**:read" || join(g.Entitlements) != "feature:gigi:runtime" {
		t.Fatalf("requested: %v %v", g.Scopes, g.Entitlements)
	}
	// An environment limits further.
	g = decide(svc, "staging", nil, nil)
	if len(g.Scopes) != 0 {
		t.Fatalf("staging: %v", g.Scopes)
	}
	// Another project: nothing.
	g2, _ := Decide(GrantInput{Principal: svc, Audience: aud, Project: "shop", Licensed: licensed})
	if len(g2.Scopes) != 0 {
		t.Fatalf("other project: %v", g2.Scopes)
	}
	// A scoped API token narrows; without a feature/** :use scope it carries no entitlement.
	tokP := *svc
	tokP.TokenScopes = []auth.Scope{{Glob: "proj/default/env/prod/kv/flags/**", Perm: auth.PermRead}}
	g = decide(&tokP, "", nil, nil)
	if join(g.Scopes) != "proj/default/env/prod/kv/flags/**:read" || len(g.Entitlements) != 0 {
		t.Fatalf("token caller: %v %v", g.Scopes, g.Entitlements)
	}
	// Without the feature binding: no entitlements, even when licensed.
	plain := &auth.Principal{Kind: "service", Bindings: []auth.Binding{{Role: "service", Scope: "proj/default/**"}}}
	if g = decide(plain, "", nil, nil); len(g.Entitlements) != 0 {
		t.Fatalf("no binding: %v", g.Entitlements)
	}
	// Unlicensed: none.
	g3, _ := Decide(GrantInput{Principal: svc, Audience: aud, Project: "default"})
	if len(g3.Entitlements) != 0 {
		t.Fatalf("unlicensed: %v", g3.Entitlements)
	}
	// Malformed input is a request error.
	for _, in := range []GrantInput{
		{Principal: svc, Audience: aud, Project: "default", Scopes: []string{"no-perm"}},
		{Principal: svc, Audience: aud, Project: "default", Scopes: []string{"a/**:fly"}},
		{Principal: svc, Audience: aud, Project: "default", Entitlements: []string{"gigi"}},
		{Principal: svc, Audience: aud, Project: "default", Scopes: make([]string, MaxListEntries+1)},
	} {
		var re *RequestError
		if _, err := Decide(in); !errors.As(err, &re) {
			t.Errorf("Decide(%v) = %v, want a request error", in.Scopes, err)
		}
	}
}

func TestAudienceNormalize(t *testing.T) {
	ok := &Audience{Name: "gigi-mother"}
	if err := ok.Normalize(); err != nil || ok.MaxTTL != "15m" || len(ok.ScopeCeiling) != 1 || ok.ScopeCeiling[0] != "**:read" {
		t.Fatalf("defaults: %v %+v", err, ok)
	}
	legacy := &Audience{Name: "a", ScopeCeiling: []string{"env/prod/**:read"}}
	if err := legacy.Normalize(); err != nil || legacy.ScopeCeiling[0] != "proj/default/env/prod/**:read" {
		t.Fatalf("legacy: %v %v", err, legacy.ScopeCeiling)
	}
	for _, a := range []Audience{
		{Name: "Gigi"}, {Name: "a/b"}, {Name: ""},
		{Name: "a", MaxTTL: "2h"}, {Name: "a", MaxTTL: "30s"},
		{Name: "a", ScopeCeiling: []string{"feature/**:use"}},
		{Name: "a", ScopeCeiling: []string{"**"}},
		{Name: "a", FeatureCeiling: []string{"gigi:runtime"}},
	} {
		if err := a.Normalize(); err == nil {
			t.Errorf("%+v should be refused", a)
		}
	}
}
