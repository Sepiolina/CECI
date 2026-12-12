package verify

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func sign(t *testing.T, priv ed25519.PrivateKey, kid, typ string, c Claims) string {
	t.Helper()
	b, _ := json.Marshal(c)
	opts := &jose.SignerOptions{}
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: jose.JSONWebKey{Key: priv, KeyID: kid}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	jws, _ := s.Sign(b)
	out, _ := jws.CompactSerialize()
	return out
}

func TestVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	set := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, KeyID: "k1", Algorithm: "EdDSA", Use: "sig"}}}
	now := time.Unix(1_800_000_000, 0)
	c := Claims{Issuer: "https://ceci.test", Subject: "ceci://svc/a", Audience: "gigi", IssuedAt: now.Unix(),
		NotBefore: now.Unix() - 30, Expiry: now.Unix() + 600, Version: 1}
	v := &Verifier{Issuer: "https://ceci.test", Audience: "gigi", Now: func() time.Time { return now }}

	if _, err := v.Verify(sign(t, priv, "k1", Type, c), set, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(sign(t, priv, "k2", Type, c), set, nil); !errors.Is(err, ErrSignature) {
		t.Fatalf("unknown kid: %v", err)
	}
	if _, err := v.Verify(sign(t, priv, "k1", "JWT", c), set, nil); !errors.Is(err, ErrMalformed) {
		t.Fatalf("typ JWT: %v", err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := v.Verify(sign(t, other, "k1", Type, c), set, nil); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key: %v", err)
	}
	bad := c
	bad.Version = 2
	if _, err := v.Verify(sign(t, priv, "k1", Type, bad), set, nil); !errors.Is(err, ErrClaims) {
		t.Fatalf("ver 2: %v", err)
	}
	bad = c
	bad.Subject = "svc/a"
	if _, err := v.Verify(sign(t, priv, "k1", Type, bad), set, nil); !errors.Is(err, ErrClaims) {
		t.Fatalf("subject: %v", err)
	}
	bad = c
	bad.NotBefore = now.Unix() + 120
	if _, err := v.Verify(sign(t, priv, "k1", Type, bad), set, nil); !errors.Is(err, ErrClaims) {
		t.Fatalf("not yet valid: %v", err)
	}
	strict := *v
	strict.RequireCnf = true
	if _, err := strict.Verify(sign(t, priv, "k1", Type, c), set, nil); !errors.Is(err, ErrClaims) {
		t.Fatalf("RequireCnf: %v", err)
	}
	if _, err := (&Verifier{}).Verify("x", set, nil); err == nil {
		t.Fatal("a verifier without issuer and audience must refuse")
	}
}

func TestFetchJWKS(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	body := ""
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
	defer ts.Close()
	b, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, KeyID: "k1", Algorithm: "EdDSA"}}})
	body = string(b)
	set, err := FetchJWKS(context.Background(), nil, ts.URL)
	if err != nil || len(set.Keys) != 1 {
		t.Fatalf("fetch: %v", err)
	}
	b, _ = json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: priv, KeyID: "k1", Algorithm: "EdDSA"}}})
	body = string(b)
	if _, err := FetchJWKS(context.Background(), nil, ts.URL); err == nil {
		t.Fatal("a key set with a private key must be refused")
	}
	body = `{"keys":[],"pad":"` + strings.Repeat("x", MaxJWKSSize) + `"}`
	if _, err := FetchJWKS(context.Background(), nil, ts.URL); err == nil {
		t.Fatal("oversized key set accepted")
	}
}
