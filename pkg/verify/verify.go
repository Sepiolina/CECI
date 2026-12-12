// Package verify checks JWTs that CECI mints at POST /v1/auth/token
// (RFC-005 section 6.4). Downstream services import it, fetch CECI's JWKS
// from /.well-known/jwks.json, and call Verifier.Verify for each request.
//
// It accepts only what CECI issues: one EdDSA (Ed25519) signature, header
// typ "ceci+jwt", a kid present in the key set, and claims version 1. When a
// token is bound to a client certificate (cnf), the TLS peer certificate
// must be the same one.
package verify

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// Type is the JWT header typ CECI sets.
const Type = "ceci+jwt"

// MaxSkew is the largest clock difference Verify tolerates.
const MaxSkew = 60 * time.Second

// Claims are the claims of a CECI token.
type Claims struct {
	Issuer       string   `json:"iss"`
	Subject      string   `json:"sub"` // ceci://svc/<service>
	Audience     string   `json:"aud"`
	IssuedAt     int64    `json:"iat"`
	NotBefore    int64    `json:"nbf"`
	Expiry       int64    `json:"exp"`
	ID           string   `json:"jti"`
	Version      int      `json:"ver"`
	Project      string   `json:"proj"`
	Env          string   `json:"env,omitempty"`
	Scopes       []string `json:"scopes"`       // glob:perm
	Entitlements []string `json:"entitlements"` // feature:...
	// License status when minted, informational: active, grace or expired.
	License       string `json:"lic,omitempty"`
	LicenseID     string `json:"lic_id,omitempty"`
	LicenseExpiry int64  `json:"lic_exp,omitempty"`
	Host          string `json:"host,omitempty"` // ceci://host/<id> for fleet hosts
	Confirmation  *Cnf   `json:"cnf,omitempty"`
	SessionID     string `json:"sid,omitempty"` // the caller's cert serial or API token id
}

// Cnf binds a token to a client certificate (RFC 8705).
type Cnf struct {
	X5tS256 string `json:"x5t#S256"`
}

// CertThumbprint is the x5t#S256 value of a certificate.
func CertThumbprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// Verifier holds what a token must say.
type Verifier struct {
	Issuer   string // CECI's public_url
	Audience string // this service's audience name
	// RequireCnf refuses tokens that are not bound to a client certificate.
	RequireCnf bool
	// Now returns the current time; nil means time.Now.
	Now func() time.Time
}

// Errors Verify wraps, for errors.Is.
var (
	ErrMalformed = errors.New("malformed token")
	ErrSignature = errors.New("bad signature or unknown key")
	ErrClaims    = errors.New("claims refused")
)

// Verify checks token against keys and returns its claims. peer is the TLS
// client certificate of the request carrying the token, or nil.
func (v *Verifier) Verify(token string, keys *jose.JSONWebKeySet, peer *x509.Certificate) (*Claims, error) {
	if v.Issuer == "" || v.Audience == "" {
		return nil, errors.New("verify: Issuer and Audience must be set")
	}
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if len(jws.Signatures) != 1 {
		return nil, fmt.Errorf("%w: want exactly one signature", ErrMalformed)
	}
	h := jws.Signatures[0].Protected
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != Type {
		return nil, fmt.Errorf("%w: typ %q is not %s", ErrMalformed, typ, Type)
	}
	if h.Algorithm != string(jose.EdDSA) || h.KeyID == "" {
		return nil, fmt.Errorf("%w: need alg EdDSA and a kid", ErrMalformed)
	}
	if keys == nil {
		return nil, fmt.Errorf("%w: no key set", ErrSignature)
	}
	found := keys.Key(h.KeyID)
	if len(found) != 1 {
		return nil, fmt.Errorf("%w: kid %q", ErrSignature, h.KeyID)
	}
	pub, ok := found[0].Key.(ed25519.PublicKey)
	if !ok || (found[0].Algorithm != "" && found[0].Algorithm != string(jose.EdDSA)) {
		return nil, fmt.Errorf("%w: kid %q is not an Ed25519 key", ErrSignature, h.KeyID)
	}
	payload, err := jws.Verify(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignature, err)
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if err := v.check(&c, peer); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrClaims, err)
	}
	return &c, nil
}

func (v *Verifier) check(c *Claims, peer *x509.Certificate) error {
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	t := now.Unix()
	skew := int64(MaxSkew / time.Second)
	switch {
	case c.Version != 1:
		return fmt.Errorf("ver %d", c.Version)
	case c.Issuer != v.Issuer:
		return fmt.Errorf("iss %q", c.Issuer)
	case c.Audience != v.Audience:
		return fmt.Errorf("aud %q", c.Audience)
	case !strings.HasPrefix(c.Subject, "ceci://"):
		return fmt.Errorf("sub %q", c.Subject)
	case c.Expiry == 0 || c.NotBefore == 0 || c.IssuedAt == 0 || c.Expiry <= c.NotBefore:
		return errors.New("missing or inverted time claims")
	case t > c.Expiry+skew:
		return errors.New("expired")
	case t < c.NotBefore-skew || c.IssuedAt > t+skew:
		return errors.New("not valid yet")
	}
	if c.Confirmation == nil {
		if v.RequireCnf {
			return errors.New("token is not bound to a client certificate")
		}
		return nil
	}
	if peer == nil {
		return errors.New("token is bound to a client certificate, and the request has none")
	}
	if subtle.ConstantTimeCompare([]byte(CertThumbprint(peer)), []byte(c.Confirmation.X5tS256)) != 1 {
		return errors.New("token is bound to another client certificate")
	}
	return nil
}

// MaxJWKSSize caps what FetchJWKS reads.
const MaxJWKSSize = 256 << 10

// FetchJWKS gets a key set, e.g. https://ceci.example.com/.well-known/jwks.json.
// Refetch at least every 24 hours, and when a token names an unknown kid
// (at most once a minute) or the trust stream says jwks.rotated.
func FetchJWKS(ctx context.Context, client *http.Client, url string) (*jose.JSONWebKeySet, error) {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: %s", res.Status)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, MaxJWKSSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxJWKSSize {
		return nil, errors.New("jwks: too large")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	for _, k := range set.Keys {
		if !k.IsPublic() {
			return nil, errors.New("jwks: contains a private key")
		}
	}
	return &set, nil
}
