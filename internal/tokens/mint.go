package tokens

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"ceci/internal/auth"
	"ceci/internal/crypto"
	"ceci/pkg/verify"
)

// DefaultTTL is a token's lifetime when the request names none.
const DefaultTTL = 10 * time.Minute

// Claims are the claims CECI signs (shared with pkg/verify).
type Claims = verify.Claims

// GrantInput is what Decide needs: who asks, for which audience and place,
// and what the license currently allows.
type GrantInput struct {
	Principal *auth.Principal
	Audience  *Audience
	Project   string
	Env       string // "" = the whole project
	// Scopes and Entitlements requested; nil means "everything allowed".
	Scopes       []string
	Entitlements []string
	// Licensed features (empty when unlicensed; frozen at expiry).
	Licensed []string
}

// Grant is what a token will carry.
type Grant struct {
	Scopes       []string
	Entitlements []string
}

// RequestError is a request that names something malformed (HTTP 400).
type RequestError struct{ Msg string }

func (e *RequestError) Error() string { return e.Msg }

// placePerms are the permissions a token scope can carry.
var placePerms = []auth.Perm{auth.PermRead, auth.PermReveal, auth.PermWrite, auth.PermAdmin}

// Decide computes the scopes and entitlements of a token (RFC-005 section
// 6.2 steps 3 and 4). A scope is granted only when the caller's role
// bindings, its API token's scopes (if any), the audience ceiling and the
// project (or environment) each cover it; anything else is dropped, never
// widened. The caller checks that the result is not empty.
func Decide(in GrantInput) (Grant, error) {
	p, aud := in.Principal, in.Audience
	if len(in.Scopes) > MaxListEntries || len(in.Entitlements) > MaxListEntries {
		return Grant{}, &RequestError{fmt.Sprintf("at most %d scopes and %d entitlements", MaxListEntries, MaxListEntries)}
	}
	place := "proj/" + in.Project + "/**"
	if in.Env != "" {
		place = "proj/" + in.Project + "/env/" + in.Env + "/**"
	}
	var placeLimit, grants []auth.Scope
	for _, perm := range placePerms {
		placeLimit = append(placeLimit, auth.Scope{Glob: place, Perm: perm})
		grants = append(grants, p.GrantScopes(perm)...)
	}
	ceiling := aud.Ceiling()
	limits := [][]auth.Scope{grants, ceiling, placeLimit}
	if len(p.TokenScopes) > 0 {
		ts := make([]auth.Scope, 0, len(p.TokenScopes))
		for _, s := range p.TokenScopes {
			ts = append(ts, auth.Scope{Glob: auth.NormalizeScope(s.Glob), Perm: s.Perm})
		}
		limits = append(limits, ts)
	}
	var candidates []auth.Scope
	if in.Scopes == nil {
		for _, l := range limits {
			candidates = append(candidates, l...)
		}
	} else {
		for _, s := range in.Scopes {
			s = auth.NormalizeScope(s)
			sc, ok := auth.ParseScope(s)
			if !ok || len(s) > 256 {
				return Grant{}, &RequestError{fmt.Sprintf("scope %q is not glob:perm", s)}
			}
			candidates = append(candidates, sc)
		}
	}
	g := Grant{Scopes: []string{}, Entitlements: []string{}}
	for _, s := range auth.Narrow(candidates, limits...) {
		g.Scopes = append(g.Scopes, s.String())
	}

	licensed := map[string]bool{}
	for _, f := range in.Licensed {
		licensed[f] = true
	}
	ceil := map[string]bool{}
	for _, f := range aud.FeatureCeiling {
		ceil[f] = true
	}
	want := in.Entitlements
	if want == nil {
		want = in.Licensed
	}
	seen := map[string]bool{}
	for _, f := range want {
		if !ValidFeature(f) {
			return Grant{}, &RequestError{fmt.Sprintf("entitlement %q is not like feature:gigi:runtime", f)}
		}
		if seen[f] || !licensed[f] || !ceil[f] || !p.Can(auth.PermUse, FeatureResource(f)) {
			continue
		}
		seen[f] = true
		g.Entitlements = append(g.Entitlements, f)
	}
	sort.Strings(g.Entitlements)
	return g, nil
}

// Mint signs claims with the active key. It sets iat, nbf (iat - 30 s),
// exp (iat + ttl), jti and ver, and returns the compact JWT.
func (k *Keys) Mint(ctx context.Context, c Claims, ttl time.Duration) (string, Claims, error) {
	if ttl <= 0 || ttl > MaxTTL {
		return "", c, fmt.Errorf("token lifetime %s outside (0, %s]", ttl, MaxTTL)
	}
	kid, priv, err := k.Signer(ctx)
	if err != nil {
		return "", c, err
	}
	now := k.now()
	c.Version = 1
	c.IssuedAt = now.Unix()
	c.NotBefore = c.IssuedAt - 30
	c.Expiry = now.Add(ttl).Unix()
	c.ID = base64.RawURLEncoding.EncodeToString(crypto.RandomBytes(16))
	if c.Scopes == nil {
		c.Scopes = []string{}
	}
	if c.Entitlements == nil {
		c.Entitlements = []string{}
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", c, err
	}
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: jose.JSONWebKey{Key: priv, KeyID: kid}},
		(&jose.SignerOptions{}).WithType(verify.Type))
	if err != nil {
		return "", c, err
	}
	jws, err := sig.Sign(payload)
	if err != nil {
		return "", c, err
	}
	tok, err := jws.CompactSerialize()
	return tok, c, err
}
