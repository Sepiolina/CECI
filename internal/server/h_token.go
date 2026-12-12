package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/config"
	"ceci/internal/license"
	"ceci/internal/store"
	"ceci/internal/tokens"
	"ceci/pkg/verify"
)

// GET /.well-known/jwks.json: public. The keys that verify CECI's JWTs:
// next (published ahead), active and retiring (RFC-005 section 6.6).
func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	set, err := s.keys.JWKS(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/jwk-set+json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(200)
	_ = json.NewEncoder(w).Encode(set)
}

type mintRequest struct {
	Audience     string   `json:"audience"`
	Project      string   `json:"project"`
	Env          string   `json:"env"`
	Scopes       []string `json:"scopes"`
	Entitlements []string `json:"entitlements"`
	TTL          string   `json:"ttl"`
}

// POST /v1/auth/token: a service mints a short-lived JWT for a downstream
// audience (RFC-005 section 6.2). People use sessions; CI uses an API token
// of a service. CECI itself never accepts these JWTs.
func (s *Server) handleMintToken(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	var in mintRequest
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if !tokens.ValidAudienceName(in.Audience) {
		problem(w, 400, "audience: an audience name like gigi-mother")
		return
	}
	resource := "aud/" + in.Audience
	deny := func(status int, msg string) {
		e := s.ev(r, "token.mint", resource, "")
		e.Outcome, e.Reason = audit.OutcomeDeny, msg
		s.audit.Log(r.Context(), e)
		s.metrics.deny("token")
		problem(w, status, msg)
	}
	if p.Kind != "service" {
		deny(403, "only services can mint tokens (people use sessions)")
		return
	}
	if s.cfg.PublicURL == "" {
		problem(w, 503, "public_url is not set in ceci.yaml: tokens need it as their issuer")
		return
	}
	aud, err := tokens.GetAudience(r.Context(), s.st.R, in.Audience)
	if errors.Is(err, store.ErrNotFound) {
		deny(404, "unknown audience")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if aud.Project != "" {
		if in.Project == "" {
			in.Project = aud.Project
		} else if in.Project != aud.Project {
			deny(403, "this audience is limited to project "+aud.Project)
			return
		}
	}
	if in.Project == "" {
		problem(w, 400, "project is required")
		return
	}
	if !canSeeProject(p, in.Project) {
		deny(404, fmt.Sprintf("project %q not found", in.Project))
		return
	}
	if _, err := getProject(r.Context(), s.st.R, in.Project); err != nil {
		s.fail(w, r, err)
		return
	}
	if aud.RequireMTLS && p.Method != "mtls" {
		deny(403, "this audience requires a client certificate (mTLS)")
		return
	}
	// Network policies: a caller cannot carry access to an environment it
	// could not reach itself.
	pols, err := s.netPolicies(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if in.Env != "" {
		if !p.Sees(envResource(in.Project, in.Env)) {
			deny(404, fmt.Sprintf("environment %q not found in project %q", in.Env, in.Project))
			return
		}
		if _, err := getEnv(r.Context(), s.st.R, in.Project, in.Env); err != nil {
			s.fail(w, r, err)
			return
		}
		if why := pols[in.Project+"/"+in.Env].check(r); why != "" {
			deny(403, fmt.Sprintf("environment %s cannot be used from here: %s", in.Env, why))
			return
		}
	}

	ttl := tokens.DefaultTTL
	if in.TTL != "" {
		d, err := config.ParseDuration(in.TTL)
		if err != nil || d <= 0 {
			problem(w, 400, "ttl: a duration like 10m")
			return
		}
		ttl = time.Duration(d)
	}
	ttl = min(ttl, aud.MaxTTLDuration(), tokens.MaxTTL)
	var cnf *verify.Cnf
	sid := p.TokenID
	if p.Method == "mtls" && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		leaf := r.TLS.PeerCertificates[0]
		cnf = &verify.Cnf{X5tS256: verify.CertThumbprint(leaf)}
		sid = p.CertSerial
		// A token never outlives the identity that minted it.
		ttl = min(ttl, time.Until(leaf.NotAfter).Truncate(time.Second))
	}
	if ttl < time.Second {
		deny(403, "the client certificate expires too soon to mint a token")
		return
	}

	lic := s.licenseStatus()
	licensed := []string{}
	switch lic.State {
	case license.Active, license.Grace, license.Expired: // frozen at expiry (section 5.5)
		licensed = lic.Features
	}
	g, err := tokens.Decide(tokens.GrantInput{Principal: p, Audience: &aud, Project: in.Project, Env: in.Env,
		Scopes: in.Scopes, Entitlements: in.Entitlements, Licensed: licensed})
	var re *tokens.RequestError
	if errors.As(err, &re) {
		problem(w, 400, re.Msg)
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if in.Env == "" { // drop scopes that reach an environment the caller cannot use from here
		kept := g.Scopes[:0]
		for _, sc := range g.Scopes {
			glob := sc[:strings.LastIndex(sc, ":")]
			ok := true
			for key, pol := range pols {
				pj, env, _ := strings.Cut(key, "/")
				if pj == in.Project && auth.Reaches(glob, envResource(pj, env)) && pol.check(r) != "" {
					ok = false
					break
				}
			}
			if ok {
				kept = append(kept, sc)
			}
		}
		g.Scopes = kept
	}
	if len(g.Scopes) == 0 {
		deny(403, "no requested scope is covered by your access, the audience ceiling and the project")
		return
	}

	c := tokens.Claims{Issuer: s.cfg.PublicURL, Subject: "ceci://svc/" + p.Name, Audience: aud.Name, Project: in.Project,
		Env: in.Env, Scopes: g.Scopes, Entitlements: g.Entitlements, Confirmation: cnf, SessionID: sid}
	switch lic.State {
	case license.Active, license.Grace, license.Expired:
		c.License, c.LicenseID, c.LicenseExpiry = string(lic.State), lic.LicenseID, lic.NotAfter/1000
	}
	tok, c, err := s.keys.Mint(r.Context(), c, ttl)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	e := s.ev(r, "token.mint", resource, in.Env)
	e.Detail = map[string]any{"project": in.Project, "scopes": g.Scopes, "entitlements": g.Entitlements,
		"ttl": config.FormatDuration(ttl), "jti": c.ID, "cnf": cnf != nil}
	s.audit.Read(r.Context(), e, "")
	writeJSON(w, 200, map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": c.Expiry - c.IssuedAt,
		"scopes": g.Scopes, "entitlements": g.Entitlements})
}

// GET /v1/auth/jwt-keys: admins. Key ids and their schedule, never key material.
func (s *Server) handleListJWTKeys(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "jwt-keys", "") {
		return
	}
	keys, err := s.keys.List(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"keys": keys, "rotate_every": config.FormatDuration(s.cfg.Auth.JWT.RotateEvery.D())})
}

// POST /v1/auth/jwt-keys/rotate {"reason": "..."}: owners. Emergency
// rotation: every published key is retired now and a new one signs.
func (s *Server) handleRotateJWTKeys(w http.ResponseWriter, r *http.Request) {
	if !principal(r).IsOwner() {
		e := s.ev(r, "jwt.key.rotate", "jwt-keys", "")
		e.Outcome, e.Reason = audit.OutcomeDeny, "owner only"
		s.audit.Log(r.Context(), e)
		problem(w, 403, "only an owner can rotate the JWT signing key")
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if strings.TrimSpace(in.Reason) == "" {
		problem(w, 400, "reason is required")
		return
	}
	kid, retired, err := s.keys.Rotate(r.Context(), s.ev(r, "", "", ""), strings.TrimSpace(in.Reason))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"active": kid, "retired": retired})
}

// ---- audiences ----

// GET /v1/audiences: read on "audiences".
func (s *Server) handleListAudiences(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermRead, "audiences", "") {
		return
	}
	list, err := tokens.ListAudiences(r.Context(), s.st.R)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"audiences": list})
}

type audienceInput struct {
	Name           string    `json:"name"`
	Project        *string   `json:"project"`
	MaxTTL         *string   `json:"max_ttl"`
	ScopeCeiling   *[]string `json:"scope_ceiling"`
	FeatureCeiling *[]string `json:"feature_ceiling"`
	RequireMTLS    *bool     `json:"require_mtls"`
}

func (in *audienceInput) apply(a *tokens.Audience) {
	if in.Project != nil {
		a.Project = *in.Project
	}
	if in.MaxTTL != nil {
		a.MaxTTL = *in.MaxTTL
	}
	if in.ScopeCeiling != nil {
		a.ScopeCeiling = append([]string{}, *in.ScopeCeiling...)
	}
	if in.FeatureCeiling != nil {
		a.FeatureCeiling = append([]string{}, *in.FeatureCeiling...)
	}
	if in.RequireMTLS != nil {
		a.RequireMTLS = *in.RequireMTLS
	}
}

// POST /v1/audiences and PATCH /v1/audiences/{name}: admin on "audiences".
func (s *Server) handleSaveAudience(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "audiences", "") {
		return
	}
	var in audienceInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	name, create := chi.URLParam(r, "name"), r.Method == http.MethodPost
	if create {
		name = in.Name
	} else if in.Name != "" && in.Name != name {
		problem(w, 400, "an audience cannot be renamed (its name is the aud claim)")
		return
	}
	var a tokens.Audience
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		if create {
			a = tokens.Audience{Name: name, RequireMTLS: true, CreatedBy: principal(r).Name}
		} else {
			var err error
			if a, err = tokens.GetAudience(r.Context(), tx, name); err != nil {
				return err
			}
		}
		in.apply(&a)
		if err := a.Normalize(); err != nil {
			return errStatus(400, "%s", err.Error())
		}
		if err := tokens.SaveAudience(r.Context(), tx, &a, create); err != nil {
			if errors.Is(err, tokens.ErrNoProject) {
				return errStatus(400, "project %q not found", a.Project)
			}
			if create && strings.Contains(err.Error(), "UNIQUE") {
				return errStatus(409, "audience %q already exists", a.Name)
			}
			return err
		}
		action := "audience.update"
		if create {
			action = "audience.create"
		}
		e := s.ev(r, action, "aud/"+a.Name, "")
		e.Detail = map[string]any{"project": a.Project, "max_ttl": a.MaxTTL, "scope_ceiling": a.ScopeCeiling,
			"feature_ceiling": a.FeatureCeiling, "require_mtls": a.RequireMTLS}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	status := 200
	if create {
		status = 201
	}
	if a, err = tokens.GetAudience(r.Context(), s.st.R, a.Name); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, status, a)
}

// DELETE /v1/audiences/{name}: admin on "audiences". Tokens already minted
// stay valid until they expire.
func (s *Server) handleDeleteAudience(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "audiences", "") {
		return
	}
	name := chi.URLParam(r, "name")
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		if err := tokens.DeleteAudience(r.Context(), tx, name); err != nil {
			return err
		}
		return s.audit.LogTx(r.Context(), tx, s.ev(r, "audience.delete", "aud/"+name, ""))
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}
