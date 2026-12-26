package server

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"ceci/internal/auth"
	"ceci/internal/fleet"
	"ceci/internal/license"
)

// Fleet tokens, fleet enrollment, bulk revoke (RFC-005 section 9).
// Explicit projects only (/v1/projects/{p}/...): no legacy alias.
func (s *Server) fleetRoutes(r chi.Router) {
	r.Get("/fleet-tokens", s.handleListFleetTokens)
	r.With(s.ifFeature("fleet")).Post("/fleet-tokens", s.handleCreateFleetToken)
	r.Post("/fleet-tokens/{id}/revoke", s.handleRevokeFleetToken)
	r.Post("/hosts/revoke", s.handleRevokeHosts)
	r.Delete("/hosts/{id}", s.handleDeleteHost)
}

// GET /v1/projects/{p}/fleet-tokens: admin on proj/<p>/hosts.
func (s *Server) handleListFleetTokens(w http.ResponseWriter, r *http.Request) {
	pj := project(r)
	if !s.authorize(w, r, auth.PermAdmin, hostsResource(pj), "") {
		return
	}
	ts, err := s.hosts.ListTokens(r.Context(), pj)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, ts)
}

// POST /v1/projects/{p}/fleet-tokens: admin, and feature:fleet (C3: a new
// token is a new use; revoking or listing never needs the license).
func (s *Server) handleCreateFleetToken(w http.ResponseWriter, r *http.Request) {
	pj := project(r)
	if !s.authorize(w, r, auth.PermAdmin, hostsResource(pj), "") {
		return
	}
	var in fleet.TokenInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.requireLicense(w, r, "feature:fleet") {
		return
	}
	// Hosts act as the service, so the caller needs its access in the project.
	// Its bindings elsewhere (features, trust) are checked by CreateToken.
	bindings, err := auth.BindingsOf(r.Context(), s.st.R, 0, in.Service)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	base := projectResource(pj)
	bindings = slices.DeleteFunc(bindings, func(b auth.Binding) bool { return b.Scope != base && !strings.HasPrefix(b.Scope, base+"/") })
	if !s.mayActWith(w, r, 0, in.Service, bindings) {
		return
	}
	tok, t, err := s.hosts.CreateToken(r.Context(), s.ev(r, "", "", ""), pj, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ca := s.certs.CAInfo()
	server := s.certs.ServiceURL()
	enroll := fmt.Sprintf("enroll --server %s --token %s --ca-fingerprint %s", server, tok, ca.Fingerprint)
	writeJSON(w, 201, map[string]any{"token": tok, "info": t, "server": server, "ca_fingerprint": ca.Fingerprint,
		"commands": map[string]string{
			"linux": "sudo ceci " + enroll + " --out /etc/ceci/tls --agent-config /etc/ceci/agent.yaml",
			"windows": `& "$env:ProgramFiles\CECI\ceci.exe" ` + enroll + ` --out "$env:ProgramData\CECI\tls" ` +
				`--agent-config "$env:ProgramData\CECI\agent.yaml"`,
		}})
}

// POST /v1/projects/{p}/fleet-tokens/{id}/revoke {reason}: admin.
func (s *Server) handleRevokeFleetToken(w http.ResponseWriter, r *http.Request) {
	pj := project(r)
	if !s.authorize(w, r, auth.PermAdmin, hostsResource(pj), "") {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	t, err := s.hosts.RevokeToken(r.Context(), s.ev(r, "", "", ""), pj, chi.URLParam(r, "id"), body.Reason)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, t)
}

// POST /v1/projects/{p}/hosts/revoke: admin. Never needs the license.
func (s *Server) handleRevokeHosts(w http.ResponseWriter, r *http.Request) {
	pj := project(r)
	if !s.authorize(w, r, auth.PermAdmin, hostsResource(pj), "") {
		return
	}
	var in fleet.RevokeInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.hosts.Revoke(r.Context(), s.ev(r, "", "", ""), pj, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, res)
}

// DELETE /v1/projects/{p}/hosts/{id}: admin; revoked hosts only.
func (s *Server) handleDeleteHost(w http.ResponseWriter, r *http.Request) {
	pj := project(r)
	if !s.authorize(w, r, auth.PermAdmin, hostsResource(pj), "") {
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		problem(w, 404, "not found")
		return
	}
	if err := s.hosts.Delete(r.Context(), s.ev(r, "", "", ""), pj, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

// handleFleetEnroll is POST /v1/enroll with a ceci_flt_ token. Public: the
// token authorises it. Wrong or unknown tokens are rate-limited per address
// and per token id with the login limiter; every refusal is audited.
func (s *Server) handleFleetEnroll(w http.ResponseWriter, r *http.Request, in fleet.EnrollInput) {
	ip := info(r).IP
	id, _, _ := fleet.ParseToken(in.Token)
	keys := []string{"fleet-ip:" + ip}
	if id != "" {
		keys = append(keys, "fleet-token:"+id)
	}
	for _, k := range keys {
		if !s.auth.Allowed(k) {
			s.metrics.deny("enroll")
			problem(w, 429, auth.ErrRateLimited.Error())
			return
		}
	}
	if !s.needFeature(w, r, "fleet") {
		return
	}
	res, err := s.hosts.Enroll(r.Context(), s.ev(r, "", "", ""), in)
	if err != nil {
		var d *license.Denial
		if errors.As(err, &d) {
			s.writeLicenseDenial(w, r, d)
			return
		}
		var fe *fleet.Error
		if errors.As(err, &fe) && (fe.Code == 401 || fe.Code == 403) {
			s.metrics.deny("enroll")
		}
		if errors.Is(err, fleet.ErrBadSecret) { // guessing; a used-up token is not
			for _, k := range keys {
				s.auth.Failed(k)
			}
		}
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, res)
}

func isFleetToken(tok string) bool {
	return strings.HasPrefix(strings.TrimSpace(tok), fleet.TokenPrefix)
}
