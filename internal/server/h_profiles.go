package server

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/certs"
	"ceci/internal/store"
)

// Certificate profiles (RFC-005 section 6.5). Anyone signed in may list
// them; creating, changing and deleting a custom profile is owner-only, like
// rotating the intermediate CA, because a profile decides what every
// certificate issued or renewed with it looks like. Built-in rows are fixed.

type profileView struct {
	certs.Profile
	Uses *certs.ProfileUse `json:"uses,omitempty"` // owners only
}

func (s *Server) profileOwner(w http.ResponseWriter, r *http.Request, action, name string) bool {
	if p := principal(r); p.IsOwner() && p.ScopesAllow(auth.PermAdmin, "cert-profile/"+name) {
		return true
	}
	s.metrics.deny("permission")
	e := s.ev(r, "authz.owner", "cert-profile/"+name, "")
	e.Outcome, e.Reason = audit.OutcomeDeny, "only an owner of * may "+action+" a certificate profile"
	s.audit.Log(r.Context(), e)
	problem(w, 403, "only an owner may "+action+" a certificate profile")
	return false
}

// GET /v1/cert-profiles
func (s *Server) handleListCertProfiles(w http.ResponseWriter, r *http.Request) {
	if s.certs == nil {
		writeJSON(w, 200, map[string]any{"profiles": []any{}})
		return
	}
	var uses map[string]certs.ProfileUse
	if principal(r).IsOwner() {
		var err error
		if uses, err = certs.ProfileUses(r.Context(), s.st.R); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	out := []profileView{}
	for _, p := range s.certs.Profiles() {
		v := profileView{Profile: p}
		if uses != nil {
			u := uses[p.Name]
			v.Uses = &u
		}
		out = append(out, v)
	}
	writeJSON(w, 200, map[string]any{"profiles": out})
}

type profileInput struct {
	Name string `json:"name"`
	certs.ProfileSpec
}

func (s *Server) profileWrite(w http.ResponseWriter, r *http.Request, action string) {
	if s.certs == nil {
		problem(w, 503, "the certificate authority is not available")
		return
	}
	name := chi.URLParam(r, "name")
	var in profileInput
	if action != "delete" {
		if err := decode(r, &in); err != nil {
			s.fail(w, r, err)
			return
		}
		if action == "create" {
			name = in.Name
		} else if in.Name != "" && in.Name != name {
			problem(w, 400, "profiles cannot be renamed: create a new one")
			return
		}
	}
	if !s.profileOwner(w, r, action, name) {
		return
	}
	status := 200
	var result *certs.Profile
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		e := s.ev(r, "cert_profile."+action, "cert-profile/"+name, "")
		switch action {
		case "create":
			p, err := certs.CreateProfile(r.Context(), tx, name, in.ProfileSpec)
			if err != nil {
				return err
			}
			result, status = p, 201
			e.Detail = map[string]any{"profile": in.ProfileSpec}
		case "update":
			old, cur, err := certs.UpdateProfile(r.Context(), tx, name, in.ProfileSpec)
			if err != nil {
				return err
			}
			result = cur
			e.Detail = map[string]any{"from": old, "to": in.ProfileSpec}
		case "delete":
			old, err := certs.DeleteProfile(r.Context(), tx, name)
			if err != nil {
				return err
			}
			e.Detail = map[string]any{"profile": old}
		}
		tx.AfterCommit(func() {
			if err := s.certs.ReloadProfiles(r.Context()); err != nil {
				s.log.Error("reload certificate profiles", "err", err)
			}
		})
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if action == "delete" {
		w.WriteHeader(204)
		return
	}
	result.Builtin = false
	writeJSON(w, status, profileView{Profile: *result})
}

func (s *Server) handleCreateCertProfile(w http.ResponseWriter, r *http.Request) {
	s.profileWrite(w, r, "create")
}
func (s *Server) handleUpdateCertProfile(w http.ResponseWriter, r *http.Request) {
	s.profileWrite(w, r, "update")
}
func (s *Server) handleDeleteCertProfile(w http.ResponseWriter, r *http.Request) {
	s.profileWrite(w, r, "delete")
}
