package server

import (
	"net/http"
	"strconv"

	"ceci/internal/audit"
	"ceci/internal/auth"
)

func (s *Server) handleAuditList(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAudit, "audit", "") {
		return
	}
	q := r.URL.Query()
	num := func(k string) int64 { n, _ := strconv.ParseInt(q.Get(k), 10, 64); return n }
	list, err := s.audit.List(r.Context(), audit.Query{
		Class: q.Get("class"), Action: q.Get("action"), Resource: q.Get("resource"), Env: q.Get("env"),
		Outcome: q.Get("outcome"), RequestID: q.Get("request_id"), Actor: q.Get("actor"),
		Since: num("since"), Until: num("until"), Before: num("before"), Limit: int(num("limit")),
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": list})
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAudit, "audit", "") {
		return
	}
	res, err := s.audit.Verify(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) handleAuditPrune(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "settings/audit", "") {
		return
	}
	res, err := s.audit.Prune(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": res})
}

func (s *Server) handleGetAuditSettings(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAudit, "settings/audit", "") {
		return
	}
	writeJSON(w, 200, s.audit.Settings())
}

func (s *Server) handlePutAuditSettings(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "settings/audit", "") {
		return
	}
	var in audit.Settings
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.audit.UpdateSettings(r.Context(), in, s.ev(r, "", "", "")); err != nil {
		problem(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, s.audit.Settings())
}
