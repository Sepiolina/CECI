package server

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/fleet"
	"ceci/internal/license"
	"ceci/internal/pki"
)

// Host inventory and heartbeat (RFC-005 sections 9.2 and 9.3). Hosts are
// created by fleet enrollment (PR 10); a heartbeat only updates one.

func hostsResource(project string) string { return projectResource(project) + "/hosts" }

// POST /v1/agent/heartbeat: mTLS only, because a host is its certificate.
// 200 {host_id} when the certificate is an active host's; 202 {host_id: 0}
// (nothing stored) otherwise.
func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Method != "mtls" || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		s.metrics.deny("permission")
		e := s.ev(r, "host.heartbeat", "hosts", "")
		e.Outcome, e.Reason = audit.OutcomeDeny, "not an mTLS connection"
		s.audit.Log(r.Context(), e)
		problem(w, 403, "heartbeats come from the host's own client certificate (mTLS)")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var b fleet.Beat
	if err := decode(r, &b); err != nil {
		s.fail(w, r, err)
		return
	}
	id, err := s.hosts.Record(r.Context(), pki.SerialHex(r.TLS.PeerCertificates[0].SerialNumber), p.ID, info(r).IP, b)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	status := 200
	if id == 0 {
		status = 202
	}
	writeJSON(w, status, map[string]any{"host_id": id, "flush_every_s": int(fleet.FlushEvery / time.Second)})
}

// GET /v1/projects/{p}/hosts: read on proj/<p>/hosts.
func (s *Server) handleListHosts(w http.ResponseWriter, r *http.Request) {
	pj := project(r)
	if !s.authorize(w, r, auth.PermRead, hostsResource(pj), "") {
		return
	}
	v := r.URL.Query()
	q := fleet.Query{Project: pj, Q: v.Get("q"), IP: v.Get("ip"), Serial: v.Get("serial"), ExpiresBefore: v.Get("expires_before"),
		SeenBefore: v.Get("seen_before"), State: v.Get("state"), Sort: v.Get("sort"), Cursor: v.Get("cursor")}
	if l := v.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil {
			problem(w, 400, "limit must be a number")
			return
		}
		q.Limit = n
	}
	page, err := s.hosts.List(r.Context(), q)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if v.Get("counts") == "1" {
		if page.Counts, err = s.hosts.CountsFor(r.Context(), pj); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	writeJSON(w, 200, page)
}

// GET /v1/projects/{p}/hosts/{id}
func (s *Server) handleGetHost(w http.ResponseWriter, r *http.Request) {
	pj := project(r)
	if !s.authorize(w, r, auth.PermRead, hostsResource(pj), "") {
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		problem(w, 404, "not found")
		return
	}
	h, err := s.hosts.Get(r.Context(), pj, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, h)
}

// withSeats fills the license's seats_used from the inventory.
func (s *Server) withSeats(st license.Status) license.Status {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if n, err := s.hosts.Seats(ctx); err == nil {
		st.SeatsUsed = &n
	}
	return st
}

// writeHostMetrics: ceci_hosts{status}.
func (s *Server) writeHostMetrics(w *metricWriter) {
	counts, err := s.hosts.Counts(context.Background())
	if err != nil {
		return
	}
	w.head("ceci_hosts", "gauge", "Fleet hosts by status.")
	for _, st := range []string{"ok", "renew-due", "stale", "expired", "revoked"} {
		w.val("ceci_hosts", float64(counts[st]), "status", st)
	}
}
