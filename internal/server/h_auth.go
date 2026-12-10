package server

import (
	"errors"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/store"
)

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	ri := info(r)
	p, err := s.auth.Login(r.Context(), body.Username, body.Password, ri.IP)
	if err != nil {
		e := s.ev(r, "auth.login", "principal/"+body.Username, "")
		e.ActorName, e.AuthMethod, e.Outcome, e.Reason = body.Username, "password", audit.OutcomeDeny, err.Error()
		s.audit.Log(r.Context(), e)
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			problem(w, 429, err.Error())
		case errors.Is(err, auth.ErrInvalidCredentials):
			problem(w, 401, err.Error())
		default:
			s.fail(w, r, err)
		}
		return
	}
	var raw string
	err = s.st.Tx(r.Context(), func(tx *store.Tx) error {
		var err error
		if raw, err = s.auth.CreateSession(r.Context(), tx, p, ri.IP, ri.UA); err != nil {
			return err
		}
		ri.Principal = p
		e := s.ev(r, "auth.login", "principal/"+p.Name, "")
		e.AuthMethod = "password"
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.setSessionCookie(w, r, raw, int(s.cfg.Auth.SessionTTL.D().Seconds()))
	writeJSON(w, 200, s.meResponse(p))
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.SessionHash != "" {
		err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
			if err := s.auth.DeleteSession(r.Context(), tx, p.SessionHash); err != nil {
				return err
			}
			return s.audit.LogTx(r.Context(), tx, s.ev(r, "auth.logout", "principal/"+p.Name, ""))
		})
		if err != nil {
			s.fail(w, r, err)
			return
		}
	}
	s.setSessionCookie(w, r, "", -1)
	w.WriteHeader(204)
}

type meResp struct {
	Principal *auth.Principal `json:"principal"`
	CSRF      string          `json:"csrf,omitempty"`
	Can       map[string]bool `json:"can"`
}

func (s *Server) meResponse(p *auth.Principal) meResp {
	return meResp{Principal: p, CSRF: p.CSRF, Can: map[string]bool{
		"read": p.CanAny(auth.PermRead), "reveal": p.CanAny(auth.PermReveal), "write": p.CanAny(auth.PermWrite),
		"admin": p.CanAny(auth.PermAdmin), "audit": p.CanAny(auth.PermAudit), "owner": p.IsOwner(),
	}}
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.meResponse(principal(r)))
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := decode(r, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	p := principal(r)
	if p.Kind != "user" || p.Method != "session" {
		problem(w, 400, "only signed-in users can change their password")
		return
	}
	if _, err := s.auth.Login(r.Context(), p.Name, body.Current, info(r).IP); err != nil {
		problem(w, 400, "current password is incorrect")
		return
	}
	var raw string
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		if err := auth.SetPassword(r.Context(), tx, p.ID, p.Name, body.New); err != nil {
			return errStatus(400, "%s", err.Error())
		}
		var err error
		if raw, err = s.auth.CreateSession(r.Context(), tx, p, info(r).IP, info(r).UA); err != nil {
			return err
		}
		return s.audit.LogTx(r.Context(), tx, s.ev(r, "auth.password.change", "principal/"+p.Name, ""))
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.setSessionCookie(w, r, raw, int(s.cfg.Auth.SessionTTL.D().Seconds()))
	writeJSON(w, 200, s.meResponse(p))
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"version": s.version, "uptime_s": int64(time.Since(s.started).Seconds()),
		"go": runtime.Version(), "tls": s.cfg.TLS.CertFile != "" || s.cfg.TLS.Internal, "mtls_listen": s.cfg.MTLSListen}
	if principal(r).CanAny(auth.PermAdmin) {
		out["master_key_id"] = s.kr.ID()
		out["data_dir"] = s.cfg.DataDir
		if st, err := os.Stat(s.cfg.DBPath()); err == nil {
			out["db_bytes"] = st.Size()
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := store.Now()
	out := map[string]any{}
	counts := map[string]string{
		"envs":          "SELECT COUNT(*) FROM environments",
		"projects":      "SELECT COUNT(*) FROM projects",
		"configs":       "SELECT COUNT(*) FROM config_files",
		"collections":   "SELECT COUNT(*) FROM collections",
		"keys":          "SELECT COUNT(*) FROM kv WHERE expires_at IS NULL OR expires_at > ?1",
		"expiring_1h":   "SELECT COUNT(*) FROM kv WHERE expires_at > ?1 AND expires_at <= ?1 + 3600000",
		"events_24h":    "SELECT COUNT(*) FROM audit WHERE class = 'event' AND ts > ?1 - 86400000",
		"reads_24h":     "SELECT COALESCE(SUM(count), 0) FROM audit WHERE class = 'read' AND ts > ?1 - 86400000",
		"denied_24h":    "SELECT COUNT(*) FROM audit WHERE outcome = 'deny' AND ts > ?1 - 86400000",
		"certs":         "SELECT COUNT(*) FROM certificates WHERE source != 'ca'",
		"certs_soon":    "SELECT COUNT(*) FROM certificates WHERE source != 'ca' AND revoked_at IS NULL AND not_after > ?1 AND not_after <= ?1 + 2592000000",
		"certs_expired": "SELECT COUNT(*) FROM certificates WHERE source != 'ca' AND revoked_at IS NULL AND not_after <= ?1",
	}
	for k, q := range counts {
		var n int64
		var args []any
		if strings.Contains(q, "?1") {
			args = []any{now}
		}
		if err := s.st.R.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			s.fail(w, r, err)
			return
		}
		out[k] = n
	}
	if principal(r).CanAny(auth.PermAudit) {
		recent, err := s.audit.List(ctx, audit.Query{Class: audit.ClassEvent, Limit: 8})
		if err != nil {
			s.fail(w, r, err)
			return
		}
		out["recent"] = recent
	}
	writeJSON(w, 200, out)
}
