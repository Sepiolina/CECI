package server

import (
	"database/sql"
	"errors"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/crypto"
	"ceci/internal/store"
)

var errLocalLoginOff = errors.New("password sign-in is turned off: use single sign-on")

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTP     string `json:"totp"` // code from the authenticator app, or a recovery code
	}
	if err := decode(r, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	ri := info(r)
	p, err := s.auth.Login(r.Context(), body.Username, body.Password, ri.IP)
	if err == nil && !s.cfg.Auth.LocalLoginEnabled() && !p.IsOwner() {
		// Password sign-in is off; owners keep it as the break-glass way in.
		err = errLocalLoginOff
	}
	if err != nil {
		s.metrics.deny("login")
		e := s.ev(r, "auth.login", "principal/"+body.Username, "")
		e.ActorName, e.AuthMethod, e.Outcome, e.Reason = body.Username, "password", audit.OutcomeDeny, err.Error()
		s.audit.Log(r.Context(), e)
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			problem(w, 429, err.Error())
		case errors.Is(err, auth.ErrInvalidCredentials):
			problem(w, 401, err.Error())
		case errors.Is(err, errLocalLoginOff):
			problem(w, 403, err.Error())
		default:
			s.fail(w, r, err)
		}
		return
	}
	ok, limited := s.loginSecondStep(w, r, p, body.TOTP)
	if !ok {
		return
	}
	var raw string
	err = s.st.Tx(r.Context(), func(tx *store.Tx) error {
		var err error
		if raw, err = s.auth.CreateSession(r.Context(), tx, p, ri.IP, ri.UA); err != nil {
			return err
		}
		if limited {
			if err := s.auth.LimitSession(r.Context(), tx, p.SessionHash, true); err != nil {
				return err
			}
			p.SetupOnly = true
		}
		ri.Principal = p
		e := s.ev(r, "auth.login", "principal/"+p.Name, "")
		e.AuthMethod = "password"
		if s.totpInfo(r.Context(), p)["enabled"] == true {
			e.AuthMethod = "password+totp"
		}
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
	TOTP      map[string]any  `json:"totp,omitempty"`
}

func (s *Server) meResponse(p *auth.Principal) meResp {
	return meResp{Principal: p, CSRF: p.CSRF, Can: map[string]bool{
		"read": p.CanAny(auth.PermRead), "reveal": p.CanAny(auth.PermReveal), "write": p.CanAny(auth.PermWrite),
		"admin": p.CanAny(auth.PermAdmin), "audit": p.CanAny(auth.PermAudit), "owner": p.IsOwner(),
	}}
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	m := s.meResponse(principal(r))
	if p := principal(r); p.Kind == "user" {
		m.TOTP = s.totpInfo(r.Context(), p)
	}
	writeJSON(w, 200, m)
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
	if _, err := s.auth.Login(r.Context(), p.Name, body.Current, info(r).IP); errors.Is(err, auth.ErrRateLimited) {
		problem(w, 429, err.Error())
		return
	} else if err != nil {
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
		"go": runtime.Version(), "tls": s.cfg.TLS.Enabled(), "mtls_listen": s.cfg.MTLSListen,
		"kv_allow_unencrypted": s.cfg.KV.AllowUnencrypted,
		"crypto": map[string]string{
			"at_rest":          crypto.AtRest,
			"tls_post_quantum": s.cfg.TLS.PostQuantum,
			"tls_key_exchange": "X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 (hybrid ML-KEM)",
			"password_hashing": "argon2id",
			"token_hashing":    "SHA-256 of 256-bit random secrets",
		}}
	if principal(r).Can(auth.PermAdmin, "principals") { // instance admins only
		out["master_key_id"] = s.kr.ID()
		out["master_key_source"] = crypto.KeySource(s.cfg.MasterKey) // file, env, cred or dpapi: never the path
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
	me := principal(r)
	out := map[string]any{}

	// Project data is counted only in the environments the caller can see, so
	// one project's client learns nothing about another project's size.
	rows, err := s.st.R.QueryContext(ctx, `SELECT p.id, p.name, e.id, e.name FROM projects p
		LEFT JOIN environments e ON e.project_id = p.id`)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	projects := map[int64]bool{}
	envIDs := []any{}
	for rows.Next() {
		var pid int64
		var pname string
		var eid sql.NullInt64
		var ename sql.NullString
		if err := rows.Scan(&pid, &pname, &eid, &ename); err != nil {
			rows.Close()
			s.fail(w, r, err)
			return
		}
		if !me.Sees(projectResource(pname)) {
			continue
		}
		projects[pid] = true
		if eid.Valid && me.Sees(envResource(pname, ename.String)) {
			envIDs = append(envIDs, eid.Int64)
		}
	}
	rows.Close()
	out["projects"], out["envs"] = int64(len(projects)), int64(len(envIDs))
	in := "-1"
	if len(envIDs) > 0 {
		in = strings.TrimSuffix(strings.Repeat("?,", len(envIDs)), ",")
	}
	byEnv := map[string]string{
		"configs":     "SELECT COUNT(*) FROM config_files WHERE env_id IN (" + in + ")",
		"collections": "SELECT COUNT(*) FROM collections WHERE env_id IN (" + in + ")",
		"keys": `SELECT COUNT(*) FROM kv JOIN collections c ON c.id = kv.coll_id WHERE c.env_id IN (` + in + `)
			AND (kv.expires_at IS NULL OR kv.expires_at > ?)`,
		"expiring_1h": `SELECT COUNT(*) FROM kv JOIN collections c ON c.id = kv.coll_id WHERE c.env_id IN (` + in + `)
			AND kv.expires_at > ? AND kv.expires_at <= ? + 3600000`,
	}
	for k, q := range byEnv {
		args := append([]any{}, envIDs...)
		switch k {
		case "keys":
			args = append(args, now)
		case "expiring_1h":
			args = append(args, now, now)
		}
		var n int64
		if err := s.st.R.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			s.fail(w, r, err)
			return
		}
		out[k] = n
	}

	// Instance-wide numbers only for those who may see the whole instance.
	global := map[string]string{}
	if me.Can(auth.PermAudit, "audit") {
		global["events_24h"] = "SELECT COUNT(*) FROM audit WHERE class = 'event' AND ts > ?1 - 86400000"
		global["reads_24h"] = "SELECT COALESCE(SUM(count), 0) FROM audit WHERE class = 'read' AND ts > ?1 - 86400000"
		global["denied_24h"] = "SELECT COALESCE(SUM(count), 0) FROM audit WHERE outcome = 'deny' AND ts > ?1 - 86400000"
	}
	if me.Can(auth.PermRead, "cert/*") {
		global["certs"] = "SELECT COUNT(*) FROM certificates WHERE source != 'ca'"
		global["certs_soon"] = "SELECT COUNT(*) FROM certificates WHERE source != 'ca' AND revoked_at IS NULL AND not_after > ?1 AND not_after <= ?1 + 2592000000"
		global["certs_expired"] = "SELECT COUNT(*) FROM certificates WHERE source != 'ca' AND revoked_at IS NULL AND not_after <= ?1"
	}
	for k, q := range global {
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
	if s.backups != nil && me.Can(auth.PermAdmin, backupResource) {
		out["backup"] = s.backups.Status(ctx)
	}
	if me.Can(auth.PermAudit, "audit") {
		recent, err := s.audit.List(ctx, audit.Query{Class: audit.ClassEvent, Limit: 8})
		if err != nil {
			s.fail(w, r, err)
			return
		}
		out["recent"] = recent
	}
	writeJSON(w, 200, out)
}
