package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/crypto"
	"ceci/internal/store"
)

// Two-factor sign-in (TOTP) for users who sign in with a CECI password.

type totpRow struct {
	secret   string
	enabled  bool
	lastStep int64
	recovery []string
}

func totpAAD(pid int64) []byte { return []byte(fmt.Sprintf("totp/%d", pid)) }

func (s *Server) loadTOTP(ctx context.Context, q store.Querier, pid int64) (*totpRow, error) {
	var ct, dek []byte
	var rec string
	t := &totpRow{}
	err := q.QueryRowContext(ctx, "SELECT secret, dek, enabled, last_step, recovery FROM totp WHERE principal_id = ?", pid).
		Scan(&ct, &dek, &t.enabled, &t.lastStep, &rec)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b, err := s.kr.Open(ct, dek, totpAAD(pid))
	if err != nil {
		return nil, err
	}
	t.secret = string(b)
	_ = json.Unmarshal([]byte(rec), &t.recovery)
	return t, nil
}

// checkSecondFactor accepts a current code (once) or an unused recovery code.
// It returns how it was accepted: "totp" or "recovery". It reads the row
// again inside tx (an IMMEDIATE transaction, so writers are serialised) and
// only succeeds if its update changed it: two sign-ins sending the same code
// at the same moment cannot both pass.
func (s *Server) checkSecondFactor(ctx context.Context, tx *store.Tx, pid int64, code string) (string, bool) {
	t, err := s.loadTOTP(ctx, tx, pid)
	if err != nil || t == nil || !t.enabled {
		return "", false
	}
	if st, ok := auth.VerifyTOTP(t.secret, code, time.Now(), t.lastStep); ok {
		res, err := tx.ExecContext(ctx, "UPDATE totp SET last_step = ? WHERE principal_id = ? AND last_step < ?", st, pid, st)
		return "totp", err == nil && oneRow(res)
	}
	h := auth.RecoveryHash(code)
	if i := slices.Index(t.recovery, h); i >= 0 {
		old, _ := json.Marshal(t.recovery)
		left, _ := json.Marshal(slices.Delete(slices.Clone(t.recovery), i, i+1))
		res, err := tx.ExecContext(ctx, "UPDATE totp SET recovery = ? WHERE principal_id = ? AND recovery = ?", string(left), pid, string(old))
		return "recovery", err == nil && oneRow(res)
	}
	return "", false
}

func oneRow(res sql.Result) bool {
	n, err := res.RowsAffected()
	return err == nil && n == 1
}

// totpProblem answers 401 and tells the login page to ask for a code.
func totpProblem(w http.ResponseWriter, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(401)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": "Unauthorized", "status": 401,
		"detail": detail, "totp_required": true})
}

// setupOnlyAllowed are the paths a session that must first set up two-factor
// sign-in may use.
func setupOnlyAllowed(path string) bool {
	return path == "/v1/auth/me" || path == "/v1/auth/logout" || path == "/v1/info" || path == "/v1/auth/methods" ||
		path == "/v1/auth/totp" || strings.HasPrefix(path, "/v1/auth/totp/")
}

// passwordUser returns the signed-in session user, or answers why not.
func (s *Server) passwordUser(w http.ResponseWriter, r *http.Request) (*auth.Principal, bool) {
	p := principal(r)
	if p.Method != "session" || p.Kind != "user" {
		problem(w, 400, "two-factor sign-in is set up by a person signed in to the web app")
		return nil, false
	}
	var n int
	_ = s.st.R.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM credentials WHERE principal_id = ? AND kind = 'password'", p.ID).Scan(&n)
	if n == 0 {
		problem(w, 400, "you sign in through single sign-on: use your provider's two-factor sign-in")
		return nil, false
	}
	return p, true
}

func (s *Server) checkPassword(ctx context.Context, p *auth.Principal, pw string) bool {
	var hash string
	if err := s.st.R.QueryRowContext(ctx, "SELECT secret_hash FROM credentials WHERE principal_id = ? AND kind = 'password'", p.ID).Scan(&hash); err != nil {
		return false
	}
	ok, err := crypto.VerifyPassword(hash, pw)
	return err == nil && ok
}

// confirmPassword asks for the password again and answers the request itself
// when it is wrong. Wrong ones count like failed sign-ins, so a stolen session
// cannot be used to guess it.
func (s *Server) confirmPassword(w http.ResponseWriter, r *http.Request, p *auth.Principal, password string) bool {
	g := s.newGuess(w, r, p)
	if g == nil {
		return false
	}
	if !s.checkPassword(r.Context(), p, password) {
		problem(w, 403, "wrong password")
		return false
	}
	g.Good()
	return true
}

// newGuess starts a try at p's password or code. It answers the request
// itself and returns nil when there were too many.
func (s *Server) newGuess(w http.ResponseWriter, r *http.Request, p *auth.Principal) *auth.Guess {
	g := s.auth.NewGuess(r.Context(), p.Name, info(r).IP)
	if g == nil {
		problem(w, 429, auth.ErrRateLimited.Error())
	}
	return g
}

// wrongCode reports whether err says that the code was wrong.
func wrongCode(err error) bool {
	var he *httpError
	return errors.As(err, &he) && he.status == 403
}

func (s *Server) handleTOTPStatus(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	t, err := s.loadTOTP(r.Context(), s.st.R, p.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := map[string]any{"enabled": t != nil && t.enabled, "required": s.cfg.Auth.TOTP == "required", "recovery_left": 0}
	if t != nil && t.enabled {
		out["recovery_left"] = len(t.recovery)
	}
	writeJSON(w, 200, out)
}

// handleTOTPSetup makes a new secret (not active until a code confirms it).
func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.passwordUser(w, r)
	if !ok {
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.confirmPassword(w, r, p, in.Password) {
		return
	}
	if t, _ := s.loadTOTP(r.Context(), s.st.R, p.ID); t != nil && t.enabled {
		problem(w, 409, "two-factor sign-in is already on; turn it off first to change the app")
		return
	}
	secret := auth.NewTOTPSecret()
	ct, dek, err := s.kr.Seal([]byte(secret), totpAAD(p.ID))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if _, err := s.st.W.ExecContext(r.Context(), `INSERT INTO totp(principal_id, secret, dek, created_at) VALUES(?,?,?,?)
		ON CONFLICT(principal_id) DO UPDATE SET secret = excluded.secret, dek = excluded.dek, enabled = 0, last_step = 0,
		recovery = '[]', created_at = excluded.created_at, enabled_at = NULL`, p.ID, ct, dek, store.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]string{"secret": secret, "uri": auth.TOTPURI("CECI", p.Name, secret)})
}

// handleTOTPEnable turns it on once a code from the app matches, and shows
// the recovery codes once.
func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	p, ok := s.passwordUser(w, r)
	if !ok {
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var codes []string
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		t, err := s.loadTOTP(r.Context(), tx, p.ID)
		if err != nil {
			return err
		}
		if t == nil {
			return errStatus(400, "start with setup first")
		}
		if t.enabled {
			return errStatus(409, "two-factor sign-in is already on")
		}
		st, ok := auth.VerifyTOTP(t.secret, in.Code, time.Now(), 0)
		if !ok {
			return errStatus(400, "that code does not match: check the time on your phone and try the next code")
		}
		var hashes []string
		codes, hashes = auth.NewRecoveryCodes(10)
		b, _ := json.Marshal(hashes)
		if _, err := tx.ExecContext(r.Context(), "UPDATE totp SET enabled = 1, last_step = ?, recovery = ?, enabled_at = ? WHERE principal_id = ?",
			st, string(b), store.Now(), p.ID); err != nil {
			return err
		}
		if p.SetupOnly {
			if err := s.auth.LimitSession(r.Context(), tx, p.SessionHash, false); err != nil {
				return err
			}
		}
		return s.audit.LogTx(r.Context(), tx, s.ev(r, "auth.totp.enable", "principal/"+p.Name, ""))
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"enabled": true, "recovery_codes": codes})
}

// handleTOTPDisable needs the password and a current code.
func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	p, ok := s.passwordUser(w, r)
	if !ok {
		return
	}
	var in struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if s.cfg.Auth.TOTP == "required" {
		problem(w, 400, "two-factor sign-in is required on this CECI (auth.totp: required)")
		return
	}
	if !s.confirmPassword(w, r, p, in.Password) {
		return
	}
	g := s.newGuess(w, r, p)
	if g == nil {
		return
	}
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		t, err := s.loadTOTP(r.Context(), tx, p.ID)
		if err != nil {
			return err
		}
		if t == nil || !t.enabled {
			return errStatus(400, "two-factor sign-in is not on")
		}
		if _, ok := s.checkSecondFactor(r.Context(), tx, p.ID, in.Code); !ok {
			return errStatus(403, "wrong code")
		}
		if _, err := tx.ExecContext(r.Context(), "DELETE FROM totp WHERE principal_id = ?", p.ID); err != nil {
			return err
		}
		return s.audit.LogTx(r.Context(), tx, s.ev(r, "auth.totp.disable", "principal/"+p.Name, ""))
	})
	if !wrongCode(err) {
		g.Good()
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

// handleTOTPRecovery replaces the recovery codes (needs a current code).
func (s *Server) handleTOTPRecovery(w http.ResponseWriter, r *http.Request) {
	p, ok := s.passwordUser(w, r)
	if !ok {
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	g := s.newGuess(w, r, p)
	if g == nil {
		return
	}
	var codes []string
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		t, err := s.loadTOTP(r.Context(), tx, p.ID)
		if err != nil {
			return err
		}
		if t == nil || !t.enabled {
			return errStatus(400, "two-factor sign-in is not on")
		}
		if st, ok := auth.VerifyTOTP(t.secret, in.Code, time.Now(), t.lastStep); !ok {
			return errStatus(403, "wrong code")
		} else if res, err := tx.ExecContext(r.Context(), "UPDATE totp SET last_step = ? WHERE principal_id = ? AND last_step < ?", st, p.ID, st); err != nil {
			return err
		} else if !oneRow(res) {
			return errStatus(403, "wrong code")
		}
		var hashes []string
		codes, hashes = auth.NewRecoveryCodes(10)
		b, _ := json.Marshal(hashes)
		if _, err := tx.ExecContext(r.Context(), "UPDATE totp SET recovery = ? WHERE principal_id = ?", string(b), p.ID); err != nil {
			return err
		}
		return s.audit.LogTx(r.Context(), tx, s.ev(r, "auth.totp.recovery_codes", "principal/"+p.Name, ""))
	})
	if !wrongCode(err) {
		g.Good()
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"recovery_codes": codes})
}

// loginSecondStep runs after the password was right. It returns false when
// it answered the request (code needed or wrong); limited reports whether
// the session may only set up two-factor sign-in.
func (s *Server) loginSecondStep(w http.ResponseWriter, r *http.Request, p *auth.Principal, code string) (ok, limited bool) {
	t, err := s.loadTOTP(r.Context(), s.st.R, p.ID)
	if err != nil {
		s.fail(w, r, err)
		return false, false
	}
	if t == nil || !t.enabled {
		return true, s.cfg.Auth.TOTP == "required"
	}
	if strings.TrimSpace(code) == "" {
		totpProblem(w, "enter the code from your authenticator app")
		return false, false
	}
	g := s.newGuess(w, r, p)
	if g == nil {
		return false, false
	}
	var how string
	err = s.st.Tx(r.Context(), func(tx *store.Tx) error {
		var good bool
		if how, good = s.checkSecondFactor(r.Context(), tx, p.ID, code); !good {
			return errStatus(401, "wrong code")
		}
		return nil
	})
	if err != nil {
		s.metrics.deny("login")
		e := s.ev(r, "auth.login", "principal/"+p.Name, "")
		e.ActorName, e.AuthMethod, e.Outcome, e.Reason = p.Name, "password+totp", audit.OutcomeDeny, "wrong two-factor code"
		s.audit.Log(r.Context(), e)
		totpProblem(w, "wrong code: use the newest code from your app, or a recovery code")
		return false, false
	}
	g.Good()
	if how == "recovery" {
		e := s.ev(r, "auth.totp.recovery_used", "principal/"+p.Name, "")
		e.ActorID, e.ActorName = p.ID, p.Name
		s.audit.Log(r.Context(), e)
	}
	return true, false
}

// totpInfo is the TOTP part of /v1/auth/me.
func (s *Server) totpInfo(ctx context.Context, p *auth.Principal) map[string]any {
	out := map[string]any{"required": s.cfg.Auth.TOTP == "required", "enabled": false}
	if t, err := s.loadTOTP(ctx, s.st.R, p.ID); err == nil && t != nil && t.enabled {
		out["enabled"] = true
	}
	return out
}
