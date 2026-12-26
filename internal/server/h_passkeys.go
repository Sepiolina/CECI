package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/crypto"
	"ceci/internal/store"
)

// Passkeys (WebAuthn) for users who have a CECI password. The password stays
// as the way back in. A passkey sign-in needs user verification (fingerprint,
// face or PIN), so it counts as both steps and asks for no TOTP code.

const (
	passkeyCookie   = "ceci_passkey"
	passkeyTimeout  = 5 * time.Minute
	maxPasskeys     = 20 // per user
	maxPasskeyFlows = 10000
	maxFlowsPerIP   = 200 // so one address cannot use them all up
)

// passkeyFlow is one browser ceremony in progress, between start and finish.
type passkeyFlow struct {
	origin  string
	ip      string
	session webauthn.SessionData
	expires time.Time
	// Adding a passkey only: the signed-in session that started it, and the name.
	sessionHash string
	name        string
}

type passkeyFlows struct {
	mu sync.Mutex
	m  map[string]passkeyFlow // cookie id -> flow
}

// passkeyUser is a principal the way the webauthn library wants to see it.
type passkeyUser struct {
	id     int64
	name   string
	handle []byte
	creds  []webauthn.Credential
}

func (u *passkeyUser) WebAuthnID() []byte                         { return u.handle }
func (u *passkeyUser) WebAuthnName() string                       { return u.name }
func (u *passkeyUser) WebAuthnDisplayName() string                { return u.name }
func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// passkeyRP checks the web address the browser says it is at and returns the
// relying party for it. The address comes from the page, so it is right behind
// any proxy. It needs no trust: the browser signs the real one, which must be
// the same, and at sign-in it must also be the one the passkey was added at.
func passkeyRP(origin string) (*webauthn.WebAuthn, string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Scheme+"://"+u.Host != origin || strings.ToLower(origin) != origin {
		return nil, "", errStatus(400, "origin must be the address CECI is open at, like https://ceci.example.com")
	}
	host := u.Hostname()
	if _, err := netip.ParseAddr(host); err == nil {
		return nil, "", errStatus(400, "browsers allow passkeys only at a name, not at an IP address: open CECI at its host name (or localhost)")
	}
	local := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return nil, "", errStatus(400, "browsers allow passkeys only over HTTPS (or at localhost)")
	}
	t := webauthn.TimeoutConfig{Enforce: true, Timeout: passkeyTimeout, TimeoutUVD: passkeyTimeout}
	wa, err := webauthn.New(&webauthn.Config{RPID: host, RPDisplayName: "CECI", RPOrigins: []string{origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementRequired, RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification: protocol.VerificationRequired},
		Timeouts: webauthn.TimeoutsConfig{Login: t, Registration: t}})
	if err != nil {
		return nil, "", errStatus(400, "passkeys do not work at %s: %v", host, err)
	}
	return wa, origin, nil
}

func (s *Server) startPasskeyFlow(w http.ResponseWriter, r *http.Request, f passkeyFlow) error {
	id := crypto.RandomToken(24)
	f.expires, f.ip = time.Now().Add(passkeyTimeout), info(r).IP
	same := 0
	s.passkeys.mu.Lock()
	defer s.passkeys.mu.Unlock()
	for k, v := range s.passkeys.m { // drop abandoned ones
		if time.Now().After(v.expires) {
			delete(s.passkeys.m, k)
		} else if v.ip == f.ip {
			same++
		}
	}
	if same >= maxFlowsPerIP {
		return errStatus(429, "too many passkey sign-ins started from your address, try again in a few minutes")
	}
	if len(s.passkeys.m) >= maxPasskeyFlows {
		return errStatus(503, "too many sign-ins in progress, try again in a few minutes")
	}
	s.passkeys.m[id] = f
	http.SetCookie(w, &http.Cookie{Name: passkeyCookie, Value: id, Path: "/v1/auth", HttpOnly: true,
		Secure: info(r).Secure, SameSite: http.SameSiteStrictMode, MaxAge: int(passkeyTimeout.Seconds())})
	return nil
}

// takePasskeyFlow returns this browser's flow and forgets it: single use.
func (s *Server) takePasskeyFlow(w http.ResponseWriter, r *http.Request) (passkeyFlow, bool) {
	c, err := r.Cookie(passkeyCookie)
	if err != nil {
		return passkeyFlow{}, false
	}
	http.SetCookie(w, &http.Cookie{Name: passkeyCookie, Path: "/v1/auth", MaxAge: -1})
	s.passkeys.mu.Lock()
	defer s.passkeys.mu.Unlock()
	f, ok := s.passkeys.m[c.Value]
	delete(s.passkeys.m, c.Value)
	return f, ok && time.Now().Before(f.expires)
}

// loadPasskeyUser loads a user with the passkeys added at origin.
func loadPasskeyUser(ctx context.Context, q store.Querier, pid int64, origin string) (*passkeyUser, error) {
	u := &passkeyUser{id: pid}
	if err := q.QueryRowContext(ctx, "SELECT name, passkey_handle FROM principals WHERE id = ?", pid).Scan(&u.name, &u.handle); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT cred_id, public_key, aaguid, transports, flags, sign_count
		FROM passkeys WHERE principal_id = ? AND origin = ?`, pid, origin)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c webauthn.Credential
		var transports string
		var flags uint8
		if err := rows.Scan(&c.ID, &c.PublicKey, &c.Authenticator.AAGUID, &transports, &flags, &c.Authenticator.SignCount); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(transports), &c.Transport)
		c.Flags = webauthn.NewCredentialFlags(protocol.AuthenticatorFlags(flags))
		u.creds = append(u.creds, c)
	}
	return u, rows.Err()
}

// passkeyReason is what the library says went wrong, without its debug part.
func passkeyReason(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) {
		return pe.Details
	}
	return err.Error()
}

func (s *Server) logPasskeyError(msg string, err error) {
	var pe *protocol.Error
	debug := ""
	if errors.As(err, &pe) {
		debug = pe.DevInfo
	}
	s.log.Warn(msg, "err", err, "debug", debug)
}

func readPasskeyResponse(r *http.Request) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r.Body, 256<<10))
}

// ---- signing in ----

func (s *Server) handlePasskeyLoginStart(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Origin string `json:"origin"` // location.origin
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	wa, origin, err := passkeyRP(in.Origin)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	opts, sess, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err == nil {
		err = s.startPasskeyFlow(w, r, passkeyFlow{origin: origin, session: *sess})
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, opts)
}

func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	ri := info(r)
	who := "" // known once the passkey is found
	deny := func(status int, msg, reason string) {
		s.metrics.deny("login")
		e := s.ev(r, "auth.login", "principal/"+who, "")
		e.ActorName, e.AuthMethod, e.Outcome, e.Reason = who, "passkey", audit.OutcomeDeny, reason
		s.audit.Log(r.Context(), e)
		problem(w, status, msg)
	}
	limitKey := "ip:" + ri.IP
	if !s.auth.Allowed(limitKey) {
		deny(429, auth.ErrRateLimited.Error(), auth.ErrRateLimited.Error())
		return
	}
	f, ok := s.takePasskeyFlow(w, r)
	if !ok || f.sessionHash != "" {
		problem(w, 400, "the sign-in expired; try again")
		return
	}
	wa, _, err := passkeyRP(f.origin)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body, err := readPasskeyResponse(r)
	if err != nil {
		s.fail(w, r, errStatus(400, "cannot read the request"))
		return
	}
	resp, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		s.auth.Failed(limitKey)
		deny(400, "the browser's answer cannot be read", passkeyReason(err))
		return
	}

	// Find the passkey by its id, at this address, with the user it names.
	var keyID, pid int64
	var keyName string
	var before uint32
	err = s.st.R.QueryRowContext(r.Context(), `SELECT k.id, k.name, k.sign_count, p.id, p.name FROM passkeys k
		JOIN principals p ON p.id = k.principal_id
		WHERE k.cred_id = ? AND k.origin = ? AND p.passkey_handle = ? AND p.disabled = 0 AND p.kind = 'user'`,
		resp.RawID, f.origin, resp.Response.UserHandle).Scan(&keyID, &keyName, &before, &pid, &who)
	if errors.Is(err, sql.ErrNoRows) {
		s.auth.Failed(limitKey)
		deny(401, "CECI does not know this passkey: it may have been removed. Sign in with your password", "unknown passkey")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	user, err := loadPasskeyUser(r.Context(), s.st.R, pid, f.origin)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_, cred, err := wa.ValidatePasskeyLogin(func(_, _ []byte) (webauthn.User, error) { return user, nil }, f.session, resp)
	if err != nil {
		s.auth.Failed(limitKey)
		s.logPasskeyError("passkey sign-in refused", err)
		deny(401, "the passkey was not accepted; try again or use your password", passkeyReason(err))
		return
	}
	if cred.Authenticator.CloneWarning {
		// The counter of a hardware key went backwards: someone may have a copy.
		s.auth.Failed(limitKey)
		deny(401, "this passkey may have been copied: sign in with your password, remove it and add a new one", "signature counter went backwards")
		return
	}
	p, err := s.auth.PrincipalByID(r.Context(), pid)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.cfg.Auth.LocalLoginEnabled() && !p.IsOwner() {
		// The same rule as for passwords: only the owners' break-glass way in is left.
		deny(403, "passkey sign-in is turned off: use single sign-on", errLocalLoginOff.Error())
		return
	}
	var raw string
	err = s.st.Tx(r.Context(), func(tx *store.Tx) error {
		// Only if nothing changed since it was read: it was not removed, and
		// nobody else used the same counter value.
		res, err := tx.ExecContext(r.Context(), "UPDATE passkeys SET sign_count = ?, flags = ?, last_used_at = ? WHERE id = ? AND sign_count = ?",
			cred.Authenticator.SignCount, uint8(cred.Flags.ProtocolValue()), store.Now(), keyID, before)
		if err != nil {
			return err
		}
		if !oneRow(res) {
			return errStatus(401, "the passkey was removed or used at the same moment; try again")
		}
		if raw, err = s.auth.CreateSession(r.Context(), tx, p, ri.IP, ri.UA); err != nil {
			return err
		}
		ri.Principal = p
		e := s.ev(r, "auth.login", "principal/"+p.Name, "")
		e.AuthMethod = "passkey"
		e.Detail = map[string]any{"passkey": keyName}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.setSessionCookie(w, r, raw, int(s.cfg.Auth.SessionTTL.D().Seconds()))
	writeJSON(w, 200, s.meResponse(p))
}

// ---- managing your own passkeys ----

// passkeyOwner returns the signed-in person, or answers why passkeys are not for them.
func (s *Server) passkeyOwner(w http.ResponseWriter, r *http.Request) (*auth.Principal, bool) {
	p := principal(r)
	if p.Method != "session" || p.Kind != "user" {
		problem(w, 400, "passkeys are managed by a person signed in to the web app")
		return nil, false
	}
	return p, true
}

type passkeyInfo struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Origin     string `json:"origin"`
	Synced     bool   `json:"synced"` // kept in a password manager or cloud account, not only on one device
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt *int64 `json:"last_used_at"`
}

func (s *Server) handleListPasskeys(w http.ResponseWriter, r *http.Request) {
	p, ok := s.passkeyOwner(w, r)
	if !ok {
		return
	}
	rows, err := s.st.R.QueryContext(r.Context(), `SELECT id, name, origin, flags, created_at, last_used_at
		FROM passkeys WHERE principal_id = ? ORDER BY id`, p.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []passkeyInfo{}
	for rows.Next() {
		var k passkeyInfo
		var flags uint8
		if err := rows.Scan(&k.ID, &k.Name, &k.Origin, &flags, &k.CreatedAt, &k.LastUsedAt); err != nil {
			s.fail(w, r, err)
			return
		}
		k.Synced = protocol.AuthenticatorFlags(flags).HasBackupState()
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, out)
}

func cleanPasskeyName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 64 || strings.ContainsFunc(name, func(c rune) bool { return c < ' ' }) {
		return "", errStatus(400, "give the passkey a name of up to 64 characters")
	}
	return name, nil
}

// handlePasskeyAddStart confirms it is really the user (password, and a code
// when two-factor sign-in is on: a passkey replaces both) and answers what the
// browser needs to make a passkey.
func (s *Server) handlePasskeyAddStart(w http.ResponseWriter, r *http.Request) {
	p, ok := s.passkeyOwner(w, r)
	if !ok {
		return
	}
	var in struct {
		Name     string `json:"name"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
		Origin   string `json:"origin"`
	}
	err := decode(r, &in)
	if err == nil {
		in.Name, err = cleanPasskeyName(in.Name)
	}
	var wa *webauthn.WebAuthn
	if err == nil {
		wa, in.Origin, err = passkeyRP(in.Origin)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var hasPassword bool
	var count int
	if err := s.st.R.QueryRowContext(r.Context(), `SELECT EXISTS(SELECT 1 FROM credentials WHERE principal_id = ?1 AND kind = 'password'),
		(SELECT COUNT(*) FROM passkeys WHERE principal_id = ?1)`, p.ID).Scan(&hasPassword, &count); err != nil {
		s.fail(w, r, err)
		return
	}
	if !hasPassword {
		problem(w, 400, "you sign in through single sign-on: use your provider's passkeys")
		return
	}
	if count >= maxPasskeys {
		problem(w, 400, "you have "+strconv.Itoa(count)+" passkeys, the most CECI keeps: remove one first")
		return
	}
	if !s.confirmUser(w, r, p, in.Password, in.TOTP) {
		return
	}

	var user *passkeyUser
	err = s.st.Tx(r.Context(), func(tx *store.Tx) error {
		handle := make([]byte, 64)
		_, _ = rand.Read(handle)
		if _, err := tx.ExecContext(r.Context(), "UPDATE principals SET passkey_handle = ? WHERE id = ? AND passkey_handle IS NULL", handle, p.ID); err != nil {
			return err
		}
		var err error
		user, err = loadPasskeyUser(r.Context(), tx, p.ID, in.Origin)
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	opts, sess, err := wa.BeginRegistration(user, webauthn.WithExclusions(webauthn.Credentials(user.creds).CredentialDescriptors()))
	if err == nil {
		err = s.startPasskeyFlow(w, r, passkeyFlow{origin: in.Origin, session: *sess, sessionHash: p.SessionHash, name: in.Name})
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, opts)
}

// confirmUser checks the password again, and a second-step code when the user
// has two-factor sign-in on. It answers the request itself when that fails.
func (s *Server) confirmUser(w http.ResponseWriter, r *http.Request, p *auth.Principal, password, code string) bool {
	if !s.confirmPassword(w, r, p, password) {
		return false
	}
	t, err := s.loadTOTP(r.Context(), s.st.R, p.ID)
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	if t == nil || !t.enabled {
		return true
	}
	g := s.newGuess(w, r, p)
	if g == nil {
		return false
	}
	err = s.st.Tx(r.Context(), func(tx *store.Tx) error {
		how, good := s.checkSecondFactor(r.Context(), tx, p.ID, code)
		if !good {
			return errStatus(403, "wrong code: use the newest code from your authenticator app, or a recovery code")
		}
		if how == "recovery" {
			return s.audit.LogTx(r.Context(), tx, s.ev(r, "auth.totp.recovery_used", "principal/"+p.Name, ""))
		}
		return nil
	})
	if !wrongCode(err) {
		g.Good()
	}
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	return true
}

func (s *Server) handlePasskeyAddFinish(w http.ResponseWriter, r *http.Request) {
	p, ok := s.passkeyOwner(w, r)
	if !ok {
		return
	}
	f, ok := s.takePasskeyFlow(w, r)
	if !ok || f.sessionHash == "" || f.sessionHash != p.SessionHash {
		problem(w, 400, "adding the passkey took too long; try again")
		return
	}
	wa, _, err := passkeyRP(f.origin)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	user, err := loadPasskeyUser(r.Context(), s.st.R, p.ID, f.origin)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body, err := readPasskeyResponse(r)
	if err != nil {
		s.fail(w, r, errStatus(400, "cannot read the request"))
		return
	}
	var cred *webauthn.Credential
	resp, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err == nil {
		cred, err = wa.CreateCredential(user, f.session, resp)
	}
	if err != nil {
		s.logPasskeyError("new passkey refused", err)
		problem(w, 400, "the passkey was not accepted: "+passkeyReason(err))
		return
	}
	k := passkeyInfo{Name: f.name, Origin: f.origin, Synced: cred.Flags.BackupState, CreatedAt: store.Now()}
	transports, _ := json.Marshal(cred.Transport)
	if cred.Transport == nil {
		transports = []byte("[]")
	}
	err = s.st.Tx(r.Context(), func(tx *store.Tx) error {
		var taken bool
		if err := tx.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM passkeys WHERE cred_id = ?)", cred.ID).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return errStatus(409, "this passkey is already in CECI")
		}
		res, err := tx.ExecContext(r.Context(), `INSERT INTO passkeys(principal_id, name, origin, cred_id, public_key, aaguid, transports, flags, sign_count, created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?)`, p.ID, k.Name, k.Origin, cred.ID, cred.PublicKey, cred.Authenticator.AAGUID, string(transports),
			uint8(cred.Flags.ProtocolValue()), cred.Authenticator.SignCount, k.CreatedAt)
		if err != nil {
			return err
		}
		if k.ID, err = res.LastInsertId(); err != nil {
			return err
		}
		e := s.ev(r, "auth.passkey.add", "principal/"+p.Name, "")
		e.Detail = map[string]any{"passkey": k.Name, "origin": k.Origin}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, k)
}

func (s *Server) handleRenamePasskey(w http.ResponseWriter, r *http.Request) {
	p, ok := s.passkeyOwner(w, r)
	if !ok {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	err := decode(r, &in)
	if err == nil {
		in.Name, err = cleanPasskeyName(in.Name)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.changePasskey(w, r, p, "auth.passkey.rename", map[string]any{"new_name": in.Name},
		"UPDATE passkeys SET name = ?3 WHERE id = ?1 AND principal_id = ?2", in.Name)
}

func (s *Server) handleDeletePasskey(w http.ResponseWriter, r *http.Request) {
	p, ok := s.passkeyOwner(w, r)
	if !ok {
		return
	}
	s.changePasskey(w, r, p, "auth.passkey.remove", map[string]any{}, "DELETE FROM passkeys WHERE id = ?1 AND principal_id = ?2")
}

// changePasskey runs query (with the passkey's id and its owner as ?1 and ?2)
// on one of p's own passkeys and records it.
func (s *Server) changePasskey(w http.ResponseWriter, r *http.Request, p *auth.Principal, action string, detail map[string]any, query string, args ...any) {
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		var name string
		err := tx.QueryRowContext(r.Context(), "SELECT name FROM passkeys WHERE id = ? AND principal_id = ?", id, p.ID).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			return errStatus(404, "passkey not found")
		} else if err != nil {
			return err
		}
		if _, err := tx.ExecContext(r.Context(), query, append([]any{id, p.ID}, args...)...); err != nil {
			return err
		}
		e := s.ev(r, action, "principal/"+p.Name, "")
		detail["passkey"] = name
		e.Detail = detail
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}
