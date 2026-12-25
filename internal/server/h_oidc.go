package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/crypto"
	"ceci/internal/store"
)

const oidcCookie = "ceci_oidc"

// oidcFlow is one sign-in in progress, between /start and /callback.
type oidcFlow struct {
	state, nonce, verifier string
	expires                time.Time
}

type oidcClient struct {
	mu       sync.Mutex
	provider *oidc.Provider
	flows    map[string]oidcFlow // cookie id -> flow
}

// oidcProvider discovers the provider on first use (and again after a
// failure), so CECI starts even when the provider is down.
func (s *Server) oidcProvider(ctx context.Context) (*oidc.Provider, error) {
	s.oidc.mu.Lock()
	defer s.oidc.mu.Unlock()
	if s.oidc.provider != nil {
		return s.oidc.provider, nil
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(oidc.ClientContext(dctx, s.oidcHTTP()), s.cfg.Auth.OIDC.Issuer)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the sign-in provider %s: %w", s.cfg.Auth.OIDC.Issuer, err)
	}
	s.oidc.provider = p
	return p, nil
}

func (s *Server) oidcHTTP() *http.Client {
	if s.oidcHTTPClient != nil {
		return s.oidcHTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// secretValue resolves env:VAR and file:/path; anything else is the value.
func secretValue(spec string) (string, error) {
	switch {
	case strings.HasPrefix(spec, "env:"):
		v := os.Getenv(strings.TrimPrefix(spec, "env:"))
		if v == "" {
			return "", fmt.Errorf("%s is empty", strings.TrimPrefix(spec, "env:"))
		}
		return v, nil
	case strings.HasPrefix(spec, "file:"):
		b, err := os.ReadFile(strings.TrimPrefix(spec, "file:"))
		return strings.TrimSpace(string(b)), err
	}
	return spec, nil
}

func (s *Server) oauthConfig(r *http.Request, p *oidc.Provider) (*oauth2.Config, error) {
	o := s.cfg.Auth.OIDC
	secret, err := secretValue(o.ClientSecret)
	if err != nil {
		return nil, fmt.Errorf("auth.oidc.client_secret: %w", err)
	}
	redirect := o.RedirectURL
	if redirect == "" {
		base := strings.TrimSuffix(s.cfg.PublicURL, "/")
		if base == "" {
			scheme := "http"
			if info(r).Secure {
				scheme = "https"
			}
			base = scheme + "://" + r.Host
		}
		redirect = base + "/v1/auth/oidc/callback"
	}
	return &oauth2.Config{ClientID: o.ClientID, ClientSecret: secret, Endpoint: p.Endpoint(), RedirectURL: redirect, Scopes: o.Scopes}, nil
}

// handleAuthMethods tells the login page which ways to sign in exist.
func (s *Server) handleAuthMethods(w http.ResponseWriter, r *http.Request) {
	var passkeys bool // whether anyone added one: no button that cannot work
	if err := s.st.R.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM passkeys)").Scan(&passkeys); err != nil {
		s.fail(w, r, err)
		return
	}
	passkeysOn, _ := s.feature("passkeys")
	out := map[string]any{"local": s.cfg.Auth.LocalLoginEnabled(), "oidc": nil, "passkeys": passkeys && passkeysOn}
	if o := s.cfg.Auth.OIDC; o.Enabled {
		out["oidc"] = map[string]string{"name": o.Name, "start": "/v1/auth/oidc/start"}
	}
	writeJSON(w, 200, out)
}

// handleOIDCStart sends the browser to the provider, with state, nonce and PKCE.
func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Auth.OIDC.Enabled {
		problem(w, 404, "single sign-on is not set up")
		return
	}
	p, err := s.oidcProvider(r.Context())
	if err != nil {
		s.oidcPage(w, r, 502, err.Error())
		return
	}
	oc, err := s.oauthConfig(r, p)
	if err != nil {
		s.oidcPage(w, r, 500, err.Error())
		return
	}
	id := crypto.RandomToken(24)
	f := oidcFlow{state: crypto.RandomToken(24), nonce: crypto.RandomToken(24), verifier: oauth2.GenerateVerifier(),
		expires: time.Now().Add(10 * time.Minute)}
	s.oidc.mu.Lock()
	for k, v := range s.oidc.flows { // drop abandoned sign-ins
		if time.Now().After(v.expires) {
			delete(s.oidc.flows, k)
		}
	}
	if len(s.oidc.flows) > 10000 {
		s.oidc.mu.Unlock()
		problem(w, 503, "too many sign-ins in progress, try again in a few minutes")
		return
	}
	s.oidc.flows[id] = f
	s.oidc.mu.Unlock()
	// Lax: the provider sends the browser back with a top-level GET.
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: id, Path: "/v1/auth/oidc", HttpOnly: true,
		Secure: info(r).Secure, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	http.Redirect(w, r, oc.AuthCodeURL(f.state, oidc.Nonce(f.nonce), oauth2.S256ChallengeOption(f.verifier)), http.StatusFound)
}

type oidcClaims struct {
	Subject       string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified *bool  `json:"email_verified"`
	Name          string `json:"name"`
	Nonce         string `json:"nonce"`
}

// handleOIDCCallback finishes the sign-in: checks state, exchanges the code
// (with the PKCE verifier), verifies the ID token and its nonce, applies the
// domain and group rules, finds or creates the user and starts a session.
func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	o := s.cfg.Auth.OIDC
	if !o.Enabled {
		problem(w, 404, "single sign-on is not set up")
		return
	}
	q := r.URL.Query()
	deny := func(status int, reason, who string) {
		s.metrics.deny("login")
		e := s.ev(r, "auth.login", "principal/"+who, "")
		e.ActorName, e.AuthMethod, e.Outcome, e.Reason = who, "oidc", audit.OutcomeDeny, reason
		s.audit.Log(r.Context(), e)
		s.oidcPage(w, r, status, reason)
	}
	c, err := r.Cookie(oidcCookie)
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/v1/auth/oidc", MaxAge: -1})
	if err != nil {
		deny(400, "the sign-in expired or was started in another browser; try again", "")
		return
	}
	s.oidc.mu.Lock()
	f, ok := s.oidc.flows[c.Value]
	delete(s.oidc.flows, c.Value) // single use
	s.oidc.mu.Unlock()
	if !ok || time.Now().After(f.expires) {
		deny(400, "the sign-in expired; try again", "")
		return
	}
	if e := q.Get("error"); e != "" {
		deny(401, "the provider refused the sign-in: "+e+" "+q.Get("error_description"), "")
		return
	}
	if q.Get("state") != f.state {
		deny(400, "the sign-in response does not match this browser (state); try again", "")
		return
	}
	p, err := s.oidcProvider(r.Context())
	if err != nil {
		s.oidcPage(w, r, 502, err.Error())
		return
	}
	oc, err := s.oauthConfig(r, p)
	if err != nil {
		s.oidcPage(w, r, 500, err.Error())
		return
	}
	ctx := oidc.ClientContext(r.Context(), s.oidcHTTP())
	tok, err := oc.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(f.verifier))
	if err != nil {
		deny(401, "the provider did not accept the sign-in code", "")
		s.log.Warn("oidc code exchange failed", "err", err)
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		deny(401, "the provider sent no ID token (is the openid scope configured?)", "")
		return
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: o.ClientID}).Verify(ctx, rawID)
	if err != nil {
		deny(401, "the ID token is not valid", "")
		s.log.Warn("oidc id token rejected", "err", err)
		return
	}
	var cl oidcClaims
	all := map[string]any{}
	if err := idt.Claims(&cl); err != nil || idt.Claims(&all) != nil {
		deny(401, "the ID token cannot be read", "")
		return
	}
	if cl.Nonce != f.nonce {
		deny(401, "the ID token was not issued for this sign-in (nonce)", "")
		return
	}
	// Groups may also come from the userinfo endpoint (some providers keep the ID token small).
	groups := claimStrings(all[o.GroupsClaim])
	if _, ok := all[o.GroupsClaim]; !ok {
		if ui, err := p.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil {
			extra := map[string]any{}
			if ui.Claims(&extra) == nil {
				groups = claimStrings(extra[o.GroupsClaim])
			}
		}
	}
	who := cl.Email
	if who == "" {
		who = cl.Subject
	}
	if len(o.AllowedDomains) > 0 {
		_, domain, _ := strings.Cut(strings.ToLower(cl.Email), "@")
		if cl.Email == "" || (cl.EmailVerified != nil && !*cl.EmailVerified) || !slices.Contains(lower(o.AllowedDomains), domain) {
			deny(403, "this account's e-mail address is not in an allowed domain", who)
			return
		}
	}
	if len(o.AllowedGroups) > 0 && !slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(o.AllowedGroups, g) }) {
		deny(403, "this account is not in a group that may use CECI", who)
		return
	}
	var bindings []auth.Binding
	for _, g := range groups {
		for _, b := range o.GroupBindings[g] {
			bindings = append(bindings, auth.Binding{Role: b.Role, Scope: b.Scope})
		}
	}

	ri := info(r)
	var raw string
	var pr *auth.Principal
	err = s.st.Tx(r.Context(), func(tx *store.Tx) error {
		id, created, err := s.oidcUser(r.Context(), tx, o.Issuer, cl, all, o.UsernameClaim)
		if err != nil {
			return err
		}
		if err := auth.SetGroupBindings(r.Context(), tx, id, groups, bindings); err != nil {
			return errStatus(500, "group_bindings: %v", err)
		}
		if pr, err = s.auth.PrincipalIn(r.Context(), tx, id); err != nil {
			return errStatus(403, "this account is disabled in CECI")
		}
		if raw, err = s.auth.CreateSession(r.Context(), tx, pr, ri.IP, ri.UA); err != nil {
			return err
		}
		ri.Principal = pr
		e := s.ev(r, "auth.login", "principal/"+pr.Name, "")
		e.AuthMethod = "oidc"
		e.Detail = map[string]any{"issuer": o.Issuer, "subject": cl.Subject, "groups": groups, "created": created}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		var he *httpError
		if errors.As(err, &he) {
			deny(he.status, he.msg, who)
			return
		}
		s.fail(w, r, err)
		return
	}
	s.setSessionCookie(w, r, raw, int(s.cfg.Auth.SessionTTL.D().Seconds()))
	// The session cookie is SameSite=Strict, and this response ends a redirect
	// chain that started at the provider, so the browser would not send it
	// with a server-side redirect. A page of our own moves on instead.
	s.oidcPage(w, r, 200, "")
}

// oidcUser finds the user linked to issuer+subject, or creates one. Accounts
// are never linked by name or e-mail: that would let anyone who can choose a
// name at the provider take over a CECI user.
func (s *Server) oidcUser(ctx context.Context, tx *store.Tx, issuer string, cl oidcClaims, all map[string]any, usernameClaim string) (int64, bool, error) {
	if cl.Subject == "" {
		return 0, false, errStatus(401, "the ID token has no subject")
	}
	lookup := issuer + "|" + cl.Subject
	var id int64
	err := tx.QueryRowContext(ctx, "SELECT principal_id FROM credentials WHERE kind = 'oidc' AND lookup = ?", lookup).Scan(&id)
	if err == nil {
		if cl.Name != "" {
			_, _ = tx.ExecContext(ctx, "UPDATE principals SET display_name = ? WHERE id = ?", cl.Name, id)
		}
		return id, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	name := pickUsername(cl, all, usernameClaim)
	display := cl.Name
	if display == "" {
		display = cl.Email
	}
	for i := 0; ; i++ {
		try := name
		if i > 0 { // the name is taken: add a short stable suffix
			sum := sha256.Sum256([]byte(lookup))
			try = fmt.Sprintf("%s-%s", truncateName(name, 50), hex.EncodeToString(sum[:])[:4+i])
		}
		id, err = auth.CreatePrincipal(ctx, tx, "user", try, display, "", nil)
		if err == nil {
			break
		}
		if !strings.Contains(err.Error(), "already exists") || i > 4 {
			return 0, false, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO credentials(principal_id, kind, lookup, secret_hash, name, created_at)
		VALUES(?, 'oidc', ?, '', ?, ?)`, id, lookup, issuer, store.Now()); err != nil {
		return 0, false, err
	}
	return id, true, nil
}

var badNameChars = regexp.MustCompile(`[^a-zA-Z0-9._@-]+`)

func pickUsername(cl oidcClaims, all map[string]any, claim string) string {
	cands := []string{}
	if claim != "" {
		if v, ok := all[claim].(string); ok {
			cands = append(cands, v)
		}
	}
	if v, ok := all["preferred_username"].(string); ok {
		cands = append(cands, v)
	}
	cands = append(cands, cl.Email, "user-"+cl.Subject)
	for _, c := range cands {
		c = strings.Trim(badNameChars.ReplaceAllString(c, "-"), "-._@")
		if c != "" && auth.ValidName(truncateName(c, 64)) {
			return truncateName(c, 64)
		}
	}
	sum := sha256.Sum256([]byte(cl.Subject))
	return "user-" + hex.EncodeToString(sum[:6])
}

func truncateName(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func claimStrings(v any) []string {
	out := []string{}
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, strings.TrimPrefix(s, "/")) // Keycloak sends "/group"
			}
		}
	case string:
		for _, s := range strings.FieldsFunc(x, func(r rune) bool { return r == ',' || r == ' ' }) {
			out = append(out, strings.TrimPrefix(s, "/"))
		}
	}
	return out
}

func lower(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	return out
}

// oidcPage is a small page of our own: on success it moves the browser on to
// the app; on failure it says what went wrong and links back to the login.
func (s *Server) oidcPage(w http.ResponseWriter, r *http.Request, status int, problemText string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if problemText == "" {
		fmt.Fprint(w, `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=/">`+
			`<title>Signed in</title><p>Signed in. <a href="/">Continue to CECI</a></p>`)
		return
	}
	fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><title>Sign-in failed</title>`+
		`<p><b>Sign-in failed:</b> %s</p><p><a href="/login?sso_error=%s">Back to the sign-in page</a></p>`,
		html.EscapeString(problemText), url.QueryEscape(problemText))
}
