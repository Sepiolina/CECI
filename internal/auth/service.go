package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"ceci/internal/crypto"
	"ceci/internal/store"
)

var (
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrRateLimited        = errors.New("too many failed attempts, try again later")
	ErrNotFound           = store.ErrNotFound
	nameRe                = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,63}$`)
)

const TokenPrefix = "ceci_pat_"

type Service struct {
	st         *store.Store
	sessionTTL time.Duration

	fmu      sync.Mutex
	failures map[string][]time.Time
	known    map[userAddress]time.Time // last sign-in
}

func NewService(st *store.Store, sessionTTL time.Duration) *Service {
	return &Service{st: st, sessionTTL: sessionTTL, failures: map[string][]time.Time{}, known: map[userAddress]time.Time{}}
}

func ValidName(n string) bool { return nameRe.MatchString(n) }

// PrincipalInfo is the stored view of a principal.
type PrincipalInfo struct {
	ID          int64     `json:"id"`
	Kind        string    `json:"kind"`
	Name        string    `json:"name"`
	DisplayName string    `json:"display_name"`
	Disabled    bool      `json:"disabled"`
	CreatedAt   int64     `json:"created_at"`
	Bindings    []Binding `json:"bindings"`
	// GroupBindings come from auth.oidc.group_bindings at the last sign-in;
	// they are replaced at every sign-in and cannot be edited here.
	GroupBindings []Binding `json:"group_bindings"`
	Groups        []string  `json:"groups"`
	HasPassword   bool      `json:"has_password"`
	OIDC          bool      `json:"oidc"`
}

// CreatePrincipal inserts a user or service with role bindings (and password for users).
func CreatePrincipal(ctx context.Context, tx *store.Tx, kind, name, display, password string, bindings []Binding) (int64, error) {
	if !ValidName(name) {
		return 0, fmt.Errorf("invalid name %q (letters, digits, . _ @ -)", name)
	}
	if kind != "user" && kind != "service" {
		return 0, errors.New("kind must be user or service")
	}
	now := store.Now()
	res, err := tx.ExecContext(ctx, "INSERT INTO principals(kind, name, display_name, created_at) VALUES(?,?,?,?)",
		kind, name, display, now)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return 0, fmt.Errorf("%q already exists", name)
		}
		return 0, err
	}
	id, _ := res.LastInsertId()
	if err := SetBindings(ctx, tx, id, bindings); err != nil {
		return 0, err
	}
	if password != "" {
		if err := SetPassword(ctx, tx, id, name, password); err != nil {
			return 0, err
		}
	}
	return id, nil
}

// SetBindings replaces the principal's own role bindings. Bindings that come
// from group mappings are left alone.
func SetBindings(ctx context.Context, tx *store.Tx, id int64, bindings []Binding) error {
	return setBindings(ctx, tx, id, "", bindings)
}

// SetGroupBindings records the principal's groups and replaces the role
// bindings that come from them.
func SetGroupBindings(ctx context.Context, tx *store.Tx, id int64, groups []string, bindings []Binding) error {
	if groups == nil {
		groups = []string{}
	}
	g, _ := json.Marshal(groups)
	if _, err := tx.ExecContext(ctx, "UPDATE principals SET groups = ? WHERE id = ?", string(g), id); err != nil {
		return err
	}
	return setBindings(ctx, tx, id, "group", bindings)
}

func setBindings(ctx context.Context, tx *store.Tx, id int64, source string, bindings []Binding) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM role_bindings WHERE principal_id = ? AND source = ?", id, source); err != nil {
		return err
	}
	for _, b := range bindings {
		if !ValidRole(b.Role) {
			if _, ok, err := PermsOfRole(ctx, tx, b.Role); err != nil {
				return err
			} else if !ok {
				return fmt.Errorf("unknown role %q", b.Role)
			}
		}
		if b.Scope == "" {
			b.Scope = "*"
		}
		b.Scope = NormalizeScope(b.Scope)
		if !ValidGlob(b.Scope) {
			return fmt.Errorf("invalid scope %q", b.Scope)
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO role_bindings(principal_id, role, scope, source) VALUES(?,?,?,?)",
			id, b.Role, b.Scope, source); err != nil {
			return err
		}
	}
	return nil
}

func ValidatePassword(pw string) error {
	if len(pw) < 10 {
		return errors.New("password must be at least 10 characters")
	}
	return nil
}

func SetPassword(ctx context.Context, tx *store.Tx, id int64, name, pw string) error {
	if err := ValidatePassword(pw); err != nil {
		return err
	}
	h := crypto.HashPassword(pw)
	_, err := tx.ExecContext(ctx, `INSERT INTO credentials(principal_id, kind, lookup, secret_hash, created_at)
		VALUES(?, 'password', ?, ?, ?) ON CONFLICT(kind, lookup) DO UPDATE SET secret_hash = excluded.secret_hash`,
		id, name, h, store.Now())
	if err != nil {
		return err
	}
	// Changing a password ends all other sessions.
	_, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE principal_id = ?", id)
	return err
}

func (s *Service) loadPrincipal(ctx context.Context, q store.Querier, id int64) (*Principal, error) {
	p := &Principal{ID: id}
	var disabled bool
	var groups string
	err := q.QueryRowContext(ctx, "SELECT kind, name, display_name, disabled, groups FROM principals WHERE id = ?", id).
		Scan(&p.Kind, &p.Name, &p.DisplayName, &disabled, &groups)
	if errors.Is(err, sql.ErrNoRows) || disabled {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(groups), &p.Groups)
	if p.Groups == nil {
		p.Groups = []string{}
	}
	if p.Bindings, err = loadBindings(ctx, q, id, ""); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(p.Bindings))
	for _, b := range p.Bindings {
		names = append(names, b.Role)
	}
	if p.custom, err = LoadRolePerms(ctx, q, names); err != nil {
		return nil, err
	}
	return p, nil
}

// PrincipalByID loads an enabled principal (used for mTLS).
func (s *Service) PrincipalByID(ctx context.Context, id int64) (*Principal, error) {
	return s.loadPrincipal(ctx, s.st.R, id)
}

// PrincipalIn loads an enabled principal through q (e.g. inside a transaction).
func (s *Service) PrincipalIn(ctx context.Context, q store.Querier, id int64) (*Principal, error) {
	return s.loadPrincipal(ctx, q, id)
}

// PrincipalByName loads an enabled principal by name.
func (s *Service) PrincipalByName(ctx context.Context, q store.Querier, name string) (*Principal, error) {
	var id int64
	if err := q.QueryRowContext(ctx, "SELECT id FROM principals WHERE name = ?", name).Scan(&id); err != nil {
		return nil, ErrNotFound
	}
	return s.loadPrincipal(ctx, q, id)
}

// loadBindings returns the principal's bindings: all of them when source is
// "", or only those of one source ("own" or "group").
func loadBindings(ctx context.Context, q store.Querier, id int64, source string) ([]Binding, error) {
	query := "SELECT role, scope FROM role_bindings WHERE principal_id = ?"
	args := []any{id}
	switch source {
	case "own":
		query += " AND source = ''"
	case "group":
		query += " AND source = 'group'"
	}
	rows, err := q.QueryContext(ctx, query+" ORDER BY id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Binding{}
	for rows.Next() {
		var b Binding
		if err := rows.Scan(&b.Role, &b.Scope); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

const failureWindow = 15 * time.Minute

// limitKey keeps a key short: anyone may send any user name.
func limitKey(key string) string { return truncate(key, 128) }

func (s *Service) checkRate(key string) bool {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	return s.underLimit(limitKey(key))
}

// underLimit is checkRate for a shortened key, with fmu held.
func (s *Service) underLimit(key string) bool {
	cut := time.Now().Add(-failureWindow)
	keep := s.failures[key][:0]
	for _, t := range s.failures[key] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(s.failures, key)
	} else {
		s.failures[key] = keep
	}
	return len(keep) < 10
}

// Allowed reports whether key (e.g. "fleet-ip:10.0.0.1") has had fewer
// than 10 failures in 15 minutes: the login limiter, for other endpoints.
func (s *Service) Allowed(key string) bool { return s.checkRate(key) }

// Failed records a failure for key.
func (s *Service) Failed(key string) { s.fail(key) }

func (s *Service) fail(key string) {
	key = limitKey(key)
	s.fmu.Lock()
	s.failures[key] = append(s.failures[key], time.Now())
	s.fmu.Unlock()
}

// Guess is one try at a password or a code. It counts as failed from the
// start, so tries made at the same time cannot get around the limit.
type Guess struct {
	s    *Service
	keys []string
	at   time.Time
}

// Good takes the try back: it was right, or was never checked.
func (g *Guess) Good() {
	g.s.fmu.Lock()
	defer g.s.fmu.Unlock()
	for _, k := range g.keys {
		ts := g.s.failures[k]
		if i := slices.IndexFunc(ts, g.at.Equal); i >= 0 {
			g.s.failures[k] = slices.Delete(ts, i, i+1)
		}
		if len(g.s.failures[k]) == 0 {
			delete(g.s.failures, k)
		}
	}
}

// NewGuess starts a try for the user name from ip, or returns nil when there
// were too many: 10 in 15 minutes from an address, or for a user. The second
// limit does not hold for an address the user signed in from before, so
// others cannot lock them out there by guessing.
func (s *Service) NewGuess(ctx context.Context, name, ip string) *Guess {
	g := &Guess{s: s, keys: []string{limitKey("ip:" + ip), limitKey("user:" + name)}, at: time.Now()}
	known := false
	if !s.checkRate(g.keys[1]) {
		if known = s.knownAddress(ctx, name, ip); !known {
			return nil
		}
	}
	s.fmu.Lock()
	defer s.fmu.Unlock()
	if !s.underLimit(g.keys[0]) || (!known && !s.underLimit(g.keys[1])) {
		return nil
	}
	for _, k := range g.keys {
		s.failures[k] = append(s.failures[k], g.at)
	}
	return g
}

// knownFor is how long an address stays known after a sign-in.
const knownFor = 30 * 24 * time.Hour

// knownAddress reports whether the user signed in from ip before: a session
// that did not end, or a sign-in since CECI started.
func (s *Service) knownAddress(ctx context.Context, name, ip string) bool {
	s.fmu.Lock()
	at, ok := s.known[userAddress{name, ip}]
	s.fmu.Unlock()
	if ok && time.Since(at) < knownFor {
		return true
	}
	err := s.st.R.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sessions s JOIN principals p ON p.id = s.principal_id
		WHERE p.name = ? AND s.ip = ? AND s.expires_at > ?)`, name, ip, store.Now()).Scan(&ok)
	return err == nil && ok
}

type userAddress struct{ name, ip string }

// Login checks a username/password. ip is used for rate limiting.
func (s *Service) Login(ctx context.Context, name, pw, ip string) (*Principal, error) {
	g := s.NewGuess(ctx, name, ip)
	if g == nil {
		return nil, ErrRateLimited
	}
	var id int64
	var hash string
	err := s.st.R.QueryRowContext(ctx, `SELECT c.principal_id, c.secret_hash FROM credentials c
		JOIN principals p ON p.id = c.principal_id
		WHERE c.kind = 'password' AND c.lookup = ? AND p.disabled = 0 AND p.kind = 'user'`, name).Scan(&id, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		crypto.DummyVerify(pw)
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		g.Good()
		return nil, err
	}
	ok, err := crypto.VerifyPassword(hash, pw)
	if err != nil || !ok {
		return nil, ErrInvalidCredentials
	}
	g.Good()
	return s.loadPrincipal(ctx, s.st.R, id)
}

// CreateSession stores a new session and returns the cookie value.
func (s *Service) CreateSession(ctx context.Context, tx *store.Tx, p *Principal, ip, ua string) (string, error) {
	raw := crypto.RandomToken(32)
	csrf := crypto.RandomToken(24)
	now := store.Now()
	_, err := tx.ExecContext(ctx, `INSERT INTO sessions(id_hash, principal_id, csrf, ip, user_agent, created_at, expires_at)
		VALUES(?,?,?,?,?,?,?)`, crypto.SHA256Hex([]byte(raw)), p.ID, csrf, ip, truncate(ua, 255), now,
		now+s.sessionTTL.Milliseconds())
	if err != nil {
		return "", err
	}
	p.Method, p.CSRF, p.SessionHash = "session", csrf, crypto.SHA256Hex([]byte(raw))
	s.fmu.Lock()
	s.known[userAddress{p.Name, ip}] = time.Now()
	s.fmu.Unlock()
	return raw, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (s *Service) SessionPrincipal(ctx context.Context, raw string) (*Principal, error) {
	h := crypto.SHA256Hex([]byte(raw))
	var id, exp int64
	var csrf string
	var limited bool
	err := s.st.R.QueryRowContext(ctx, "SELECT principal_id, csrf, expires_at, limited FROM sessions WHERE id_hash = ?", h).
		Scan(&id, &csrf, &exp, &limited)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && exp < store.Now()) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p, err := s.loadPrincipal(ctx, s.st.R, id)
	if err != nil {
		return nil, err
	}
	p.Method, p.CSRF, p.SessionHash, p.SetupOnly = "session", csrf, h, limited
	return p, nil
}

// LimitSession marks a session as only allowed to set up two-factor sign-in
// (limited=true), or lifts that (false).
func (s *Service) LimitSession(ctx context.Context, q store.Querier, hash string, limited bool) error {
	_, err := q.ExecContext(ctx, "UPDATE sessions SET limited = ? WHERE id_hash = ?", limited, hash)
	return err
}

func (s *Service) DeleteSession(ctx context.Context, tx *store.Tx, hash string) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE id_hash = ?", hash)
	return err
}

// TokenInfo is the public view of an API token.
type TokenInfo struct {
	ID            string   `json:"id"`
	PrincipalID   int64    `json:"principal_id"`
	PrincipalName string   `json:"principal_name"`
	Name          string   `json:"name"`
	Scopes        []string `json:"scopes"`
	ExpiresAt     *int64   `json:"expires_at"`
	LastUsedAt    *int64   `json:"last_used_at"`
	CreatedAt     int64    `json:"created_at"`
}

// CreateToken creates an API token and returns its full secret value (shown once).
func CreateToken(ctx context.Context, tx *store.Tx, principalID int64, name string, scopes []string, ttl time.Duration) (string, TokenInfo, error) {
	for i, sc := range scopes {
		sc = NormalizeScope(sc)
		if _, ok := ParseScope(sc); !ok {
			return "", TokenInfo{}, fmt.Errorf("invalid scope %q (use glob:perm, e.g. proj/shop/env/test/**:read)", sc)
		}
		scopes[i] = sc
	}
	if scopes == nil {
		scopes = []string{}
	}
	id := strings.ToLower(crypto.RandomToken(9))
	id = strings.NewReplacer("-", "x", "_", "y").Replace(id)
	secret := crypto.RandomToken(32)
	now := store.Now()
	var exp *int64
	if ttl > 0 {
		e := now + ttl.Milliseconds()
		exp = &e
	}
	sj, _ := json.Marshal(scopes)
	_, err := tx.ExecContext(ctx, `INSERT INTO credentials(principal_id, kind, lookup, secret_hash, name, scopes, expires_at, created_at)
		VALUES(?, 'token', ?, ?, ?, ?, ?, ?)`, principalID, id, crypto.SHA256Hex([]byte(secret)), name, string(sj), exp, now)
	if err != nil {
		return "", TokenInfo{}, err
	}
	return TokenPrefix + id + "_" + secret, TokenInfo{ID: id, PrincipalID: principalID, Name: name, Scopes: scopes,
		ExpiresAt: exp, CreatedAt: now}, nil
}

// TokenPrincipal authenticates a bearer token.
func (s *Service) TokenPrincipal(ctx context.Context, tok string) (*Principal, error) {
	rest, ok := strings.CutPrefix(tok, TokenPrefix)
	if !ok {
		return nil, ErrNotFound
	}
	id, secret, ok := strings.Cut(rest, "_")
	if !ok {
		return nil, ErrNotFound
	}
	var pid int64
	var hash, scopesJSON string
	var exp sql.NullInt64
	err := s.st.R.QueryRowContext(ctx, `SELECT principal_id, secret_hash, scopes, expires_at FROM credentials
		WHERE kind = 'token' AND lookup = ?`, id).Scan(&pid, &hash, &scopesJSON, &exp)
	if err != nil {
		return nil, ErrNotFound
	}
	if crypto.SHA256Hex([]byte(secret)) != hash || (exp.Valid && exp.Int64 < store.Now()) {
		return nil, ErrNotFound
	}
	p, err := s.loadPrincipal(ctx, s.st.R, pid)
	if err != nil {
		return nil, err
	}
	// No scopes means no limit, so scopes that cannot be read refuse the token.
	var scopes []string
	if err := json.Unmarshal([]byte(scopesJSON), &scopes); err != nil {
		return nil, fmt.Errorf("token %s: its scopes cannot be read: %w", id, err)
	}
	for _, sc := range scopes {
		parsed, ok := ParseScope(sc)
		if !ok {
			return nil, fmt.Errorf("token %s: invalid scope %q", id, sc)
		}
		p.TokenScopes = append(p.TokenScopes, parsed)
	}
	p.Method, p.TokenID = "token", id
	// last_used_at is best effort and coarse (once a minute) to avoid a write per request.
	go func() {
		now := store.Now()
		_, _ = s.st.W.Exec(`UPDATE credentials SET last_used_at = ? WHERE kind = 'token' AND lookup = ?
			AND (last_used_at IS NULL OR last_used_at < ?)`, now, id, now-60_000)
	}()
	return p, nil
}

func ListTokens(ctx context.Context, q store.Querier, principalID int64) ([]TokenInfo, error) {
	sqlq := `SELECT c.lookup, c.principal_id, p.name, c.name, c.scopes, c.expires_at, c.last_used_at, c.created_at
		FROM credentials c JOIN principals p ON p.id = c.principal_id WHERE c.kind = 'token'`
	args := []any{}
	if principalID > 0 {
		sqlq += " AND c.principal_id = ?"
		args = append(args, principalID)
	}
	rows, err := q.QueryContext(ctx, sqlq+" ORDER BY c.created_at DESC", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TokenInfo{}
	for rows.Next() {
		var t TokenInfo
		var sj string
		var exp, used sql.NullInt64
		if err := rows.Scan(&t.ID, &t.PrincipalID, &t.PrincipalName, &t.Name, &sj, &exp, &used, &t.CreatedAt); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(sj), &t.Scopes) != nil {
			t.Scopes = []string{"unreadable: this token is refused"}
		}
		if exp.Valid {
			t.ExpiresAt = &exp.Int64
		}
		if used.Valid {
			t.LastUsedAt = &used.Int64
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func ListPrincipals(ctx context.Context, q store.Querier) ([]PrincipalInfo, error) {
	rows, err := q.QueryContext(ctx, `SELECT p.id, p.kind, p.name, p.display_name, p.disabled, p.created_at, p.groups,
		EXISTS(SELECT 1 FROM credentials c WHERE c.principal_id = p.id AND c.kind = 'password'),
		EXISTS(SELECT 1 FROM credentials c WHERE c.principal_id = p.id AND c.kind = 'oidc')
		FROM principals p ORDER BY p.kind DESC, p.name`)
	if err != nil {
		return nil, err
	}
	var out []PrincipalInfo
	for rows.Next() {
		var p PrincipalInfo
		var groups string
		if err := rows.Scan(&p.ID, &p.Kind, &p.Name, &p.DisplayName, &p.Disabled, &p.CreatedAt, &groups, &p.HasPassword, &p.OIDC); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(groups), &p.Groups)
		if p.Groups == nil {
			p.Groups = []string{}
		}
		out = append(out, p)
	}
	rows.Close()
	for i := range out {
		if out[i].Bindings, err = loadBindings(ctx, q, out[i].ID, "own"); err != nil {
			return nil, err
		}
		if out[i].GroupBindings, err = loadBindings(ctx, q, out[i].ID, "group"); err != nil {
			return nil, err
		}
	}
	if out == nil {
		out = []PrincipalInfo{}
	}
	return out, nil
}

// HoldsOwner reports whether the principal with this id or name has the owner
// role, given by hand or by a group. Only an owner may get credentials that
// act as such a principal.
func HoldsOwner(ctx context.Context, q store.Querier, id int64, name string) (bool, error) {
	var yes bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM role_bindings b JOIN principals p ON p.id = b.principal_id
		WHERE b.role = 'owner' AND (p.id = ? OR p.name = ?))`, id, name).Scan(&yes)
	return yes, err
}

// Beyond returns the first of bindings that gives more than p has itself, or
// nil: nobody hands out access they do not have. The owner role takes an owner.
func (p *Principal) Beyond(ctx context.Context, q store.Querier, bindings []Binding) (*Binding, error) {
	names := make([]string, 0, len(bindings))
	for _, b := range bindings {
		names = append(names, b.Role)
	}
	custom, err := LoadRolePerms(ctx, q, names)
	if err != nil {
		return nil, err
	}
	for _, b := range bindings {
		perms, builtin := Roles[b.Role]
		if !builtin {
			perms = custom[b.Role]
		}
		if b.Scope = NormalizeScope(b.Scope); b.Scope == "" {
			b.Scope = "*"
		}
		if (b.Role == "owner" && !p.IsOwner()) || !p.Covers(perms, b.Scope) {
			return &b, nil
		}
	}
	return nil, nil
}

// BindingsOf returns all role bindings of the principal with this id, or
// with this name when id is 0. An unknown principal has none.
func BindingsOf(ctx context.Context, q store.Querier, id int64, name string) ([]Binding, error) {
	if id == 0 {
		err := q.QueryRowContext(ctx, "SELECT id FROM principals WHERE name = ?", name).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
	}
	return loadBindings(ctx, q, id, "")
}

// CountOwners returns how many enabled principals hold the global owner role.
func CountOwners(ctx context.Context, q store.Querier) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(DISTINCT p.id) FROM principals p JOIN role_bindings b ON b.principal_id = p.id
		WHERE b.role = 'owner' AND b.scope IN ('*','**') AND p.disabled = 0`).Scan(&n)
	return n, err
}

// CleanupSessions removes expired sessions and forgets old failed sign-ins.
func (s *Service) CleanupSessions(ctx context.Context) {
	cut := time.Now().Add(-failureWindow)
	s.fmu.Lock()
	for k, ts := range s.failures {
		if len(ts) == 0 || ts[len(ts)-1].Before(cut) {
			delete(s.failures, k)
		}
	}
	for k, at := range s.known {
		if time.Since(at) > knownFor {
			delete(s.known, k)
		}
	}
	s.fmu.Unlock()
	_, _ = s.st.W.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at < ?", store.Now())
}
