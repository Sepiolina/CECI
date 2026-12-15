package certs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	"ceci/internal/config"
	"ceci/internal/pki"
	"ceci/internal/store"
)

// Profile is a named certificate profile (RFC-005 section 6.5). The
// built-in client, server and server+client profiles keep their M2 meaning;
// short-* profiles issue short-lived client certificates with the
// capabilities extension.
type Profile struct {
	Name         string  `json:"name"`
	Base         string  `json:"base"`                   // server | client | server+client
	TTL          string  `json:"ttl,omitempty"`          // fixed lifetime; "" = pki.default_ttl or the request's ttl
	RenewAt      float64 `json:"renew_at,omitempty"`     // fraction of the lifetime; 0 = 2/3 (M2 default)
	Capabilities bool    `json:"capabilities,omitempty"` // add the id-ceci-ce-capabilities extension
	ShortLived   bool    `json:"short_lived,omitempty"`  // assert id-ceci-cp-shortLived-v1
	Builtin      bool    `json:"builtin"`

	ttl time.Duration
}

// Short-lived profiles must stay within these bounds (RFC-005 section 6.5).
const (
	ShortMinTTL = time.Hour
	ShortMaxTTL = 24 * time.Hour
)

func (p *Profile) check() error {
	if !pki.ValidProfile(p.Base) {
		return fmt.Errorf("profile %s: base must be server, client or server+client", p.Name)
	}
	if p.TTL != "" {
		d, err := config.ParseDuration(p.TTL)
		if err != nil {
			return fmt.Errorf("profile %s: ttl: %v", p.Name, err)
		}
		p.ttl = time.Duration(d)
	}
	if p.ShortLived && (p.ttl < ShortMinTTL || p.ttl > ShortMaxTTL) {
		return fmt.Errorf("profile %s: a short-lived profile needs a ttl between 1h and 24h", p.Name)
	}
	if p.RenewAt < 0 || p.RenewAt >= 1 {
		return fmt.Errorf("profile %s: renew_at must be a fraction below 1", p.Name)
	}
	if p.Capabilities && p.Base != pki.ProfileClient {
		return fmt.Errorf("profile %s: capabilities are only for client certificates", p.Name)
	}
	return nil
}

// loadProfiles reads cert_profiles. Rows that do not check out are logged
// and left out, so they cannot be used to issue.
func (m *Manager) loadProfiles(ctx context.Context) error {
	rows, err := m.st.R.QueryContext(ctx, "SELECT name, params, builtin FROM cert_profiles")
	if err != nil {
		return err
	}
	defer rows.Close()
	out := map[string]*Profile{}
	for rows.Next() {
		var name, params string
		var builtin int
		if err := rows.Scan(&name, &params, &builtin); err != nil {
			return err
		}
		p := &Profile{}
		if err := json.Unmarshal([]byte(params), p); err != nil {
			m.log.Error("certificate profile ignored", "name", name, "err", err)
			continue
		}
		p.Name, p.Builtin = name, builtin != 0
		if err := p.check(); err != nil {
			m.log.Error("certificate profile ignored", "err", err)
			continue
		}
		out[name] = p
	}
	if err := rows.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	m.profiles = out
	m.mu.Unlock()
	return nil
}

// profile returns a named profile. Before the table is loaded (or for a
// database without it) the three M2 names still resolve to themselves.
func (m *Manager) profile(name string) (*Profile, bool) {
	m.mu.RLock()
	p, ok := m.profiles[name]
	m.mu.RUnlock()
	if !ok && m.profiles == nil && pki.ValidProfile(name) {
		return &Profile{Name: name, Base: name, Builtin: true}, true
	}
	return p, ok
}

// Profiles lists the profiles by name.
func (m *Manager) Profiles() []Profile {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Profile, 0, len(m.profiles))
	for _, p := range m.profiles {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// CapabilityResolver computes the capabilities of a service's certificate
// at issue time (the server supplies it: it knows bindings and the license).
type CapabilityResolver func(ctx context.Context, service string) (*pki.Capabilities, error)

// SetCapabilityResolver enables profiles with capabilities.
func (m *Manager) SetCapabilityResolver(r CapabilityResolver) { m.capabilities = r }

// renewFraction is when (as a fraction of the lifetime) a certificate of
// this profile is renewed by CECI's auto-renew.
func (p *Profile) renewFraction() float64 {
	if p.RenewAt > 0 {
		return p.RenewAt
	}
	return 2.0 / 3
}

// ---------------- writes (admin API) ----------------

// profileNameRe allows the built-in names ("server+client") and new ones.
var profileNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]{0,63}$`)

// ProfileSpec is what an owner sets on a custom profile; it is also the
// stored params JSON.
type ProfileSpec struct {
	Base         string  `json:"base"`
	TTL          string  `json:"ttl,omitempty"`
	RenewAt      float64 `json:"renew_at,omitempty"`
	Capabilities bool    `json:"capabilities,omitempty"`
	ShortLived   bool    `json:"short_lived,omitempty"`
}

func (p *Profile) spec() ProfileSpec {
	return ProfileSpec{Base: p.Base, TTL: p.TTL, RenewAt: p.RenewAt, Capabilities: p.Capabilities, ShortLived: p.ShortLived}
}

// ProfileUse counts what refers to a profile. Certificates and pending
// enrollment tokens renew or issue with it; fleet tokens enroll hosts with it.
type ProfileUse struct {
	Certificates int `json:"certificates"`
	EnrollTokens int `json:"enroll_tokens"`
	FleetTokens  int `json:"fleet_tokens"`
}

// InUse reports whether anything refers to the profile.
func (u ProfileUse) InUse() bool { return u.Certificates+u.EnrollTokens+u.FleetTokens > 0 }

// ErrProfile is a refused profile write; the message says why.
type ErrProfile struct {
	Status int
	Msg    string
}

func (e *ErrProfile) Error() string   { return e.Msg }
func (e *ErrProfile) HTTPStatus() int { return e.Status }

func profileErr(status int, format string, a ...any) error {
	return &ErrProfile{Status: status, Msg: fmt.Sprintf(format, a...)}
}

// ProfileUses counts the uses of every profile, by name.
func ProfileUses(ctx context.Context, q store.Querier) (map[string]ProfileUse, error) {
	out := map[string]ProfileUse{}
	queries := []struct {
		sql string
		add func(*ProfileUse, int)
	}{
		{`SELECT json_extract(params, '$.profile'), COUNT(*) FROM certificates
			WHERE json_extract(params, '$.profile') IS NOT NULL GROUP BY 1`, func(u *ProfileUse, n int) { u.Certificates += n }},
		{`SELECT json_extract(params, '$.profile'), COUNT(*) FROM enroll_tokens
			WHERE used_at IS NULL AND expires_at > ? AND json_extract(params, '$.profile') IS NOT NULL GROUP BY 1`,
			func(u *ProfileUse, n int) { u.EnrollTokens += n }},
		{`SELECT cert_profile, COUNT(*) FROM fleet_tokens GROUP BY 1`, func(u *ProfileUse, n int) { u.FleetTokens += n }},
	}
	for i, qu := range queries {
		var args []any
		if i == 1 {
			args = append(args, store.Now())
		}
		rows, err := q.QueryContext(ctx, qu.sql, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var name string
			var n int
			if err := rows.Scan(&name, &n); err != nil {
				rows.Close()
				return nil, err
			}
			u := out[name]
			qu.add(&u, n)
			out[name] = u
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func getProfileRow(ctx context.Context, q store.Querier, name string) (*Profile, error) {
	var params string
	var builtin int
	err := q.QueryRowContext(ctx, "SELECT params, builtin FROM cert_profiles WHERE name = ?", name).Scan(&params, &builtin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, profileErr(404, "certificate profile %s not found", name)
	}
	if err != nil {
		return nil, err
	}
	p := &Profile{}
	if err := json.Unmarshal([]byte(params), p); err != nil {
		return nil, fmt.Errorf("profile %s: %w", name, err)
	}
	p.Name, p.Builtin = name, builtin != 0
	return p, nil
}

func newProfile(name string, s ProfileSpec) (*Profile, error) {
	p := &Profile{Name: name, Base: s.Base, TTL: s.TTL, RenewAt: s.RenewAt, Capabilities: s.Capabilities, ShortLived: s.ShortLived}
	if err := p.check(); err != nil {
		return nil, profileErr(400, "%s", err.Error())
	}
	if p.TTL != "" && p.ttl <= 0 {
		return nil, profileErr(400, "profile %s: ttl must be positive", name)
	}
	if p.Capabilities && !p.ShortLived {
		// The extension is only refreshed through renewals; long-lived
		// certificates would carry stale capabilities (RFC-005 section 6.5).
		return nil, profileErr(400, "profile %s: capabilities need a short-lived profile", name)
	}
	return p, nil
}

// CreateProfile inserts a custom profile inside tx.
func CreateProfile(ctx context.Context, tx store.Querier, name string, s ProfileSpec) (*Profile, error) {
	if !profileNameRe.MatchString(name) {
		return nil, profileErr(400, "profile names are 1-64 of a-z, 0-9, '+', '.', '_' and '-', starting with a letter or digit")
	}
	p, err := newProfile(name, s)
	if err != nil {
		return nil, err
	}
	if _, err := getProfileRow(ctx, tx, name); err == nil {
		return nil, profileErr(409, "a certificate profile named %s already exists", name)
	} else if pe := (*ErrProfile)(nil); !errors.As(err, &pe) {
		return nil, err
	}
	b, _ := json.Marshal(p.spec())
	if _, err := tx.ExecContext(ctx, "INSERT INTO cert_profiles(name, params, builtin, created_at) VALUES(?,?,0,?)",
		name, string(b), store.Now()); err != nil {
		return nil, err
	}
	return p, nil
}

// UpdateProfile replaces a custom profile's spec inside tx and returns the
// old and new versions. While anything uses the profile, only ttl and
// renew_at may change: a different base, extension or short-lived policy
// would silently change what existing certificates renew into.
func UpdateProfile(ctx context.Context, tx store.Querier, name string, s ProfileSpec) (old, cur *Profile, err error) {
	if old, err = getProfileRow(ctx, tx, name); err != nil {
		return nil, nil, err
	}
	if old.Builtin {
		return nil, nil, profileErr(400, "built-in profiles cannot be changed: create a new one")
	}
	if cur, err = newProfile(name, s); err != nil {
		return nil, nil, err
	}
	if cur.Base != old.Base || cur.Capabilities != old.Capabilities || cur.ShortLived != old.ShortLived {
		uses, err := ProfileUses(ctx, tx)
		if err != nil {
			return nil, nil, err
		}
		if u := uses[name]; u.InUse() {
			return nil, nil, profileErr(409, "profile %s is in use (%d certificates, %d enrollment tokens, %d fleet tokens): "+
				"only ttl and renew_at can change; create a new profile instead", name, u.Certificates, u.EnrollTokens, u.FleetTokens)
		}
	}
	b, _ := json.Marshal(cur.spec())
	if _, err := tx.ExecContext(ctx, "UPDATE cert_profiles SET params = ? WHERE name = ?", string(b), name); err != nil {
		return nil, nil, err
	}
	return old, cur, nil
}

// DeleteProfile removes an unused custom profile inside tx.
func DeleteProfile(ctx context.Context, tx store.Querier, name string) (*Profile, error) {
	p, err := getProfileRow(ctx, tx, name)
	if err != nil {
		return nil, err
	}
	if p.Builtin {
		return nil, profileErr(400, "built-in profiles cannot be deleted")
	}
	uses, err := ProfileUses(ctx, tx)
	if err != nil {
		return nil, err
	}
	if u := uses[name]; u.InUse() {
		return nil, profileErr(409, "profile %s is in use (%d certificates, %d enrollment tokens, %d fleet tokens)",
			name, u.Certificates, u.EnrollTokens, u.FleetTokens)
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM cert_profiles WHERE name = ?", name)
	return p, err
}

// ReloadProfiles re-reads cert_profiles (after a committed write).
func (m *Manager) ReloadProfiles(ctx context.Context) error { return m.loadProfiles(ctx) }
