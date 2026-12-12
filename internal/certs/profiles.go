package certs

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"ceci/internal/config"
	"ceci/internal/pki"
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
