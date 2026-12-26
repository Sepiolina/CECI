package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
	"ceci/internal/store"
)

// NetPolicy limits where an environment's data can be reached from.
type NetPolicy struct {
	// AllowCIDRs, when not empty, are the only client addresses that may read
	// or change the environment's configs and collections.
	AllowCIDRs []string `json:"allow_cidrs"`
	// DenyCIDRs are always refused, even when an allow entry matches.
	DenyCIDRs []string `json:"deny_cidrs"`
	// RequireMTLS accepts only callers that authenticated with a client certificate.
	RequireMTLS bool `json:"require_mtls"`
	// AutoMapCIDRs: callers from here who leave the environment out of the
	// path (GET /v1/config/api.env) get this environment. The most specific
	// range wins; the same range cannot map two environments of a project.
	AutoMapCIDRs []string `json:"auto_map_cidrs"`
}

func (p *NetPolicy) empty() bool {
	return len(p.AllowCIDRs) == 0 && len(p.DenyCIDRs) == 0 && !p.RequireMTLS && len(p.AutoMapCIDRs) == 0
}

// normalize validates the entries and rewrites single addresses as /32 or /128.
func (p *NetPolicy) normalize() error {
	clean := func(list []string, field string) ([]string, error) {
		out := []string{}
		seen := map[string]bool{}
		for _, s := range list {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			pfx, err := parsePrefix(s)
			if err != nil {
				return nil, errStatus(400, "%s: %q is not an IP address or CIDR (like 10.0.1.0/24)", field, s)
			}
			if !seen[pfx.String()] {
				seen[pfx.String()] = true
				out = append(out, pfx.String())
			}
		}
		if len(out) > 100 {
			return nil, errStatus(400, "%s: at most 100 entries", field)
		}
		return out, nil
	}
	var err error
	if p.AllowCIDRs, err = clean(p.AllowCIDRs, "allow_cidrs"); err != nil {
		return err
	}
	if p.DenyCIDRs, err = clean(p.DenyCIDRs, "deny_cidrs"); err != nil {
		return err
	}
	p.AutoMapCIDRs, err = clean(p.AutoMapCIDRs, "auto_map_cidrs")
	return err
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func containsIP(list []string, ip netip.Addr) bool {
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}

// check returns "" when the request may use the environment, or why not.
func (p *NetPolicy) check(r *http.Request) string {
	if p == nil || p.empty() {
		return ""
	}
	ip, err := netip.ParseAddr(info(r).IP)
	if err != nil {
		return "client address unknown"
	}
	ip = ip.Unmap()
	if containsIP(p.DenyCIDRs, ip) {
		return "address " + ip.String() + " is denied"
	}
	if len(p.AllowCIDRs) > 0 && !containsIP(p.AllowCIDRs, ip) {
		return "address " + ip.String() + " is not in the allow list"
	}
	if p.RequireMTLS {
		if pr := principal(r); pr == nil || pr.Method != "mtls" {
			return "a client certificate (mTLS) is required"
		}
	}
	return ""
}

// parseNetPolicy reads a stored policy. One that cannot be read refuses every
// address until an admin saves a new one.
func parseNetPolicy(raw string) *NetPolicy {
	p := &NetPolicy{}
	if raw != "" && json.Unmarshal([]byte(raw), p) != nil {
		p = &NetPolicy{DenyCIDRs: []string{"0.0.0.0/0", "::/0"}}
	}
	if p.AllowCIDRs == nil {
		p.AllowCIDRs = []string{}
	}
	if p.DenyCIDRs == nil {
		p.DenyCIDRs = []string{}
	}
	if p.AutoMapCIDRs == nil {
		p.AutoMapCIDRs = []string{}
	}
	return p
}

// netPolicies loads every environment's policy, keyed "project/env".
func (s *Server) netPolicies(ctx context.Context) (map[string]*NetPolicy, error) {
	rows, err := s.st.R.QueryContext(ctx, `SELECT p.name, e.name, e.network_policy FROM environments e
		JOIN projects p ON p.id = e.project_id WHERE e.network_policy NOT IN ('', '{}')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*NetPolicy{}
	for rows.Next() {
		var pj, env, raw string
		if err := rows.Scan(&pj, &env, &raw); err != nil {
			return nil, err
		}
		out[pj+"/"+env] = parseNetPolicy(raw)
	}
	return out, rows.Err()
}

// envReachable reports whether the request may use pj/env, for filtering lists.
func envReachable(r *http.Request, pols map[string]*NetPolicy, pj, env string) bool {
	return pols[pj+"/"+env].check(r) == ""
}

// netGuard refuses requests to an environment's data from places its network
// policy does not allow. Managing the environment itself (rename, policy) is
// not guarded, so an admin cannot lock themselves out of fixing a policy.
func (s *Server) netGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.fromAllowed(w, r, project(r), chi.URLParam(r, "env")) {
			next.ServeHTTP(w, r)
		}
	})
}

// fromAllowed checks the network policy of pj/env. It answers the request
// itself when it returns false.
func (s *Server) fromAllowed(w http.ResponseWriter, r *http.Request, pj, env string) bool {
	var raw string
	err := s.st.R.QueryRowContext(r.Context(), `SELECT e.network_policy FROM environments e JOIN projects p ON p.id = e.project_id
		WHERE p.name = ? AND e.name = ?`, pj, env).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return true // a missing environment is reported by the handler
	}
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	why := parseNetPolicy(raw).check(r)
	if why == "" {
		return true
	}
	s.metrics.deny("ip")
	e := s.ev(r, "ip_denied", envResource(pj, env), env)
	e.Outcome, e.Reason = audit.OutcomeDeny, why
	s.audit.Log(r.Context(), e)
	problem(w, 403, fmt.Sprintf("environment %s cannot be used from here: %s", env, why))
	return false
}

// autoEnv picks the environment for routes that leave it out of the path,
// from the caller's address and the project's auto_map_cidrs. The most
// specific matching range wins. The answer carries X-CECI-Env.
func (s *Server) autoEnv(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pj := project(r)
		ip, err := netip.ParseAddr(info(r).IP)
		if err != nil {
			problem(w, 400, "client address unknown")
			return
		}
		ip = ip.Unmap()
		rows, err := s.st.R.QueryContext(r.Context(), `SELECT e.name, e.network_policy FROM environments e
			JOIN projects p ON p.id = e.project_id WHERE p.name = ?`, pj)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		best, bestBits := "", -1
		for rows.Next() {
			var name, raw string
			if rows.Scan(&name, &raw) != nil {
				continue
			}
			for _, c := range parseNetPolicy(raw).AutoMapCIDRs {
				if p, err := netip.ParsePrefix(c); err == nil && p.Contains(ip) && p.Bits() > bestBits {
					best, bestBits = name, p.Bits()
				}
			}
		}
		rows.Close()
		if best == "" {
			problem(w, 404, fmt.Sprintf("no environment of project %s is mapped to address %s: name the environment in the path, or add the address to an environment's auto_map_cidrs", pj, ip))
			return
		}
		if rc := chi.RouteContext(r.Context()); rc != nil {
			rc.URLParams.Add("env", best)
		}
		w.Header().Set("X-CECI-Env", best)
		next.ServeHTTP(w, r)
	})
}

// handleAutoEnv says which environment this caller's address maps to.
func (s *Server) handleAutoEnv(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]string{"project": project(r), "env": chi.URLParam(r, "env"), "ip": info(r).IP})
}

// checkAutoMapUnique refuses a range another environment of the project maps already.
func checkAutoMapUnique(ctx context.Context, q store.Querier, projectID, envID int64, p *NetPolicy) error {
	if p == nil || len(p.AutoMapCIDRs) == 0 {
		return nil
	}
	rows, err := q.QueryContext(ctx, "SELECT name, network_policy FROM environments WHERE project_id = ? AND id != ?", projectID, envID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name, raw string
		if rows.Scan(&name, &raw) != nil {
			continue
		}
		for _, other := range parseNetPolicy(raw).AutoMapCIDRs {
			for _, mine := range p.AutoMapCIDRs {
				if other == mine {
					return errStatus(409, "%s is already mapped to environment %s; use a more specific range, or remove it there first", mine, name)
				}
			}
		}
	}
	return rows.Err()
}
