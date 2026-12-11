package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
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
}

func (p *NetPolicy) empty() bool {
	return len(p.AllowCIDRs) == 0 && len(p.DenyCIDRs) == 0 && !p.RequireMTLS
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
	p.DenyCIDRs, err = clean(p.DenyCIDRs, "deny_cidrs")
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

func parseNetPolicy(raw string) *NetPolicy {
	p := &NetPolicy{}
	_ = json.Unmarshal([]byte(raw), p)
	if p.AllowCIDRs == nil {
		p.AllowCIDRs = []string{}
	}
	if p.DenyCIDRs == nil {
		p.DenyCIDRs = []string{}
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
		pj, env := project(r), chi.URLParam(r, "env")
		var raw string
		err := s.st.R.QueryRowContext(r.Context(), `SELECT e.network_policy FROM environments e JOIN projects p ON p.id = e.project_id
			WHERE p.name = ? AND e.name = ?`, pj, env).Scan(&raw)
		if err == nil {
			if why := parseNetPolicy(raw).check(r); why != "" {
				s.metrics.deny("ip")
				e := s.ev(r, "ip_denied", envResource(pj, env), env)
				e.Outcome, e.Reason = audit.OutcomeDeny, why
				s.audit.Log(r.Context(), e)
				problem(w, 403, fmt.Sprintf("environment %s cannot be used from here: %s", env, why))
				return
			}
		} // a missing environment is reported by the handler
		next.ServeHTTP(w, r)
	})
}
