// Package auth handles principals, passwords, sessions, API tokens and RBAC.
package auth

import (
	"slices"
	"strings"
)

// Perm is a permission checked against a resource path.
type Perm string

const (
	PermRead   Perm = "read"   // list and read non-secret data (configs masked)
	PermReveal Perm = "reveal" // read secret values (raw config content)
	PermWrite  Perm = "write"  // create/update/delete configs, KV
	PermAdmin  Perm = "admin"  // environments, collections, principals, tokens, settings
	PermAudit  Perm = "audit"  // read the audit log
	// M5 (RFC-005 section 6.3). Checked only on resources that did not exist
	// before, so M1-M4 behaviour is unchanged.
	PermUse  Perm = "use"  // carry a licensed feature: resource feature/<a>/<b>
	PermSign Perm = "sign" // code signing: resource proj/<p>/signing
)

// Roles and the permissions they grant.
var Roles = map[string][]Perm{
	"owner":   {PermRead, PermReveal, PermWrite, PermAdmin, PermAudit, PermUse, PermSign},
	"admin":   {PermRead, PermReveal, PermWrite, PermAdmin, PermAudit, PermUse, PermSign},
	"editor":  {PermRead, PermReveal, PermWrite},
	"viewer":  {PermRead},
	"service": {PermRead, PermReveal, PermWrite, PermUse},
	"auditor": {PermAudit},
	// signer: code signing only (RFC-005 section 7.2), e.g. a CI service
	// bound at proj/<p>/signing. It cannot revoke or change the policy.
	"signer": {PermSign},
}

// ValidRole reports whether r is a built-in role. Custom roles live in the
// roles table: binding validation checks them there (setBindings).
func ValidRole(r string) bool { return IsBuiltinRole(r) }

type Binding struct {
	Role  string `json:"role"`
	Scope string `json:"scope"`
}

// DefaultProject is the project that legacy paths (/v1/envs/..., scopes
// written env/...) refer to.
const DefaultProject = "default"

// NormalizeScope rewrites a legacy scope "env/prod/**" (optionally with a
// ":perm" suffix) to "proj/default/env/prod/**".
func NormalizeScope(s string) string {
	if strings.HasPrefix(s, "env/") || s == "env" {
		return "proj/" + DefaultProject + "/" + s
	}
	return s
}

// Scope restricts an API token: Glob + Perm, written "proj/shop/env/test/**:read".
type Scope struct {
	Glob string
	Perm Perm
}

func ParseScope(s string) (Scope, bool) {
	i := strings.LastIndex(s, ":")
	if i <= 0 {
		return Scope{}, false
	}
	p := Perm(s[i+1:])
	switch p {
	case PermRead, PermReveal, PermWrite, PermAdmin, PermAudit, PermUse, PermSign:
	default:
		return Scope{}, false
	}
	return Scope{Glob: s[:i], Perm: p}, ValidGlob(s[:i])
}

func ValidGlob(g string) bool {
	if g == "" {
		return false
	}
	for _, seg := range strings.Split(g, "/") {
		if seg == "" {
			return false
		}
	}
	return true
}

// Match reports whether resource path matches glob. "*" matches one segment,
// "**" matches any number of segments (including zero). A glob matches its
// own prefix-children only via "**".
func Match(glob, path string) bool {
	if glob == "*" || glob == "**" {
		return true
	}
	return matchSegs(strings.Split(glob, "/"), strings.Split(path, "/"))
}

func matchSegs(g, p []string) bool {
	for len(g) > 0 {
		if g[0] == "**" {
			if len(g) == 1 {
				return true
			}
			for i := 0; i <= len(p); i++ {
				if matchSegs(g[1:], p[i:]) {
					return true
				}
			}
			return false
		}
		if len(p) == 0 || (g[0] != "*" && g[0] != p[0]) {
			return false
		}
		g, p = g[1:], p[1:]
	}
	return len(p) == 0
}

// Principal is the authenticated caller of a request.
type Principal struct {
	ID          int64     `json:"id"`
	Kind        string    `json:"kind"` // user | service
	Name        string    `json:"name"`
	DisplayName string    `json:"display_name"`
	Method      string    `json:"auth_method"` // session | token | mtls
	Bindings    []Binding `json:"bindings"`
	Groups      []string  `json:"groups"` // from the identity provider (OIDC)
	TokenScopes []Scope   `json:"-"`
	TokenID     string    `json:"-"`
	CertSerial  string    `json:"-"`
	SessionHash string    `json:"-"`
	CSRF        string    `json:"-"`
	// SetupOnly: signed in, but must set up two-factor sign-in before
	// anything else (auth.totp: required).
	SetupOnly bool `json:"setup_only,omitempty"`
	// custom holds the perms of the custom roles in Bindings, read with the
	// bindings when the principal was loaded. Built-in roles are never here.
	custom map[string][]Perm
}

// RolePerms returns the perms that role grants this principal: the built-in
// definition when role is built in, else the custom role as loaded with the
// principal. An unknown role grants nothing.
func (p *Principal) RolePerms(role string) []Perm {
	if perms, ok := Roles[role]; ok {
		return perms
	}
	if p == nil {
		return nil
	}
	return p.custom[role]
}

// WithCustomRoles sets the perms of custom roles (tests and callers that build
// a Principal themselves; loadPrincipal fills it from the database).
func (p *Principal) WithCustomRoles(m map[string][]Perm) *Principal {
	p.custom = m
	return p
}

// Can reports whether the principal has perm on resource.
func (p *Principal) Can(perm Perm, resource string) bool {
	if p == nil {
		return false
	}
	granted := false
	for _, b := range p.Bindings {
		if Match(b.Scope, resource) || isAncestorScope(b.Scope, resource) {
			for _, rp := range p.RolePerms(b.Role) {
				if rp == perm {
					granted = true
					break
				}
			}
		}
		if granted {
			break
		}
	}
	if !granted {
		return false
	}
	if len(p.TokenScopes) == 0 {
		return true
	}
	for _, s := range p.TokenScopes {
		if s.Perm == perm && (Match(s.Glob, resource) || isAncestorScope(s.Glob, resource)) {
			return true
		}
	}
	return false
}

// isAncestorScope lets a binding like "env/test/**" also cover the
// environment object itself ("env/test").
func isAncestorScope(glob, resource string) bool {
	return strings.HasSuffix(glob, "/**") && Match(strings.TrimSuffix(glob, "/**"), resource)
}

// CanAny reports whether the principal has perm anywhere (used to show/hide UI areas).
func (p *Principal) CanAny(perm Perm) bool {
	if p == nil {
		return false
	}
	for _, b := range p.Bindings {
		for _, rp := range p.RolePerms(b.Role) {
			if rp == perm {
				if len(p.TokenScopes) == 0 {
					return true
				}
				for _, s := range p.TokenScopes {
					if s.Perm == perm {
						return true
					}
				}
			}
		}
	}
	return false
}

func (p *Principal) IsOwner() bool {
	for _, b := range p.Bindings {
		if b.Role == "owner" && (b.Scope == "*" || b.Scope == "**") {
			return true
		}
	}
	return false
}

// Covers reports whether p holds every one of perms everywhere scope reaches,
// within its token scopes: only then may p give them to somebody else. One
// binding (and one token scope) must cover the whole scope for each perm.
func (p *Principal) Covers(perms []Perm, scope string) bool {
	if p == nil {
		return false
	}
	for _, perm := range perms {
		held := slices.ContainsFunc(p.Bindings, func(b Binding) bool {
			return slices.Contains(p.RolePerms(b.Role), perm) && globCovers(b.Scope, scope)
		})
		allowed := len(p.TokenScopes) == 0 || slices.ContainsFunc(p.TokenScopes, func(s Scope) bool {
			return s.Perm == perm && globCovers(s.Glob, scope)
		})
		if !held || !allowed {
			return false
		}
	}
	return true
}

// globCovers reports whether outer matches every path that inner matches.
// When it cannot tell, it says no.
func globCovers(outer, inner string) bool {
	split := func(g string) []string {
		if g == "*" || g == "**" { // alone, both mean everything (see Match)
			return []string{"**"}
		}
		return strings.Split(g, "/")
	}
	o, in := split(outer), split(inner)
	// covers[j]: the part of outer looked at so far covers in[:j].
	covers := make([]bool, len(in)+1)
	covers[0] = true
	for _, seg := range o {
		next := make([]bool, len(in)+1)
		if seg == "**" {
			next[0] = covers[0]
		}
		for j, x := range in {
			if seg == "**" {
				next[j+1] = covers[j+1] || next[j]
			} else {
				next[j+1] = covers[j] && x != "**" && (seg == "*" || seg == x)
			}
		}
		covers = next
	}
	return covers[len(in)]
}

// ScopesAllow reports whether the token scopes (if any) permit perm on
// resource. Principals without token scopes are allowed.
func (p *Principal) ScopesAllow(perm Perm, resource string) bool {
	if len(p.TokenScopes) == 0 {
		return true
	}
	for _, s := range p.TokenScopes {
		if s.Perm == perm && (Match(s.Glob, resource) || isAncestorScope(s.Glob, resource)) {
			return true
		}
	}
	return false
}

// Sees reports whether the principal can reach anything at or below resource,
// such as a project ("proj/shop") or an environment ("proj/shop/env/dev").
// A binding counts when its scope could match resource or a path under it;
// for a scoped API token, one of the token's scopes must reach it as well.
// It decides what lists show and what exists from the caller's point of view.
func (p *Principal) Sees(resource string) bool {
	if p == nil {
		return false
	}
	bound := false
	for _, b := range p.Bindings {
		if len(p.RolePerms(b.Role)) > 0 && reaches(b.Scope, resource) {
			bound = true
			break
		}
	}
	if !bound {
		return false
	}
	if len(p.TokenScopes) == 0 {
		return true
	}
	for _, s := range p.TokenScopes {
		if reaches(s.Glob, resource) {
			return true
		}
	}
	return false
}

// Reaches reports whether glob matches resource or some path below it.
func Reaches(glob, resource string) bool { return reaches(glob, resource) }

// reaches reports whether glob matches resource or some path below it.
func reaches(glob, resource string) bool {
	if glob == "*" || glob == "**" {
		return true
	}
	return reachSegs(strings.Split(glob, "/"), strings.Split(resource, "/"))
}

func reachSegs(g, r []string) bool {
	for {
		switch {
		case len(r) == 0:
			return true // the rest of the glob can match a path under resource
		case len(g) == 0:
			return false
		case g[0] == "**":
			return true
		case g[0] != "*" && g[0] != r[0]:
			return false
		}
		g, r = g[1:], r[1:]
	}
}

// RolesOn returns the roles whose binding covers resource, for policies that
// ask "which role does this caller have here". Roles that grant nothing (an
// unknown custom role) are left out.
func (p *Principal) RolesOn(resource string) []string {
	out := []string{}
	if p == nil {
		return out
	}
	seen := map[string]bool{}
	for _, b := range p.Bindings {
		if (Match(b.Scope, resource) || isAncestorScope(b.Scope, resource)) && !seen[b.Role] && len(p.RolePerms(b.Role)) > 0 {
			seen[b.Role] = true
			out = append(out, b.Role)
		}
	}
	return out
}
