package auth

import (
	"sort"
	"strings"
)

// Contains reports whether every resource path that glob b matches is also
// matched by glob a (RFC-005 section 6.2). It is decided segment by segment
// and errs on the side of "no": "**" in a absorbs any run of b's segments,
// "*" in a covers one literal or "*" segment of b, and a literal covers only
// the same literal. A whole glob of "*" means everything, as in Match.
func Contains(a, b string) bool {
	if a == "*" || a == "**" {
		return true
	}
	if b == "*" {
		b = "**"
	}
	return containsSegs(strings.Split(a, "/"), strings.Split(b, "/"))
}

func containsSegs(a, b []string) bool {
	// memo[i][j]: 0 unknown, 1 yes, 2 no. Keeps "**" runs polynomial.
	memo := make([][]uint8, len(a)+1)
	for i := range memo {
		memo[i] = make([]uint8, len(b)+1)
	}
	var rec func(i, j int) bool
	rec = func(i, j int) bool {
		if m := memo[i][j]; m != 0 {
			return m == 1
		}
		var r bool
		switch {
		case i == len(a):
			r = j == len(b)
		case a[i] == "**":
			// Absorb zero or more of b's segments.
			r = i == len(a)-1 || rec(i+1, j) || (j < len(b) && rec(i, j+1))
		case j == len(b) || b[j] == "**":
			// a needs exactly one segment here; "**" in b may supply none
			// or several.
			r = false
		case a[i] != "*" && a[i] != b[j]:
			// A literal covers only the same literal (never b's "*").
			r = false
		default:
			r = rec(i+1, j+1)
		}
		memo[i][j] = 2
		if r {
			memo[i][j] = 1
		}
		return r
	}
	return rec(0, 0)
}

// ScopeContains reports whether scope a covers scope b: same permission and
// a's glob contains b's.
func ScopeContains(a, b Scope) bool { return a.Perm == b.Perm && Contains(a.Glob, b.Glob) }

// Narrow keeps the candidates that every limit set covers (for each set, some
// entry with the same permission contains the candidate), drops those that
// another kept candidate already covers, and returns them sorted. The result
// is never wider than any limit: that is the point. A nil limit set allows
// nothing; pass only the sets that apply.
func Narrow(candidates []Scope, limits ...[]Scope) []Scope {
	kept := []Scope{}
	for _, c := range candidates {
		ok := true
		for _, set := range limits {
			covered := false
			for _, l := range set {
				if ScopeContains(l, c) {
					covered = true
					break
				}
			}
			if !covered {
				ok = false
				break
			}
		}
		if ok {
			kept = append(kept, c)
		}
	}
	// Deduplicate: drop a scope another one covers (keep the first of equals).
	out := []Scope{}
	for i, c := range kept {
		redundant := false
		for j, o := range kept {
			if i == j || !ScopeContains(o, c) {
				continue
			}
			if !ScopeContains(c, o) || j < i { // o strictly wider, or an equal one came first
				redundant = true
				break
			}
		}
		if !redundant {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Glob != out[j].Glob {
			return out[i].Glob < out[j].Glob
		}
		return out[i].Perm < out[j].Perm
	})
	return out
}

// String writes the scope as "glob:perm".
func (s Scope) String() string { return s.Glob + ":" + string(s.Perm) }

// GrantScopes returns, for perm, the globs of the principal's role bindings
// whose role includes perm (legacy env/... scopes normalized). These are what
// the principal holds before any token scope narrows it.
func (p *Principal) GrantScopes(perm Perm) []Scope {
	out := []Scope{}
	if p == nil {
		return out
	}
	for _, b := range p.Bindings {
		for _, rp := range p.RolePerms(b.Role) {
			if rp == perm {
				out = append(out, Scope{Glob: NormalizeScope(b.Scope), Perm: perm})
				break
			}
		}
	}
	return out
}
