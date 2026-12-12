package auth

import (
	"math/rand"
	"strings"
	"testing"
)

func TestContainsCases(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"**", "proj/x/env/prod/**", true},
		{"*", "anything/at/all", true},
		{"proj/x/**", "proj/x/env/prod/kv/c/**", true},
		{"proj/x/**", "proj/x", true},
		{"proj/x/**", "proj/y/**", false},
		{"proj/x/**", "proj/*/env/prod", false},
		{"proj/*/env/prod/**", "proj/x/env/prod/kv/**", true},
		{"proj/*/env/prod/**", "proj/*/env/prod/kv/**", true},
		{"proj/*/env/prod/**", "proj/**", false},
		{"proj/x/env/*/kv/**", "proj/x/env/prod/kv/c/k", true},
		{"proj/x/env/*/kv/**", "proj/x/env/**", false},
		{"proj/x/env/prod", "proj/x/env/prod/**", false},
		{"proj/x/env/prod", "proj/x/env/prod", true},
		{"proj/x/env/prod", "proj/x/env/*", false},
		{"proj/**/kv/**", "proj/x/env/prod/kv/c/**", true},
		{"proj/**/kv", "proj/**/kv", true},
		{"proj/**/kv", "proj/**/kv/**", false},
		{"proj/x/**", "*", false},
		{"proj/x/**", "**", false},
		{"a/*", "a/**", false},
	}
	for _, c := range cases {
		if got := Contains(c.a, c.b); got != c.want {
			t.Errorf("Contains(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// globs of up to n segments over {x, y, *, **}.
func allGlobs(n int) []string {
	segs := []string{"x", "y", "*", "**"}
	out := []string{}
	var gen func(prefix []string)
	gen = func(prefix []string) {
		if len(prefix) > 0 {
			out = append(out, strings.Join(prefix, "/"))
		}
		if len(prefix) == n {
			return
		}
		for _, s := range segs {
			gen(append(append([]string{}, prefix...), s))
		}
	}
	gen(nil)
	return out
}

// paths of 1..n segments over {x, y, z}: z is a literal no glob names.
func allPaths(n int) []string {
	out := []string{}
	var gen func(prefix []string)
	gen = func(prefix []string) {
		if len(prefix) > 0 {
			out = append(out, strings.Join(prefix, "/"))
		}
		if len(prefix) == n {
			return
		}
		for _, s := range []string{"x", "y", "z"} {
			gen(append(append([]string{}, prefix...), s))
		}
	}
	gen(nil)
	return out
}

// Soundness: Contains(a, b) must imply every path b matches, a matches.
// Exhaustive over short globs; also checks Contains is not trivially false.
func TestContainsSound(t *testing.T) {
	globs := allGlobs(3)
	paths := allPaths(5)
	yes := 0
	for _, a := range globs {
		for _, b := range globs {
			if !Contains(a, b) {
				continue
			}
			yes++
			for _, p := range paths {
				if Match(b, p) && !Match(a, p) {
					t.Fatalf("Contains(%q, %q) but %q matches only b", a, b, p)
				}
			}
		}
		if !Contains(a, a) {
			t.Errorf("Contains(%q, %q) should be true", a, a)
		}
	}
	if yes < len(globs)*2 {
		t.Fatalf("only %d containments found: suspiciously strict", yes)
	}
}

func FuzzContains(f *testing.F) {
	f.Add("proj/**", "proj/x/env/**", "proj/x/env/a")
	f.Add("a/*/b", "a/x/b", "a/x/b")
	f.Fuzz(func(t *testing.T, a, b, p string) {
		if len(a) > 64 || len(b) > 64 || len(p) > 64 || !ValidGlob(a) || !ValidGlob(b) || !ValidGlob(p) ||
			strings.Contains(p, "*") {
			return
		}
		if Contains(a, b) && Match(b, p) && !Match(a, p) {
			t.Fatalf("Contains(%q, %q) but %q matches only b", a, b, p)
		}
	})
}

// Property: Narrow's output is covered by every limit set and by some
// candidate, whatever the inputs.
func TestNarrowNeverWider(t *testing.T) {
	globs := allGlobs(3)
	perms := []Perm{PermRead, PermWrite}
	rng := rand.New(rand.NewSource(5))
	pick := func(n int) []Scope {
		out := make([]Scope, n)
		for i := range out {
			out[i] = Scope{Glob: globs[rng.Intn(len(globs))], Perm: perms[rng.Intn(len(perms))]}
		}
		return out
	}
	covered := func(set []Scope, s Scope) bool {
		for _, l := range set {
			if ScopeContains(l, s) {
				return true
			}
		}
		return false
	}
	for range 3000 {
		cands, l1, l2 := pick(1+rng.Intn(5)), pick(1+rng.Intn(3)), pick(1+rng.Intn(3))
		for _, o := range Narrow(cands, l1, l2) {
			if !covered(l1, o) || !covered(l2, o) {
				t.Fatalf("Narrow(%v, %v, %v) returned %v, wider than a limit", cands, l1, l2, o)
			}
			found := false
			for _, c := range cands {
				if c == o {
					found = true
				}
			}
			if !found {
				t.Fatalf("Narrow invented %v", o)
			}
		}
	}
}

func TestNarrow(t *testing.T) {
	sc := func(ss ...string) []Scope {
		out := []Scope{}
		for _, s := range ss {
			p, ok := ParseScope(s)
			if !ok {
				t.Fatalf("bad scope %q", s)
			}
			out = append(out, p)
		}
		return out
	}
	str := func(ss []Scope) string {
		parts := []string{}
		for _, s := range ss {
			parts = append(parts, s.String())
		}
		return strings.Join(parts, " ")
	}
	got := Narrow(sc("**:read", "proj/x/**:read", "proj/x/env/prod/**:read", "proj/x/env/prod/**:write", "proj/y/**:read"),
		sc("proj/x/**:read", "proj/x/**:write"), // project
		sc("**:read"))                           // audience ceiling
	if s := str(got); s != "proj/x/**:read" {
		t.Fatalf("Narrow = %q", s)
	}
	// Duplicates collapse to one.
	if s := str(Narrow(sc("a/**:read", "a/**:read"), sc("**:read"))); s != "a/**:read" {
		t.Fatalf("Narrow dedupe = %q", s)
	}
	// A limit set with nothing in it allows nothing.
	if got := Narrow(sc("a/**:read"), nil); len(got) != 0 {
		t.Fatalf("Narrow with an empty limit = %v", got)
	}
}

func TestNewPermsOnlyOnNewResources(t *testing.T) {
	svc := &Principal{Bindings: []Binding{{Role: "service", Scope: "proj/x/**"}}}
	if svc.Can(PermUse, "feature/gigi/runtime") {
		t.Fatal("a project binding must not carry a feature")
	}
	svc.Bindings = append(svc.Bindings, Binding{Role: "service", Scope: "feature/gigi/**"})
	if !svc.Can(PermUse, "feature/gigi/runtime") || svc.Can(PermSign, "proj/x/signing") {
		t.Fatal("service: use on its feature binding, never sign")
	}
	ed := &Principal{Bindings: []Binding{{Role: "editor", Scope: "**"}}}
	if ed.Can(PermUse, "feature/gigi/runtime") || ed.Can(PermSign, "proj/x/signing") {
		t.Fatal("editor gets neither use nor sign")
	}
	adm := &Principal{Bindings: []Binding{{Role: "admin", Scope: "**"}}}
	if !adm.Can(PermUse, "feature/gigi/runtime") || !adm.Can(PermSign, "proj/x/signing") {
		t.Fatal("admin gets use and sign")
	}
	if _, ok := ParseScope("feature/gigi/**:use"); !ok {
		t.Fatal("token scopes accept use")
	}
	if _, ok := ParseScope("proj/x/signing:sign"); !ok {
		t.Fatal("token scopes accept sign")
	}
	if _, ok := ParseScope("proj/x/**:fly"); ok {
		t.Fatal("unknown perms stay refused")
	}
}
