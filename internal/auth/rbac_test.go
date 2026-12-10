package auth

import "testing"

func TestMatch(t *testing.T) {
	cases := []struct {
		glob, path string
		want       bool
	}{
		{"*", "env/prod/config/a", true},
		{"env/test/**", "env/test/config/a", true},
		{"env/test/**", "env/prod/config/a", false},
		{"env/*/config/a", "env/prod/config/a", true},
		{"env/*/config/a", "env/prod/config/b", false},
		{"env/**/a", "env/x/y/a", true},
	}
	for _, c := range cases {
		if got := Match(c.glob, c.path); got != c.want {
			t.Errorf("Match(%q,%q)=%v", c.glob, c.path, got)
		}
	}
}

func TestCan(t *testing.T) {
	p := &Principal{Bindings: []Binding{{Role: "service", Scope: "env/prod/**"}}}
	if !p.Can(PermReveal, "env/prod/config/api.env") || !p.Can(PermRead, "env/prod") {
		t.Fatal("service should read prod")
	}
	if p.Can(PermRead, "env/dev/config/api.env") || p.Can(PermAdmin, "env/prod") {
		t.Fatal("service must not read dev or admin prod")
	}
	p.TokenScopes = []Scope{{Glob: "env/prod/kv/**", Perm: PermRead}}
	if p.Can(PermReveal, "env/prod/config/api.env") || !p.Can(PermRead, "env/prod/kv/c/k") {
		t.Fatal("token scopes must narrow permissions")
	}
}

func TestSees(t *testing.T) {
	cases := []struct {
		scope    string
		tokens   []string
		resource string
		want     bool
	}{
		{"**", nil, "proj/shop", true},
		{"proj/shop/**", nil, "proj/shop", true},
		{"proj/shop/**", nil, "proj/blog", false},
		{"proj/shop/env/dev/**", nil, "proj/shop", true},
		{"proj/shop/env/dev/**", nil, "proj/shop/env/dev", true},
		{"proj/shop/env/dev/**", nil, "proj/shop/env/prod", false},
		{"proj/shop/env/dev/kv/carts", nil, "proj/shop/env/dev", true},
		{"proj/*/env/dev/**", nil, "proj/blog/env/dev", true},
		{"proj/*/env/dev/**", nil, "proj/blog/env/prod", false},
		{"cert/api", nil, "proj/shop", false},
		{"audit", nil, "proj/shop", false},
		// A project-scoped token of a principal bound everywhere sees only its project.
		{"**", []string{"proj/shop/**:read"}, "proj/shop", true},
		{"**", []string{"proj/shop/**:read"}, "proj/blog", false},
		{"**", []string{"proj/shop/env/dev/**:read"}, "proj/shop/env/prod", false},
	}
	for _, c := range cases {
		p := &Principal{Bindings: []Binding{{Role: "viewer", Scope: c.scope}}}
		for _, ts := range c.tokens {
			s, ok := ParseScope(ts)
			if !ok {
				t.Fatalf("bad scope %q", ts)
			}
			p.TokenScopes = append(p.TokenScopes, s)
		}
		if got := p.Sees(c.resource); got != c.want {
			t.Errorf("scope %q tokens %v: Sees(%q) = %v, want %v", c.scope, c.tokens, c.resource, got, c.want)
		}
	}
}
