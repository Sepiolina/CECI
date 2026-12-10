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
