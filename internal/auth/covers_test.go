package auth

import "testing"

func TestGlobCovers(t *testing.T) {
	for _, c := range []struct {
		outer, inner string
		want         bool
	}{
		{"*", "**", true}, {"**", "*", true}, {"*", "proj/a", true}, {"proj/**", "*", false},
		{"proj/a/**", "proj/a", true}, {"proj/a/**", "proj/a/env/dev/**", true}, {"proj/a/**", "proj/b/**", false},
		{"proj/*/env/dev", "proj/a/env/dev", true}, {"proj/a/env/dev", "proj/*/env/dev", false},
		{"proj/*", "proj/**", false}, {"proj/*", "proj", false}, {"proj/*/**", "proj/**", false},
		{"**/dev", "proj/a/env/dev", true}, {"**/dev", "proj/a/**", false}, {"cert/*", "cert/x", true},
		{"proj/**/kv/**", "proj/a/env/kv/x/y", true}, {"proj/**/**", "proj/**", true},
	} {
		if got := globCovers(c.outer, c.inner); got != c.want {
			t.Errorf("globCovers(%q, %q) = %v", c.outer, c.inner, got)
		}
	}
}
