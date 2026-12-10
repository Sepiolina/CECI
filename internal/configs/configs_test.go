package configs

import (
	"strings"
	"testing"
)

func TestDotenv(t *testing.T) {
	m, err := ParseDotenv([]byte(`
# comment
export A=1
B = "two words"
C='lit $X'
D="multi
line"
E=plain # trailing comment
F="esc\"aped\n"
`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"A": "1", "B": "two words", "C": "lit $X", "D": "multi\nline", "E": "plain", "F": "esc\"aped\n"}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %q, want %q", k, m[k], v)
		}
	}
	if _, err := ParseDotenv([]byte("NOEQUALS")); err == nil {
		t.Error("expected error")
	}
}

func TestFlattenAndRender(t *testing.T) {
	tree, err := Parse("yaml", []byte("db:\n  url: postgres://u:p@h/db\n  pool: 5\nhosts: [a, b]\n"))
	if err != nil {
		t.Fatal(err)
	}
	f := Flatten(tree)
	if f["db.url"] != "postgres://u:p@h/db" || f["db.pool"] != "5" || f["hosts[1]"] != "b" {
		t.Fatalf("unexpected flatten: %v", f)
	}
	out, _, err := Render("yaml", "dotenv", []byte("db:\n  url: x y\n"))
	if err != nil || strings.TrimSpace(string(out)) != `DB_URL="x y"` {
		t.Fatalf("render: %q %v", out, err)
	}
	if !IsSecret("db.url", f["db.url"], nil) || !IsSecret("API_KEY", "x", nil) || IsSecret("LOG_LEVEL", "info", nil) {
		t.Fatal("secret detection wrong")
	}
}
