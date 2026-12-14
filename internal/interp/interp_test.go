package interp

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type val struct {
	v    string
	tmpl bool
}

func resolver(m map[string]val, calls *[]string) Resolver {
	return func(r Ref) (string, bool, error) {
		if calls != nil {
			*calls = append(*calls, r.String())
		}
		v, ok := m[r.Collection+"/"+r.Key]
		if !ok {
			return "", false, fmt.Errorf("%s: not found", r)
		}
		return v.v, v.tmpl, nil
	}
}

func TestRender(t *testing.T) {
	m := map[string]val{
		"db/host":        {"db.internal", true},
		"db/url":         {"postgres://${kv:db/user}@${kv:db/host}/app", true},
		"db/user":        {"app", true},
		"flags/json":     {`{"a":1}`, false},
		"flags/raw":      {"${kv:db/host}", false}, // JSON values are not rendered again
		"odd/a}b%c":      {"odd", true},
		"esc/x":          {"$${kv:db/host} and $HOME and ${HOME}", true},
		"weird.coll/k-1": {"w", true},
	}
	cases := []struct{ in, want string }{
		{"plain text, no refs", "plain text, no refs"},
		{"HOST=${kv:db/host}\n", "HOST=db.internal\n"},
		{"URL=${kv:db/url}", "URL=postgres://app@db.internal/app"},
		{`F=${kv:flags/json}`, `F={"a":1}`},
		{`R=${kv:flags/raw}`, `R=${kv:db/host}`},
		{"K=${kv:odd/a%7Db%25c}", "K=odd"},
		{"literal $${kv:db/host} stays", "literal ${kv:db/host} stays"},
		{"E=${kv:esc/x}", "E=${kv:db/host} and $HOME and ${HOME}"},
		{"shell ${HOME} $PATH $ $$ end$", "shell ${HOME} $PATH $ $$ end$"},
		{"${kv:weird.coll/k-1}${kv:weird.coll/k-1}", "ww"},
		{"ünïcode ${kv:db/user} ✓", "ünïcode app ✓"},
	}
	for _, c := range cases {
		got, err := Render([]byte(c.in), resolver(m, nil), Default)
		if err != nil || string(got) != c.want {
			t.Errorf("Render(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
}

func TestResolvedOnce(t *testing.T) {
	var calls []string
	m := map[string]val{"a/x": {"1", true}, "a/y": {"${kv:a/x}${kv:a/x}", true}}
	got, err := Render([]byte("${kv:a/x}${kv:a/y}${kv:a/y}"), resolver(m, &calls), Default)
	if err != nil || string(got) != "11111" {
		t.Fatalf("%q %v", got, err)
	}
	if !reflect.DeepEqual(calls, []string{"kv:a/x", "kv:a/y"}) {
		t.Fatalf("each reference is resolved once: %v", calls)
	}
}

func TestSyntaxErrors(t *testing.T) {
	m := map[string]val{"a/bad": {"x ${kv:a/", true}}
	for _, in := range []string{
		"${kv:a/x",            // unterminated
		"${kv:nokey}",         // no slash
		"${kv:/k}",            // empty collection
		"${kv:-bad/k}",        // collection rule
		"${kv:a/}",            // empty key
		"${kv:a/%zz}",         // bad escape
		"${kv:a/%0A}",         // control character
		"ok ${kv:a/bad} then", // syntax error inside a value
	} {
		_, err := Render([]byte(in), resolver(m, nil), Default)
		var se *SyntaxError
		if !errors.As(err, &se) || !IsRenderError(err) {
			t.Errorf("Render(%q): want a SyntaxError, got %v", in, err)
		}
	}
	_, err := Render([]byte("ok ${kv:a/bad} then"), resolver(m, nil), Default)
	if err == nil || !strings.Contains(err.Error(), "kv:a/bad") {
		t.Errorf("a syntax error inside a value names the reference: %v", err)
	}
	_, err = Render([]byte("abc ${kv:"+strings.Repeat("z", 500)+"}"), resolver(m, nil), Default)
	if err == nil || len(err.Error()) > 200 {
		t.Errorf("long bad references are clipped in the message: %d bytes", len(err.Error()))
	}
}

func TestCycle(t *testing.T) {
	m := map[string]val{
		"a/x":    {"-${kv:b/y}-", true},
		"b/y":    {"${kv:a/x}", true},
		"c/self": {"${kv:c/self}", true},
	}
	_, err := Render([]byte("v=${kv:a/x}"), resolver(m, nil), Default)
	var ce *CycleError
	if !errors.As(err, &ce) || !reflect.DeepEqual(ce.Path, []string{"kv:a/x", "kv:b/y", "kv:a/x"}) {
		t.Fatalf("cycle: %v", err)
	}
	_, err = Render([]byte("${kv:c/self}"), resolver(m, nil), Default)
	if !errors.As(err, &ce) || !reflect.DeepEqual(ce.Path, []string{"kv:c/self", "kv:c/self"}) {
		t.Fatalf("self reference: %v", err)
	}
	// A diamond is not a cycle.
	m = map[string]val{"a/top": {"${kv:a/l}${kv:a/r}", true}, "a/l": {"${kv:a/z}", true}, "a/r": {"${kv:a/z}", true}, "a/z": {"z", true}}
	if got, err := Render([]byte("${kv:a/top}"), resolver(m, nil), Default); err != nil || string(got) != "zz" {
		t.Fatalf("diamond: %q %v", got, err)
	}
}

func TestLimits(t *testing.T) {
	// Depth: a chain of n nested references.
	chain := func(n int) map[string]val {
		m := map[string]val{}
		for i := 1; i < n; i++ {
			m[fmt.Sprintf("c/%d", i)] = val{fmt.Sprintf("${kv:c/%d}", i+1), true}
		}
		m[fmt.Sprintf("c/%d", n)] = val{"end", true}
		return m
	}
	if got, err := Render([]byte("${kv:c/1}"), resolver(chain(8), nil), Default); err != nil || string(got) != "end" {
		t.Fatalf("depth 8 is allowed: %q %v", got, err)
	}
	_, err := Render([]byte("${kv:c/1}"), resolver(chain(9), nil), Default)
	var le *LimitError
	if !errors.As(err, &le) || !strings.Contains(err.Error(), "8 levels") {
		t.Fatalf("depth 9: %v", err)
	}

	// Count: 256 occurrences are allowed, 257 are not.
	m := map[string]val{"a/x": {"1", true}}
	if _, err := Render([]byte(strings.Repeat("${kv:a/x}", 256)), resolver(m, nil), Default); err != nil {
		t.Fatalf("256 refs: %v", err)
	}
	if _, err := Render([]byte(strings.Repeat("${kv:a/x}", 257)), resolver(m, nil), Default); !errors.As(err, &le) {
		t.Fatalf("257 refs: %v", err)
	}

	// Size: a value that blows up the output.
	m = map[string]val{"a/big": {strings.Repeat("x", 300<<10), true}}
	if _, err := Render([]byte(strings.Repeat("${kv:a/big}", 3)), resolver(m, nil), Default); err != nil {
		t.Fatalf("900 KiB: %v", err)
	}
	if _, err := Render([]byte(strings.Repeat("${kv:a/big}", 4)), resolver(m, nil), Default); !errors.As(err, &le) {
		t.Fatalf("1.2 MiB: %v", err)
	}
	// A template over the limit with no references at all.
	if _, err := Render([]byte(strings.Repeat("y", (1<<20)+1)), resolver(nil, nil), Default); !errors.As(err, &le) {
		t.Fatalf("large template: %v", err)
	}
}

func TestResolverErrorStopsRender(t *testing.T) {
	boom := errors.New("refused")
	_, err := Render([]byte("a ${kv:a/x} b"), func(Ref) (string, bool, error) { return "", false, boom }, Default)
	if !errors.Is(err, boom) || IsRenderError(err) {
		t.Fatalf("resolver error: %v", err)
	}
}

func TestValidateAndRefs(t *testing.T) {
	got, err := Validate([]byte(`{"port": ${kv:a/port}, "host": "${kv:a/host}", "lit": "$${x}"}`), 256)
	if err != nil || string(got) != `{"port": 0, "host": "0", "lit": "${x}"}` {
		t.Fatalf("Validate: %q %v", got, err)
	}
	if _, err := Validate([]byte("${kv:a"), 256); err == nil {
		t.Fatal("Validate accepts an unterminated reference")
	}
	if _, err := Validate([]byte(strings.Repeat("${kv:a/x}", 257)), 256); err == nil {
		t.Fatal("Validate accepts too many references")
	}
	refs, err := Refs([]byte("${kv:a/x} ${kv:b/y%7D} ${kv:a/x}"))
	if err != nil || !reflect.DeepEqual(refs, []Ref{{"a", "x"}, {"b", "y}"}}) {
		t.Fatalf("Refs: %v %v", refs, err)
	}
	if (Ref{"b", "y}%"}).String() != "kv:b/y%7D%25" {
		t.Fatal("Ref.String does not escape")
	}
}
