package auth

import (
	"reflect"
	"strings"
	"testing"
)

func TestValidRoleName(t *testing.T) {
	for _, ok := range []string{"ops", "gigi-runtime", "audit_agent", "a1", "a" + strings.Repeat("b", 31)} {
		if err := ValidRoleName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a", "1a", "-a", "Ops", "ops x", "ops/x", "ops:read", "ops*", "a" + strings.Repeat("b", 32),
		"admin", "Admin", "OWNER", "signer", "viewer", "service", "auditor", "editor", "ops\n"} {
		if ValidRoleName(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParsePerms(t *testing.T) {
	got, err := ParsePerms([]string{"sign", "read", "use", "read"})
	if err != nil || !reflect.DeepEqual(got, []Perm{PermRead, PermUse, PermSign}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range [][]string{nil, {}, {"fly"}, {"Read"}, {"read", ""}, {"*"}} {
		if _, err := ParsePerms(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if d := decodePerms(`["read","root","admin"]`); !reflect.DeepEqual(d, []Perm{PermRead, PermAdmin}) {
		t.Fatalf("decode: %v", d)
	}
	if d := decodePerms(`admin`); len(d) != 0 {
		t.Fatalf("broken list: %v", d)
	}
}

func TestRolePermsBuiltinsWin(t *testing.T) {
	p := (&Principal{Bindings: []Binding{{Role: "viewer", Scope: "proj/a/**"}, {Role: "ops", Scope: "proj/b/**"},
		{Role: "ghost", Scope: "**"}}}).WithCustomRoles(map[string][]Perm{"viewer": {PermAdmin}, "ops": {PermRead, PermWrite}})
	if p.Can(PermAdmin, "proj/a/env/x") || !p.Can(PermRead, "proj/a/env/x") {
		t.Fatal("a custom entry shadowed a built-in role")
	}
	if !p.Can(PermWrite, "proj/b/env/x") || p.Can(PermWrite, "proj/a/env/x") || p.Can(PermRead, "proj/c") {
		t.Fatal("custom perms")
	}
	if p.Sees("proj/c") || !p.Sees("proj/b") {
		t.Fatal("Sees with an unknown role")
	}
	if r := p.RolesOn("proj/c/x"); len(r) != 0 {
		t.Fatalf("RolesOn: %v", r)
	}
	if g := p.GrantScopes(PermWrite); len(g) != 1 || g[0].Glob != "proj/b/**" {
		t.Fatalf("GrantScopes: %v", g)
	}
	// Without custom roles a principal behaves as before.
	q := &Principal{Bindings: []Binding{{Role: "ops", Scope: "**"}, {Role: "editor", Scope: "proj/a/**"}}}
	if q.Can(PermRead, "proj/b") || !q.Can(PermWrite, "proj/a/env/x") || q.CanAny(PermAdmin) {
		t.Fatal("nil custom map")
	}
	var nilP *Principal
	if nilP.RolePerms("ops") != nil || len(nilP.RolePerms("viewer")) != 1 {
		t.Fatal("nil principal")
	}
	if !GrantsAny([]Perm{PermRead, PermSign}, PermAdmin, PermSign) || GrantsAny([]Perm{PermRead}, PermAdmin, PermSign) {
		t.Fatal("GrantsAny")
	}
}
