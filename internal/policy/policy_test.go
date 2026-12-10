package policy

import "testing"

func TestRLS(t *testing.T) {
	in := Input{
		Principal: map[string]any{"id": int64(7), "name": "alice", "kind": "user", "groups": []string{"ops"}, "roles": []string{"editor"}, "admin": false},
		Row:       map[string]any{"key": "u7", "owner": int64(7), "labels": map[string]string{"team": "ops"}, "expires_at": int64(0)},
		Request:   map[string]any{"ip": "10.0.0.1", "action": "read", "labels": map[string]string{}},
		Now:       1000,
	}
	cases := []struct {
		expr string
		want bool
		err  bool
	}{
		{"", true, false},
		{"row.owner == principal.id", true, false},
		{"row.owner == principal.id + 1", false, false},
		{`"ops" in principal.groups`, true, false},
		{`row.labels.team in principal.groups`, true, false},
		{`principal.admin || row.key.startsWith("u")`, true, false},
		{`row.labels.missing == "x"`, false, true}, // evaluation error denies
		{`1 + 1`, false, true},                     // not a bool: rejected at compile
		{`row.owner ==`, false, true},
	}
	for _, c := range cases {
		p := &RLS{Read: c.expr}
		got, err := p.Eval("read", in)
		if got != c.want || (err != nil) != c.err {
			t.Errorf("%q: got %v err %v, want %v err %v", c.expr, got, err, c.want, c.err)
		}
	}
	if err := (&RLS{Write: "row.owner =="}).Validate(); err == nil {
		t.Error("Validate accepted a broken policy")
	}
	if err := (&RLS{Read: "row.owner == principal.id", Delete: "principal.admin"}).Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}
	// A runaway expression is stopped by the cost limit.
	heavy := &RLS{Read: `[1,2,3,4,5,6,7,8,9,10].all(a, [1,2,3,4,5,6,7,8,9,10].all(b, [1,2,3,4,5,6,7,8,9,10].all(c, [1,2,3,4,5,6,7,8,9,10].all(d, a+b+c+d > 0))))`}
	if ok, err := heavy.Eval("read", in); ok || err == nil {
		t.Errorf("cost limit: %v %v", ok, err)
	}
}
