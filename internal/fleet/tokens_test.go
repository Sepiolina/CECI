package fleet

import (
	"strings"
	"testing"
)

func TestCleanCIDRs(t *testing.T) {
	got, err := cleanCIDRs([]string{" 10.20.0.0/16 ", "10.20.1.5/16", "192.168.1.7", "::ffff:10.30.0.0/112", "fd00::/8"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "10.20.0.0/16,192.168.1.7/32,10.30.0.0/16,fd00::/8" {
		t.Fatalf("cleaned: %v", got)
	}
	for _, bad := range [][]string{nil, {}, {"0.0.0.0/0"}, {"::/0"}, {"::ffff:0.0.0.0/96"}, {"10.0.0.0/33"}, {"host.example"}, make([]string, MaxCIDRs+1)} {
		if _, err := cleanCIDRs(bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if !inCIDRs(got, "::ffff:10.20.3.4") || !inCIDRs(got, "fd12::1") || inCIDRs(got, "10.21.0.1") || inCIDRs(got, "") || inCIDRs(got, "x") {
		t.Fatal("inCIDRs")
	}
}

func TestParseToken(t *testing.T) {
	id, secret, ok := ParseToken(" ceci_flt_abcdefgh12_se_cr-et ")
	if !ok || id != "abcdefgh12" || secret != "se_cr-et" {
		t.Fatalf("%q %q %v", id, secret, ok)
	}
	for _, bad := range []string{"", "ceci_flt_", "ceci_flt_abcdefgh12", "ceci_flt_abcdefgh12_", "ceci_enr_abcdefgh12_x",
		"ceci_flt_ABCDEFGH12_x", "ceci_flt_short_x", "ceci_flt_abcdefgh12_" + strings.Repeat("x", 129)} {
		if _, _, ok := ParseToken(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}
