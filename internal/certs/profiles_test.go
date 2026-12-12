package certs

import "testing"

func TestProfileCheck(t *testing.T) {
	for _, tc := range []struct {
		p  Profile
		ok bool
	}{
		{Profile{Name: "client", Base: "client"}, true},
		{Profile{Name: "s", Base: "client", TTL: "8h", ShortLived: true, Capabilities: true, RenewAt: 0.5}, true},
		{Profile{Name: "s", Base: "client", TTL: "1h", ShortLived: true}, true},
		{Profile{Name: "s", Base: "client", TTL: "24h", ShortLived: true}, true},
		{Profile{Name: "s", Base: "client", TTL: "59m", ShortLived: true}, false},
		{Profile{Name: "s", Base: "client", TTL: "25h", ShortLived: true}, false},
		{Profile{Name: "s", Base: "client", ShortLived: true}, false}, // no fixed lifetime
		{Profile{Name: "s", Base: "client", TTL: "soon"}, false},
		{Profile{Name: "s", Base: "server", TTL: "8h", Capabilities: true}, false},
		{Profile{Name: "s", Base: "server+client", Capabilities: true}, false},
		{Profile{Name: "s", Base: "codesign"}, false},
		{Profile{Name: "s", Base: "client", RenewAt: 1}, false},
		{Profile{Name: "s", Base: "client", RenewAt: -0.1}, false},
	} {
		if err := tc.p.check(); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc.p, err)
		}
	}
	if (&Profile{}).renewFraction() != 2.0/3 || (&Profile{RenewAt: 0.5}).renewFraction() != 0.5 {
		t.Error("renewFraction")
	}
}
