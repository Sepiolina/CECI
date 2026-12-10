package backup

import (
	"testing"
	"time"
)

func TestSchedule(t *testing.T) {
	at := func(s string) time.Time { v, _ := time.Parse("2006-01-02 15:04", s); return v }
	cases := []struct{ expr, from, want string }{
		{"0 3 * * *", "2026-12-10 02:59", "2026-12-10 03:00"},
		{"0 3 * * *", "2026-12-10 03:00", "2026-12-11 03:00"},
		{"*/15 * * * *", "2026-12-10 10:07", "2026-12-10 10:15"},
		{"30 2 * * 1-5", "2026-12-12 10:00", "2026-12-14 02:30"}, // Sat -> Mon
		{"0 0 1 * *", "2026-12-10 00:00", "2027-01-01 00:00"},
		{"0 0 29 2 *", "2026-03-01 00:00", "2028-02-29 00:00"}, // leap day
		{"@daily", "2026-12-31 23:59", "2027-01-01 00:00"},
		{"0 12 * * 7", "2026-12-10 00:00", "2026-12-13 12:00"}, // 7 = Sunday
		{"0 6 15 * 1", "2026-12-10 00:00", "2026-12-14 06:00"}, // day 15 OR Monday
		{"5/20 * * * *", "2026-12-10 10:06", "2026-12-10 10:25"},
	}
	for _, c := range cases {
		s, err := ParseSchedule(c.expr)
		if err != nil {
			t.Fatalf("%q: %v", c.expr, err)
		}
		if got := s.Next(at(c.from)).Format("2006-01-02 15:04"); got != c.want {
			t.Errorf("%q after %s: got %s want %s", c.expr, c.from, got, c.want)
		}
	}
	for _, bad := range []string{"", "0 3 * *", "60 * * * *", "0 24 * * *", "* * 0 * *", "*/0 * * * *", "a * * * *", "5-1 * * * *"} {
		if _, err := ParseSchedule(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if s, _ := ParseSchedule("0 0 31 2 *"); !s.Next(at("2026-01-01 00:00")).IsZero() {
		t.Error("Feb 31 should never run")
	}
}
