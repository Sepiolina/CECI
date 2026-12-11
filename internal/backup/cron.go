package backup

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Schedule is a parsed five-field cron expression: minute hour day-of-month
// month day-of-week. Fields take *, numbers, lists (1,15), ranges (1-5) and
// steps (*/6, 0-30/10). Day-of-week is 0-6 with 0 = Sunday (7 also works).
// As in cron, when both day fields are restricted a day matching either runs.
type Schedule struct {
	min, hour, dom, mon, dow uint64
	domAny, dowAny           bool
	text                     string
}

// ParseSchedule parses a cron expression, or @daily / @hourly / @weekly.
func ParseSchedule(s string) (*Schedule, error) {
	s = strings.TrimSpace(s)
	switch s {
	case "@hourly":
		s = "0 * * * *"
	case "@daily", "@midnight":
		s = "0 0 * * *"
	case "@weekly":
		s = "0 0 * * 0"
	}
	f := strings.Fields(s)
	if len(f) != 5 {
		return nil, errors.New(`a schedule has five fields: minute hour day month weekday, e.g. "0 3 * * *" for 03:00 every day`)
	}
	sc := &Schedule{text: s}
	var err error
	parts := []struct {
		dst    *uint64
		lo, hi int
		name   string
	}{{&sc.min, 0, 59, "minute"}, {&sc.hour, 0, 23, "hour"}, {&sc.dom, 1, 31, "day"}, {&sc.mon, 1, 12, "month"}, {&sc.dow, 0, 7, "weekday"}}
	for i, p := range parts {
		if *p.dst, err = parseField(f[i], p.lo, p.hi); err != nil {
			return nil, fmt.Errorf("%s field %q: %w", p.name, f[i], err)
		}
	}
	if sc.dow&(1<<7) != 0 { // 7 is Sunday too
		sc.dow |= 1
	}
	sc.domAny, sc.dowAny = f[2] == "*", f[4] == "*"
	return sc, nil
}

func (s *Schedule) String() string { return s.text }

func parseField(f string, lo, hi int) (uint64, error) {
	var bits uint64
	for _, part := range strings.Split(f, ",") {
		step := 1
		if base, st, ok := strings.Cut(part, "/"); ok {
			n, err := strconv.Atoi(st)
			if err != nil || n <= 0 {
				return 0, errors.New("bad step")
			}
			part, step = base, n
		}
		a, b := lo, hi
		if part != "*" {
			x, y, isRange := strings.Cut(part, "-")
			var err error
			if a, err = strconv.Atoi(x); err != nil {
				return 0, errors.New("not a number")
			}
			b = a
			if isRange {
				if b, err = strconv.Atoi(y); err != nil {
					return 0, errors.New("not a number")
				}
			} else if step > 1 {
				b = hi // "5/15" means from 5 every 15
			}
		}
		if a < lo || b > hi || a > b {
			return 0, fmt.Errorf("out of range %d-%d", lo, hi)
		}
		for v := a; v <= b; v += step {
			bits |= 1 << uint(v)
		}
	}
	return bits, nil
}

// Next returns the first time after t (to the minute) that the schedule runs.
func (s *Schedule) Next(t time.Time) time.Time {
	t = t.Truncate(time.Minute).Add(time.Minute)
	limit := t.AddDate(5, 0, 0) // impossible dates like Feb 30 stop here
	for t.Before(limit) {
		if s.mon&(1<<uint(t.Month())) == 0 {
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, t.Location())
			continue
		}
		if !s.dayMatches(t) {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, t.Location())
			continue
		}
		if s.hour&(1<<uint(t.Hour())) == 0 {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, t.Location())
			continue
		}
		if s.min&(1<<uint(t.Minute())) == 0 {
			t = t.Add(time.Minute)
			continue
		}
		return t
	}
	return time.Time{}
}

func (s *Schedule) dayMatches(t time.Time) bool {
	dom := s.dom&(1<<uint(t.Day())) != 0
	dow := s.dow&(1<<uint(t.Weekday())) != 0
	switch {
	case s.domAny && s.dowAny:
		return true
	case s.domAny:
		return dow
	case s.dowAny:
		return dom
	}
	return dom || dow
}
