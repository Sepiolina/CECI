// Package license verifies signed license files and keeps the license state
// (RFC-005 section 5). A license only ever switches licensed M5 features on:
// nothing in M1–M4 depends on it, and no state deletes or locks data.
package license

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"ceci/internal/sigenv"
)

// Payload is a v1 license (RFC-005 section 4.4). Every field is listed
// without omitempty so the strict decoder accepts each one when present.
type Payload struct {
	V               int      `json:"v"`
	LicenseID       string   `json:"license_id"`
	Customer        Customer `json:"customer"`
	IssuedAt        string   `json:"issued_at"`
	NotBefore       string   `json:"not_before"`
	NotAfter        string   `json:"not_after"`
	GracePeriodDays int      `json:"grace_period_days"`
	Instance        string   `json:"instance"`
	Limits          Limits   `json:"limits"`
	Features        []string `json:"features"`
	Notes           string   `json:"notes"`
}

type Customer struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

// Limits are non-negative; 0 or absent means unlimited.
type Limits struct {
	MaxAgents int64 `json:"max_agents"`
}

// License is a payload whose fields passed validation, with parsed times.
type License struct {
	Payload
	IssuedAtMs  int64
	NotBeforeMs int64
	NotAfterMs  int64
}

// GraceEndMs is when GRACE ends and EXPIRED begins.
func (l *License) GraceEndMs() int64 { return l.NotAfterMs + int64(l.GracePeriodDays)*dayMs }

// HasFeature reports whether the license lists f.
func (l *License) HasFeature(f string) bool {
	for _, x := range l.Features {
		if x == f {
			return true
		}
	}
	return false
}

const (
	dayMs       = int64(24 * time.Hour / time.Millisecond)
	MaxFeatures = 128
	MaxGrace    = 30
)

var (
	licenseIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	featureRe   = regexp.MustCompile(`^feature(:[a-z0-9_]+){1,3}$`)
	instanceRe  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ParsePayload decodes and validates a license payload. It does not check
// signatures: only call it on bytes returned by sigenv.Open, or for display
// of a file that is clearly marked as not verified.
func ParsePayload(b []byte) (*License, error) {
	var p Payload
	if err := sigenv.DecodeStrict(b, &p); err != nil {
		return nil, fmt.Errorf("license payload: %w", err)
	}
	l := &License{Payload: p}
	if err := l.validate(); err != nil {
		return nil, fmt.Errorf("license payload: %w", err)
	}
	return l, nil
}

func (l *License) validate() error {
	if l.V != 1 {
		return fmt.Errorf("version %d is not supported (this CECI reads v 1)", l.V)
	}
	if !licenseIDRe.MatchString(l.LicenseID) {
		return errors.New("license_id must be 1-64 letters, digits, '.', '_' or '-'")
	}
	if strings.TrimSpace(l.Customer.Name) == "" || len(l.Customer.Name) > 200 || len(l.Customer.ID) > 200 {
		return errors.New("customer.name is required (at most 200 bytes; customer.id at most 200)")
	}
	var err error
	if l.IssuedAtMs, err = parseTime("issued_at", l.IssuedAt); err != nil {
		return err
	}
	if l.NotBeforeMs, err = parseTime("not_before", l.NotBefore); err != nil {
		return err
	}
	if l.NotAfterMs, err = parseTime("not_after", l.NotAfter); err != nil {
		return err
	}
	if l.IssuedAtMs > l.NotBeforeMs || l.NotBeforeMs >= l.NotAfterMs {
		return errors.New("times must satisfy issued_at <= not_before < not_after")
	}
	if l.GracePeriodDays < 0 || l.GracePeriodDays > MaxGrace {
		return fmt.Errorf("grace_period_days must be 0-%d", MaxGrace)
	}
	if l.Instance != "" && !instanceRe.MatchString(l.Instance) {
		return errors.New(`instance must be "sha256:" and 64 lowercase hex digits`)
	}
	if l.Limits.MaxAgents < 0 {
		return errors.New("limits.max_agents must not be negative")
	}
	if len(l.Features) > MaxFeatures {
		return fmt.Errorf("at most %d features", MaxFeatures)
	}
	seen := map[string]bool{}
	for _, f := range l.Features {
		if !featureRe.MatchString(f) {
			return fmt.Errorf("feature %q does not match feature:name[:name[:name]] (a-z, 0-9, _)", clip(f))
		}
		if seen[f] {
			return fmt.Errorf("feature %q is listed twice", clip(f))
		}
		seen[f] = true
	}
	if l.Features == nil {
		l.Features = []string{}
	}
	if len(l.Notes) > 1024 {
		return errors.New("notes: at most 1024 bytes")
	}
	return nil
}

// parseTime accepts RFC 3339 times in UTC ("Z"), to the millisecond.
func parseTime(name, s string) (int64, error) {
	if !strings.HasSuffix(s, "Z") {
		return 0, fmt.Errorf("%s must be an RFC 3339 time in UTC ending in Z", name)
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return 0, fmt.Errorf("%s: %v", name, err)
	}
	if t.Nanosecond()%int(time.Millisecond) != 0 {
		return 0, fmt.Errorf("%s: at most millisecond precision", name)
	}
	return t.UnixMilli(), nil
}

// clip keeps error messages (which end up in the audit log) short.
func clip(s string) string {
	if len(s) > 64 {
		return s[:64] + "…"
	}
	return s
}
