package license

import (
	"fmt"
	"time"
)

// Problem types for refusals (RFC-005 section 5.6).
const (
	ProblemMissing = "urn:ceci:problem:license-missing"
	ProblemExpired = "urn:ceci:problem:license-expired"
	ProblemFeature = "urn:ceci:problem:license-feature"
)

// Denial is why a licensed feature is refused. It becomes a 402 problem.
type Denial struct {
	Type      string
	Detail    string
	Feature   string
	State     State
	LicenseID string
	ExpiredAt int64 // unix ms, for license-expired
}

func (d *Denial) Error() string { return d.Detail }

// Problem is the RFC 9457 body of the 402 answer.
func (d *Denial) Problem() map[string]any {
	p := map[string]any{"type": d.Type, "title": "Payment Required", "status": 402, "detail": d.Detail,
		"feature": d.Feature, "license_state": string(d.State)}
	if d.LicenseID != "" {
		p["license_id"] = d.LicenseID
	}
	if d.ExpiredAt != 0 {
		p["expired_at"] = time.UnixMilli(d.ExpiredAt).UTC().Format(time.RFC3339)
	}
	return p
}

// Require reports whether a licensed feature may be used now: nil when the
// license is ACTIVE or in GRACE and lists feature. Only new uses of
// licensed M5 features call it (RFC-005 section 5.5); nothing in M1–M4 does,
// and existing identities, data and renewals never do.
func (c *Controller) Require(feature string) *Denial {
	st := c.Status()
	return Deny(st, feature)
}

// Deny is Require for a given status.
func Deny(st Status, feature string) *Denial {
	const upload = " Upload a license in Settings → License or with `ceci license apply`."
	const unaffected = " Existing artifacts, certificates and data are not affected."
	d := &Denial{Feature: feature, State: st.State, LicenseID: st.LicenseID}
	switch st.State {
	case Active, Grace:
		for _, f := range st.Features {
			if f == feature {
				return nil
			}
		}
		d.Type = ProblemFeature
		d.Detail = fmt.Sprintf("%s is not included in license %s.", feature, st.LicenseID)
	case Expired:
		d.Type, d.ExpiredAt = ProblemExpired, st.NotAfter
		d.Detail = fmt.Sprintf("%s is paused: license %s expired on %s.%s Upload a renewed license in Settings → License or with `ceci license apply`.",
			feature, st.LicenseID, day(st.NotAfter), unaffected)
	case NotYetValid:
		d.Type = ProblemMissing
		d.Detail = fmt.Sprintf("%s needs a license: license %s starts on %s.", feature, st.LicenseID, day(st.NotBefore))
	default:
		d.Type = ProblemMissing
		d.Detail = fmt.Sprintf("%s needs a license; this CECI has none.%s", feature, upload)
	}
	return d
}
