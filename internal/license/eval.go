package license

import "time"

// State is where a license stands at one moment (RFC-005 section 5.2).
type State string

const (
	Unlicensed  State = "unlicensed"
	NotYetValid State = "not_yet_valid"
	Active      State = "active"
	Grace       State = "grace"
	Expired     State = "expired"
)

// States lists every state, for one-hot metrics.
var States = []State{Unlicensed, NotYetValid, Active, Grace, Expired}

// Eval is the state of l at now. It is a pure function: the controller only
// stores its result and acts when it changes.
//
//	now <  not_before                      NOT_YET_VALID
//	not_before <= now < not_after          ACTIVE
//	not_after  <= now < not_after + grace  GRACE
//	not_after + grace <= now               EXPIRED
func Eval(l *License, now time.Time) State {
	if l == nil {
		return Unlicensed
	}
	ms := now.UnixMilli()
	switch {
	case ms < l.NotBeforeMs:
		return NotYetValid
	case ms < l.NotAfterMs:
		return Active
	case ms < l.GraceEndMs():
		return Grace
	default:
		return Expired
	}
}
