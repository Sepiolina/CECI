package license

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"ceci/internal/audit"
	"ceci/internal/store"
	"ceci/internal/trust"
)

// Settings keys (RFC-005 section 3.1).
const (
	keyState      = "license.state"
	keyStateSince = "license.state_since"
	keyHighWater  = "license.clock_high_water"
	keyNotice     = "license.notice." // + license_id + "." + envelope hash prefix + "." + threshold
)

// Clock rollback protection (section 5.4).
const (
	skewTolerance     = time.Hour
	highWaterInterval = 10 * time.Minute
)

// warnDays are the reminders before not_after (section 5.3).
var warnDays = []int{30, 14, 7, 1}

// Error is a refusal with an HTTP status.
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string   { return e.Msg }
func (e *Error) HTTPStatus() int { return e.Status }

func errf(status int, format string, a ...any) error {
	return &Error{Status: status, Msg: fmt.Sprintf(format, a...)}
}

// Notice is a message for the webhooks.
type Notice struct {
	Event     string // license.warning | license.state
	State     State
	LicenseID string
	DaysLeft  int
	NotAfter  int64
	Text      string
}

// Options build a Controller.
type Options struct {
	Store *store.Store
	Audit *audit.Logger
	Log   *slog.Logger
	Trust Trust
	// Instance returns this CECI's id, "sha256:<hex>" of its root CA
	// certificate. A license with an instance must match it.
	Instance func() string
	// Notify sends a notice to the configured webhooks. Optional.
	Notify func(context.Context, Notice) error
	// Now is the wall clock; tests replace it.
	Now func() time.Time
}

// Controller holds the active license and its state.
type Controller struct {
	o      Options
	events trust.Sink // nil: no trust events

	mu         sync.Mutex
	cur        *loaded
	reason     string // why there is no usable license, when one is stored
	lastBad    int64  // row id of a stored license that did not verify
	highWater  int64  // unix ms
	hwSaved    int64
	skewLogged bool
}

type loaded struct {
	rowID      int64
	lic        *License
	kids       []string
	sha        string
	uploadedBy string
	uploadedAt int64
}

// SetTrustSink makes state changes emit license.state trust events.
func (c *Controller) SetTrustSink(s trust.Sink) { c.events = s }

func New(o Options) *Controller {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Instance == nil {
		o.Instance = func() string { return "" }
	}
	return &Controller{o: o}
}

// Load reads the active license and the clock high-water mark. The stored
// envelope is verified again: a license stays usable only while this
// build still trusts the key that signed it.
func (c *Controller) Load(ctx context.Context) error {
	if v, err := store.GetSetting(ctx, c.o.Store.R, keyHighWater); err == nil {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			c.mu.Lock()
			c.highWater, c.hwSaved = max(c.highWater, n), n
			c.mu.Unlock()
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return c.reload(ctx, true)
}

// reload picks up the active row when it changed (also when `ceci license`
// changed it while the server runs).
func (c *Controller) reload(ctx context.Context, force bool) error {
	var id, at int64
	var env []byte
	var by string
	err := c.o.Store.R.QueryRowContext(ctx, `SELECT id, envelope, uploaded_by, uploaded_at FROM licenses WHERE active = 1`).
		Scan(&id, &env, &by, &at)
	c.mu.Lock()
	defer c.mu.Unlock()
	if errors.Is(err, sql.ErrNoRows) {
		c.cur, c.reason = nil, ""
		return nil
	}
	if err != nil {
		return err
	}
	if !force && c.cur != nil && c.cur.rowID == id {
		return nil
	}
	if !force && c.cur == nil && c.reason != "" && c.lastBad == id {
		return nil
	}
	l, kids, verr := c.o.Trust.Verify(env)
	if verr == nil {
		verr = c.checkInstance(l)
	}
	if verr != nil {
		c.cur, c.lastBad = nil, id
		c.reason = "the stored license is not accepted by this build: " + verr.Error()
		c.o.Log.Warn("license not usable", "err", verr)
		return nil
	}
	c.cur = &loaded{rowID: id, lic: l, kids: kids, sha: sha(env), uploadedBy: by, uploadedAt: at}
	c.reason, c.lastBad = "", 0
	return nil
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func (c *Controller) checkInstance(l *License) error {
	if l.Instance == "" {
		return nil
	}
	if have := c.o.Instance(); l.Instance != have {
		return fmt.Errorf("the license is for installation %s, this CECI is %s", l.Instance, have)
	}
	return nil
}

// now is the time licenses are evaluated at: the wall clock, unless it is
// more than an hour behind the highest time seen, then that time (a clock
// rolled back cannot extend a license). Call with c.mu held.
func (c *Controller) nowLocked() (time.Time, bool) {
	wall := c.o.Now()
	ms := wall.UnixMilli()
	if ms > c.highWater {
		c.highWater = ms
	}
	if time.Duration(c.highWater-ms)*time.Millisecond > skewTolerance {
		return time.UnixMilli(c.highWater), true
	}
	return wall, false
}

// Status is the license as the API, CLI and UI show it. It never contains
// the envelope.
type Status struct {
	State         State    `json:"state"`
	Reason        string   `json:"reason,omitempty"`
	LicenseID     string   `json:"license_id,omitempty"`
	Customer      string   `json:"customer,omitempty"`
	CustomerID    string   `json:"customer_id,omitempty"`
	IssuedAt      int64    `json:"issued_at,omitempty"`
	NotBefore     int64    `json:"not_before,omitempty"`
	NotAfter      int64    `json:"not_after,omitempty"`
	GraceDays     int      `json:"grace_period_days"`
	GraceEnd      int64    `json:"grace_end,omitempty"`
	DaysLeft      int      `json:"days_left"` // until not_after; negative once past
	Features      []string `json:"features"`
	MaxAgents     int64    `json:"max_agents"` // 0: unlimited
	SeatsUsed     *int64   `json:"seats_used"` // null until fleet enrollment exists (RFC-005 PR 10)
	Instance      string   `json:"instance,omitempty"`
	Notes         string   `json:"notes,omitempty"`
	SHA256        string   `json:"sha256,omitempty"`
	VendorKeyIDs  []string `json:"vendor_key_ids,omitempty"` // that signed this license
	UploadedBy    string   `json:"uploaded_by,omitempty"`
	UploadedAt    int64    `json:"uploaded_at,omitempty"`
	TrustSource   string   `json:"trust_source"`    // built-in | config | none
	TrustedKeyIDs []string `json:"trusted_key_ids"` // this build's vendor keys
	Now           int64    `json:"now"`             // the time the state was evaluated at
	ClockSkew     bool     `json:"clock_skew"`      // the wall clock is behind the highest time seen
	HighWater     int64    `json:"clock_high_water"`
}

// Status evaluates the active license now.
func (c *Controller) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.statusLocked()
}

func (c *Controller) statusLocked() Status {
	now, skew := c.nowLocked()
	s := Status{State: Unlicensed, Reason: c.reason, Features: []string{}, TrustSource: c.o.Trust.Source,
		TrustedKeyIDs: c.o.Trust.KeyIDs, Now: now.UnixMilli(), ClockSkew: skew, HighWater: c.highWater}
	if s.TrustedKeyIDs == nil {
		s.TrustedKeyIDs = []string{}
	}
	if c.cur == nil {
		return s
	}
	l := c.cur.lic
	s.State = Eval(l, now)
	s.LicenseID, s.Customer, s.CustomerID = l.LicenseID, l.Customer.Name, l.Customer.ID
	s.IssuedAt, s.NotBefore, s.NotAfter = l.IssuedAtMs, l.NotBeforeMs, l.NotAfterMs
	s.GraceDays, s.GraceEnd = l.GracePeriodDays, l.GraceEndMs()
	s.DaysLeft = daysLeft(l.NotAfterMs, now.UnixMilli())
	s.Features = append([]string{}, l.Features...)
	s.MaxAgents, s.Instance, s.Notes = l.Limits.MaxAgents, l.Instance, l.Notes
	s.SHA256, s.VendorKeyIDs = c.cur.sha, c.cur.kids
	s.UploadedBy, s.UploadedAt = c.cur.uploadedBy, c.cur.uploadedAt
	return s
}

// daysLeft rounds toward the deadline: 0 means less than a day.
func daysLeft(until, now int64) int {
	d := until - now
	if d < 0 {
		return -int((-d + dayMs - 1) / dayMs)
	}
	return int(d / dayMs)
}

// Apply verifies env and makes it the active license. An envelope that does
// not verify is never stored. A license that ends earlier than the active
// one needs force and a reason, so an old file is not re-applied by mistake.
func (c *Controller) Apply(ctx context.Context, ev audit.Event, env []byte, force bool, reason string) (Status, error) {
	l, kids, err := c.verifyForApply(env, force, reason)
	if err != nil {
		c.logFailure(ctx, ev, "license.apply", err)
		return Status{}, err
	}
	sum := sha(env)
	c.mu.Lock()
	now, _ := c.nowLocked()
	c.mu.Unlock()
	nowMs := now.UnixMilli()
	err = c.o.Store.Tx(ctx, func(tx *store.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM licenses WHERE sha256 = ?", sum).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return errf(409, "this license file was already uploaded")
		}
		var oldID, oldNB, oldNA int64
		var oldLic string
		var oldGrace int
		err := tx.QueryRowContext(ctx, "SELECT id, license_id, not_before, not_after, grace_days FROM licenses WHERE active = 1").
			Scan(&oldID, &oldLic, &oldNB, &oldNA, &oldGrace)
		old := &License{NotBeforeMs: oldNB, NotAfterMs: oldNA, Payload: Payload{GracePeriodDays: oldGrace}}
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		case l.NotAfterMs < oldNA && !force:
			return errf(409, "license %s ends on %s, before the active license %s (%s): to use it anyway, apply with force and a reason",
				l.LicenseID, day(l.NotAfterMs), oldLic, day(oldNA))
		case Eval(l, now) == NotYetValid && (Eval(old, now) == Active || Eval(old, now) == Grace) && !force:
			// The new license would replace one that still counts, and
			// licensed features would be off until it starts.
			return errf(409, "license %s starts on %s; applying it now would replace %s, which is still in use: apply it on or after %s, or use force and a reason",
				l.LicenseID, day(l.NotBeforeMs), oldLic, day(l.NotBeforeMs))
		default:
			if _, err := tx.ExecContext(ctx, "UPDATE licenses SET active = 0, replaced_at = ? WHERE id = ?", nowMs, oldID); err != nil {
				return err
			}
		}
		payload, _ := json.Marshal(l.Payload)
		kidsJSON, _ := json.Marshal(kids)
		if _, err := tx.ExecContext(ctx, `INSERT INTO licenses(license_id, customer, envelope, payload, sha256, vendor_kids,
			issued_at, not_before, not_after, grace_days, active, uploaded_by, uploaded_at) VALUES(?,?,?,?,?,?,?,?,?,?,1,?,?)`,
			l.LicenseID, l.Customer.Name, env, string(payload), sum, string(kidsJSON), l.IssuedAtMs, l.NotBeforeMs, l.NotAfterMs,
			l.GracePeriodDays, actor(ev), nowMs); err != nil {
			return err
		}
		ev.Action, ev.Resource, ev.Outcome = "license.apply", "license", audit.OutcomeAllow
		ev.Reason = reason
		detail := map[string]any{"license_id": l.LicenseID, "customer": l.Customer.Name, "sha256": sum,
			"not_before": l.NotBefore, "not_after": l.NotAfter, "grace_period_days": l.GracePeriodDays,
			"features": l.Features, "max_agents": l.Limits.MaxAgents, "vendor_key_ids": kids, "force": force}
		if oldLic != "" {
			detail["replaced"] = oldLic
		}
		ev.Detail = merge(ev.Detail, detail)
		return c.o.Audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		var le *Error
		if errors.As(err, &le) {
			c.logFailure(ctx, ev, "license.apply", err)
		}
		return Status{}, err
	}
	if err := c.reload(ctx, true); err != nil {
		return Status{}, err
	}
	c.Check(ctx)
	return c.Status(), nil
}

func (c *Controller) verifyForApply(env []byte, force bool, reason string) (*License, []string, error) {
	if len(env) == 0 {
		return nil, nil, errf(400, "empty license file")
	}
	if force && strings.TrimSpace(reason) == "" {
		return nil, nil, errf(400, "force needs a reason")
	}
	if len(reason) > 500 {
		return nil, nil, errf(400, "reason: at most 500 bytes")
	}
	l, kids, err := c.o.Trust.Verify(env)
	if err != nil {
		return nil, nil, errf(400, "license rejected, nothing was stored: %v", err)
	}
	if err := c.checkInstance(l); err != nil {
		return nil, nil, errf(400, "license rejected, nothing was stored: %v", err)
	}
	c.mu.Lock()
	now, _ := c.nowLocked()
	c.mu.Unlock()
	if Eval(l, now) == Expired {
		return nil, nil, errf(400, "license %s expired on %s (grace period included), nothing was stored", l.LicenseID, day(l.GraceEndMs()))
	}
	return l, kids, nil
}

// logFailure audits a refused license change (outside any transaction).
func (c *Controller) logFailure(ctx context.Context, ev audit.Event, action string, err error) {
	ev.Action, ev.Resource, ev.Outcome, ev.Reason = action, "license", audit.OutcomeError, err.Error()
	c.o.Audit.Log(ctx, ev)
}

// Remove clears the active flag: CECI is UNLICENSED again. The row stays
// for the history; nothing else changes.
func (c *Controller) Remove(ctx context.Context, ev audit.Event, reason string) (Status, error) {
	if strings.TrimSpace(reason) == "" {
		return Status{}, errf(400, "a reason is required")
	}
	if len(reason) > 500 {
		return Status{}, errf(400, "reason: at most 500 bytes")
	}
	err := c.o.Store.Tx(ctx, func(tx *store.Tx) error {
		var id int64
		var lic string
		err := tx.QueryRowContext(ctx, "SELECT id, license_id FROM licenses WHERE active = 1").Scan(&id, &lic)
		if errors.Is(err, sql.ErrNoRows) {
			return errf(404, "no license is active")
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE licenses SET active = 0, replaced_at = ? WHERE id = ?", store.Now(), id); err != nil {
			return err
		}
		ev.Action, ev.Resource, ev.Outcome, ev.Reason = "license.remove", "license", audit.OutcomeAllow, reason
		ev.Detail = merge(ev.Detail, map[string]any{"license_id": lic})
		return c.o.Audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return Status{}, err
	}
	if err := c.reload(ctx, true); err != nil {
		return Status{}, err
	}
	c.Check(ctx)
	return c.Status(), nil
}

// ResetClock sets the high-water mark back to the wall clock, after the
// clock was wrongly set into the future. Local CLI only, audited.
func (c *Controller) ResetClock(ctx context.Context, ev audit.Event, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return errf(400, "a reason is required")
	}
	c.mu.Lock()
	old := c.highWater
	wall := c.o.Now().UnixMilli()
	c.mu.Unlock()
	err := c.o.Store.Tx(ctx, func(tx *store.Tx) error {
		if err := store.SetSetting(ctx, tx, keyHighWater, strconv.FormatInt(wall, 10)); err != nil {
			return err
		}
		ev.Action, ev.Resource, ev.Outcome, ev.Reason = "license.clock_reset", "license", audit.OutcomeAllow, reason
		ev.Detail = merge(ev.Detail, map[string]any{"old_high_water": time.UnixMilli(old).UTC().Format(time.RFC3339),
			"new_high_water": time.UnixMilli(wall).UTC().Format(time.RFC3339)})
		return c.o.Audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.highWater, c.hwSaved, c.skewLogged = wall, wall, false
	c.mu.Unlock()
	return nil
}

// HistoryRow is one stored license, without its envelope.
type HistoryRow struct {
	ID           int64    `json:"id"`
	LicenseID    string   `json:"license_id"`
	Customer     string   `json:"customer"`
	SHA256       string   `json:"sha256"`
	VendorKeyIDs []string `json:"vendor_key_ids"`
	IssuedAt     int64    `json:"issued_at"`
	NotBefore    int64    `json:"not_before"`
	NotAfter     int64    `json:"not_after"`
	GraceDays    int      `json:"grace_period_days"`
	Active       bool     `json:"active"`
	UploadedBy   string   `json:"uploaded_by"`
	UploadedAt   int64    `json:"uploaded_at"`
	ReplacedAt   *int64   `json:"replaced_at"`
}

// History lists stored licenses, newest first.
func (c *Controller) History(ctx context.Context) ([]HistoryRow, error) {
	rows, err := c.o.Store.R.QueryContext(ctx, `SELECT id, license_id, customer, sha256, vendor_kids, issued_at, not_before,
		not_after, grace_days, active, uploaded_by, uploaded_at, replaced_at FROM licenses ORDER BY id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HistoryRow{}
	for rows.Next() {
		var h HistoryRow
		var kids string
		var replaced sql.NullInt64
		if err := rows.Scan(&h.ID, &h.LicenseID, &h.Customer, &h.SHA256, &kids, &h.IssuedAt, &h.NotBefore, &h.NotAfter,
			&h.GraceDays, &h.Active, &h.UploadedBy, &h.UploadedAt, &replaced); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(kids), &h.VendorKeyIDs)
		if replaced.Valid {
			h.ReplacedAt = &replaced.Int64
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Run checks the license every minute until ctx ends.
func (c *Controller) Run(ctx context.Context) {
	c.Check(ctx)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.Check(ctx)
		}
	}
}

// Check reloads the active license if it changed, announces a state change
// once, sends due warnings, records a clock rollback and saves the clock
// high-water mark. What was announced is kept in settings, so a restart, or
// a second process such as `ceci license`, does not announce it again.
func (c *Controller) Check(ctx context.Context) {
	if err := c.reload(ctx, false); err != nil {
		c.o.Log.Warn("license reload", "err", err)
		return
	}
	c.mu.Lock()
	st := c.statusLocked()
	saveHW := c.highWater-c.hwSaved >= highWaterInterval.Milliseconds()
	hw := c.highWater
	logSkew := st.ClockSkew && !c.skewLogged
	if st.ClockSkew {
		c.skewLogged = true
	} else {
		c.skewLogged = false
	}
	c.mu.Unlock()

	if saveHW {
		if err := store.SetSetting(ctx, c.o.Store.W, keyHighWater, strconv.FormatInt(hw, 10)); err == nil {
			c.mu.Lock()
			c.hwSaved = hw
			c.mu.Unlock()
		}
	}
	if logSkew {
		c.o.Audit.Log(ctx, systemEvent("license.clock_skew", map[string]any{
			"wall_clock": time.UnixMilli(c.o.Now().UnixMilli()).UTC().Format(time.RFC3339),
			"high_water": time.UnixMilli(hw).UTC().Format(time.RFC3339)}))
		c.o.Log.Warn("the system clock is more than an hour behind the latest time CECI has seen; licenses are evaluated at that time",
			"high_water", time.UnixMilli(hw).UTC())
	}
	c.transition(ctx, st)
	c.warn(ctx, st)
}

func systemEvent(action string, detail map[string]any) audit.Event {
	return audit.Event{Action: action, Resource: "license", ActorName: "system", ActorKind: "system", Outcome: audit.OutcomeAllow, Detail: detail}
}

func (c *Controller) transition(ctx context.Context, st Status) {
	var old string
	changed := false
	err := c.o.Store.Tx(ctx, func(tx *store.Tx) error {
		v, err := store.GetSetting(ctx, tx, keyState)
		switch {
		case errors.Is(err, store.ErrNotFound):
			v = string(Unlicensed)
		case err != nil:
			return err
		}
		old = v
		if v == string(st.State) {
			return nil
		}
		if err := store.SetSetting(ctx, tx, keyState, string(st.State)); err != nil {
			return err
		}
		if err := store.SetSetting(ctx, tx, keyStateSince, strconv.FormatInt(st.Now, 10)); err != nil {
			return err
		}
		detail := map[string]any{"old": old, "new": string(st.State)}
		if st.LicenseID != "" {
			detail["license_id"], detail["not_after"] = st.LicenseID, time.UnixMilli(st.NotAfter).UTC().Format(time.RFC3339)
		}
		if st.Reason != "" {
			detail["reason"] = st.Reason
		}
		changed = true
		ev := map[string]any{"state": string(st.State), "license_id": st.LicenseID}
		if st.LicenseID != "" {
			ev["not_after"] = time.UnixMilli(st.NotAfter).UTC().Format(time.RFC3339)
			ev["grace_until"] = time.UnixMilli(st.GraceEnd).UTC().Format(time.RFC3339)
		}
		if err := trust.Emit(ctx, c.events, tx, trust.LicenseState, ev); err != nil {
			return err
		}
		return c.o.Audit.LogTx(ctx, tx, systemEvent("license.state", detail))
	})
	if err != nil {
		c.o.Log.Warn("license state", "err", err)
		return
	}
	if !changed {
		return
	}
	c.o.Log.Info("license state changed", "old", old, "new", st.State, "license_id", st.LicenseID)
	c.send(ctx, Notice{Event: "license.state", State: st.State, LicenseID: st.LicenseID, DaysLeft: st.DaysLeft,
		NotAfter: st.NotAfter, Text: stateText(st)})
}

// warn sends the 30/14/7/1-day reminders once each, and one a day in GRACE.
func (c *Controller) warn(ctx context.Context, st Status) {
	var keys []string
	threshold := 0
	switch st.State {
	case Active:
		left := st.NotAfter - st.Now
		for _, d := range warnDays {
			if left <= int64(d)*dayMs {
				keys = append(keys, strconv.Itoa(d))
				threshold = d
			}
		}
	case Grace:
		// Day 0 is announced by the state change itself.
		if n := (st.Now - st.NotAfter) / dayMs; n >= 1 {
			keys = []string{"grace." + strconv.FormatInt(n, 10)}
		}
	}
	if len(keys) == 0 {
		return
	}
	// The envelope hash is part of the key: a renewed file with the same
	// license_id warns again before its own end.
	prefix := keyNotice + st.LicenseID + "." + st.SHA256[:12] + "."
	fresh := false
	err := c.o.Store.Tx(ctx, func(tx *store.Tx) error {
		for _, k := range keys {
			if _, err := store.GetSetting(ctx, tx, prefix+k); errors.Is(err, store.ErrNotFound) {
				fresh = true
				if err := store.SetSetting(ctx, tx, prefix+k, strconv.FormatInt(st.Now, 10)); err != nil {
					return err
				}
			} else if err != nil {
				return err
			}
		}
		if !fresh {
			return nil
		}
		detail := map[string]any{"license_id": st.LicenseID, "state": string(st.State), "days_left": st.DaysLeft,
			"not_after": time.UnixMilli(st.NotAfter).UTC().Format(time.RFC3339)}
		if threshold > 0 {
			detail["threshold_days"] = threshold
		}
		return c.o.Audit.LogTx(ctx, tx, systemEvent("license.warning", detail))
	})
	if err != nil {
		c.o.Log.Warn("license warning", "err", err)
		return
	}
	if fresh {
		c.send(ctx, Notice{Event: "license.warning", State: st.State, LicenseID: st.LicenseID, DaysLeft: st.DaysLeft,
			NotAfter: st.NotAfter, Text: stateText(st)})
	}
}

func (c *Controller) send(ctx context.Context, n Notice) {
	if c.o.Notify == nil {
		return
	}
	if err := c.o.Notify(ctx, n); err != nil {
		c.o.Log.Warn("license notification failed", "err", err)
		e := systemEvent("license.notify", map[string]any{"event": n.Event, "license_id": n.LicenseID})
		e.Outcome, e.Reason = audit.OutcomeError, err.Error()
		c.o.Audit.Log(ctx, e)
	}
}

func day(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02") }

func plural(n int) string {
	if n == 1 {
		return "1 day"
	}
	return strconv.Itoa(n) + " days"
}

// stateText is the human message for a state, used by webhooks and the CLI.
func stateText(st Status) string {
	const unaffected = " Existing data, certificates and identities are not affected."
	switch st.State {
	case Unlicensed:
		if st.Reason != "" {
			return "CECI has no usable license: " + st.Reason + "."
		}
		return "CECI has no license. Licensed features are off; everything else works as before."
	case NotYetValid:
		return fmt.Sprintf("License %s starts on %s.", st.LicenseID, day(st.NotBefore))
	case Active:
		if st.DaysLeft <= warnDays[0] {
			return fmt.Sprintf("License %s expires in %s (%s). Upload a renewed license in Settings → License or with `ceci license apply`.",
				st.LicenseID, plural(max(st.DaysLeft, 0)), day(st.NotAfter))
		}
		return fmt.Sprintf("License %s is active until %s.", st.LicenseID, day(st.NotAfter))
	case Grace:
		return fmt.Sprintf("License %s expired on %s. The grace period ends on %s: then new fleet enrollments and new code signing pause."+unaffected,
			st.LicenseID, day(st.NotAfter), day(st.GraceEnd))
	case Expired:
		return fmt.Sprintf("License %s expired on %s and its grace period has ended: new fleet enrollments and new code signing are paused."+unaffected,
			st.LicenseID, day(st.NotAfter))
	}
	return ""
}

// Text is the human message for st.
func (st Status) Text() string { return stateText(st) }

func actor(ev audit.Event) string {
	if ev.ActorName != "" {
		return ev.ActorName
	}
	return "unknown"
}

func merge(a, b map[string]any) map[string]any {
	if a == nil {
		return b
	}
	for k, v := range b {
		a[k] = v
	}
	return a
}
