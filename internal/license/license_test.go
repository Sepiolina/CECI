package license

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ceci/internal/audit"
	"ceci/internal/config"
	"ceci/internal/sigenv"
	"ceci/internal/store"
	"ceci/internal/trust"
)

// ---- fixtures ----

type vendor struct {
	signer *sigenv.Ed25519Signer
	trust  sigenv.TrustSet
	file   []byte // ceci-trust/v1
}

func newVendor(t *testing.T) vendor {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := sigenv.NewEd25519Signer(priv)
	if err != nil {
		t.Fatal(err)
	}
	f := sigenv.TrustFile{Format: sigenv.TrustFormat, Context: sigenv.ContextLicense, Keys: []sigenv.TrustFileKey{{
		Alg: sigenv.AlgEd25519, KeyID: s.KeyID(), PublicKey: base64.RawURLEncoding.EncodeToString(s.Public()), Required: true}}}
	b, _ := json.Marshal(f)
	ts, err := sigenv.ParseTrustSet(b)
	if err != nil {
		t.Fatal(err)
	}
	return vendor{signer: s, trust: ts, file: b}
}

func (v vendor) seal(t *testing.T, p map[string]any) []byte {
	t.Helper()
	b, _ := json.Marshal(p)
	env, err := sigenv.Seal(sigenv.ContextLicense, sigenv.TypeLicense, b, v.signer)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

var t0 = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// payload is a valid license from t0 for one year with 21 days of grace.
func payload(mut ...func(map[string]any)) map[string]any {
	p := map[string]any{"v": 1, "license_id": "LIC-2027-0001", "customer": map[string]any{"name": "Example GmbH", "id": "C-1"},
		"issued_at": ts(t0), "not_before": ts(t0), "not_after": ts(t0.AddDate(1, 0, 0)), "grace_period_days": 21,
		"limits": map[string]any{"max_agents": 100}, "features": []string{"feature:fleet", "feature:codesign"}, "notes": ""}
	for _, m := range mut {
		m(p)
	}
	return p
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time)     { c.mu.Lock(); c.t = t; c.mu.Unlock() }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type fixture struct {
	st      *store.Store
	audit   *audit.Logger
	clock   *clock
	vendor  vendor
	notices *[]Notice
	inst    string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	al, err := audit.New(context.Background(), st, config.Default().Audit, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{st: st, audit: al, clock: &clock{t: t0.Add(time.Hour)}, vendor: newVendor(t), notices: &[]Notice{},
		inst: "sha256:" + strings.Repeat("ab", 32)}
}

// controller is a fresh controller on the fixture's database, like a restart.
func (f *fixture) controller(t *testing.T, sets ...sigenv.TrustSet) *Controller {
	t.Helper()
	if len(sets) == 0 {
		sets = []sigenv.TrustSet{f.vendor.trust}
	}
	var mu sync.Mutex
	c := New(Options{Store: f.st, Audit: f.audit, Trust: newTrust(sets, "config"), Now: f.clock.now,
		Instance: func() string { return f.inst },
		Notify: func(_ context.Context, n Notice) error {
			mu.Lock()
			*f.notices = append(*f.notices, n)
			mu.Unlock()
			return nil
		}})
	c.SetTrustSink(trust.TableSink{})
	if err := c.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *fixture) auditCount(t *testing.T, action string) int {
	t.Helper()
	var n int
	if err := f.st.R.QueryRow("SELECT COUNT(*) FROM audit WHERE action = ?", action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *fixture) rows(t *testing.T) int {
	t.Helper()
	var n int
	f.st.R.QueryRow("SELECT COUNT(*) FROM licenses").Scan(&n)
	return n
}

var cli = audit.Event{ActorName: "tester", ActorKind: "user"}

func status(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// ---- payload ----

func TestParsePayload(t *testing.T) {
	b, _ := json.Marshal(payload())
	l, err := ParsePayload(b)
	if err != nil {
		t.Fatal(err)
	}
	if l.NotBeforeMs != t0.UnixMilli() || l.GraceEndMs() != t0.AddDate(1, 0, 21).UnixMilli() || !l.HasFeature("feature:fleet") {
		t.Fatalf("parsed: %+v", l)
	}
	// Optional fields may be left out.
	min := `{"v":1,"license_id":"L1","customer":{"name":"X"},"issued_at":"2027-01-01T00:00:00Z","not_before":"2027-01-01T00:00:00Z","not_after":"2027-02-01T00:00:00Z","grace_period_days":0}`
	if l, err := ParsePayload([]byte(min)); err != nil || l.Features == nil {
		t.Fatalf("minimal payload: %v", err)
	}

	set := func(k string, v any) func(map[string]any) { return func(p map[string]any) { p[k] = v } }
	cases := map[string]func(map[string]any){
		"v 2":                  set("v", 2),
		"unknown field":        set("seats", 5),
		"empty license_id":     set("license_id", ""),
		"license_id slash":     set("license_id", "a/b"),
		"license_id too long":  set("license_id", strings.Repeat("a", 65)),
		"no customer":          set("customer", map[string]any{"name": " "}),
		"unknown customer key": set("customer", map[string]any{"name": "x", "vat": "1"}),
		"offset not Z":         set("not_after", "2028-01-01T00:00:00+00:00"),
		"lowercase z":          set("not_after", "2028-01-01T00:00:00z"),
		"date only":            set("not_after", "2028-01-01"),
		"sub-millisecond":      set("not_after", "2028-01-01T00:00:00.0000001Z"),
		"issued after start":   set("issued_at", ts(t0.Add(time.Second))),
		"start equals end":     set("not_after", ts(t0)),
		"end before start":     set("not_after", ts(t0.Add(-time.Hour))),
		"grace negative":       set("grace_period_days", -1),
		"grace 31":             set("grace_period_days", 31),
		"grace fraction":       set("grace_period_days", 1.5),
		"grace string":         set("grace_period_days", "7"),
		"instance malformed":   set("instance", "sha256:ABCD"),
		"instance uppercase":   set("instance", "sha256:"+strings.Repeat("AB", 32)),
		"max_agents negative":  set("limits", map[string]any{"max_agents": -1}),
		"unknown limit":        set("limits", map[string]any{"max_projects": 1}),
		"feature bad":          set("features", []string{"fleet"}),
		"feature upper":        set("features", []string{"feature:Fleet"}),
		"feature too deep":     set("features", []string{"feature:a:b:c:d"}),
		"feature twice":        set("features", []string{"feature:fleet", "feature:fleet"}),
		"notes too long":       set("notes", strings.Repeat("n", 1025)),
		"too many features": func(p map[string]any) {
			fs := []string{}
			for i := 0; i <= MaxFeatures; i++ {
				fs = append(fs, fmt.Sprintf("feature:f%d", i))
			}
			p["features"] = fs
		},
	}
	for name, mut := range cases {
		b, _ := json.Marshal(payload(mut))
		if _, err := ParsePayload(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Byte-level tricks the strict decoder refuses.
	good, _ := json.Marshal(payload())
	for name, b := range map[string]string{
		"duplicate key":    strings.Replace(string(good), `"v":1`, `"v":1,"v":1`, 1),
		"case-variant key": strings.Replace(string(good), `"license_id"`, `"License_id"`, 1),
		"trailing data":    string(good) + "{}",
		"BOM":              "\xef\xbb\xbf" + string(good),
	} {
		if _, err := ParsePayload([]byte(b)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// ---- state machine ----

func TestEvalBoundaries(t *testing.T) {
	b, _ := json.Marshal(payload())
	l, _ := ParsePayload(b)
	ms := time.Millisecond
	nb, na, ge := time.UnixMilli(l.NotBeforeMs), time.UnixMilli(l.NotAfterMs), time.UnixMilli(l.GraceEndMs())
	cases := []struct {
		at   time.Time
		want State
	}{
		{nb.Add(-ms), NotYetValid}, {nb, Active}, {nb.Add(ms), Active},
		{na.Add(-ms), Active}, {na, Grace}, {na.Add(ms), Grace},
		{ge.Add(-ms), Grace}, {ge, Expired}, {ge.Add(ms), Expired},
		{nb.AddDate(-50, 0, 0), NotYetValid}, {ge.AddDate(50, 0, 0), Expired},
	}
	for _, c := range cases {
		if got := Eval(l, c.at); got != c.want {
			t.Errorf("at %s: %s, want %s", c.at.Format(time.RFC3339Nano), got, c.want)
		}
	}
	if Eval(nil, t0) != Unlicensed {
		t.Error("nil license")
	}
	// Without grace, not_after is already EXPIRED.
	b, _ = json.Marshal(payload(func(p map[string]any) { p["grace_period_days"] = 0 }))
	l0, _ := ParsePayload(b)
	if Eval(l0, na.Add(-ms)) != Active || Eval(l0, na) != Expired {
		t.Error("grace 0 boundary")
	}
}

// ---- verification ----

func TestVerifyRejects(t *testing.T) {
	v := newVendor(t)
	other := newVendor(t)
	trust := newTrust([]sigenv.TrustSet{v.trust}, "config")
	b, _ := json.Marshal(payload())
	if _, kids, err := trust.Verify(v.seal(t, payload())); err != nil || len(kids) != 1 || kids[0] != v.signer.KeyID() {
		t.Fatalf("valid: %v %v", kids, err)
	}
	wrongCtx, _ := sigenv.Seal(sigenv.ContextArtifact, sigenv.TypeLicense, b, v.signer)
	wrongType, _ := sigenv.Seal(sigenv.ContextLicense, sigenv.TypeAttestation, b, v.signer)
	tampered := v.seal(t, payload())
	var e map[string]any
	json.Unmarshal(tampered, &e)
	p2, _ := json.Marshal(payload(func(p map[string]any) { p["not_after"] = ts(t0.AddDate(10, 0, 0)) }))
	e["payload"] = base64.RawURLEncoding.EncodeToString(p2)
	tampered, _ = json.Marshal(e)
	badPayload, _ := sigenv.Seal(sigenv.ContextLicense, sigenv.TypeLicense, []byte(`{"v":1}`), v.signer)
	for name, env := range map[string][]byte{
		"wrong context":    wrongCtx,
		"wrong type":       wrongType,
		"tampered payload": tampered,
		"unknown signer":   other.seal(t, payload()),
		"invalid payload":  badPayload,
		"garbage":          []byte("not a license"),
	} {
		if _, _, err := trust.Verify(env); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, err := (Trust{}).Verify(v.seal(t, payload())); !errors.Is(err, errNoTrust) {
		t.Errorf("no trust: %v", err)
	}
	// Rotation: a license verifies if any one pinned set accepts it.
	both := newTrust([]sigenv.TrustSet{other.trust, v.trust}, "built-in")
	if _, _, err := both.Verify(v.seal(t, payload())); err != nil {
		t.Errorf("second set: %v", err)
	}
}

// TestBuiltInVendorKeys pins the keys every CECI built from this repository
// accepts licenses from. Changing them is a decision: update this test and
// RFC-005 section 4.5 with it.
func TestBuiltInVendorKeys(t *testing.T) {
	tr, err := LoadTrust("")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ed25519:_h3af0WwoDeOPfzNs_xLOH", "mldsa65:8TJIQzNPigtP59A8YJiD6Z"}
	if tr.Source != "built-in" || len(tr.Sets) != 1 || !slices.Equal(tr.KeyIDs, want) {
		t.Fatalf("built-in vendor keys changed: %+v", tr)
	}
	for _, k := range tr.Sets[0].Keys {
		if !k.Required {
			t.Errorf("%s is optional: a license must be signed by both keys", k.Verifier.KeyID())
		}
	}

	// A license.trust_bundle cannot add a key to them.
	v := newVendor(t)
	bundle := filepath.Join(t.TempDir(), "bundle.json")
	os.WriteFile(bundle, v.file, 0o600)
	tr, err = LoadTrust(bundle)
	if err != nil || tr.Source != "built-in" || !slices.Equal(tr.KeyIDs, want) || tr.Note == "" {
		t.Fatalf("with a bundle: %+v %v", tr, err)
	}
	if _, _, err := tr.Verify(v.seal(t, payload())); err == nil {
		t.Fatal("a license by a key from the bundle was accepted")
	}
}

// TestLoadTrustBundle: a build without compiled-in keys reads the bundle.
func TestLoadTrustBundle(t *testing.T) {
	none := []byte("[]")
	if tr, err := loadTrust(none, ""); err != nil || tr.Source != "none" || len(tr.Sets) != 0 {
		t.Fatalf("no keys at all: %+v %v", tr, err)
	}
	dir := t.TempDir()
	v1, v2 := newVendor(t), newVendor(t)
	one := filepath.Join(dir, "one.json")
	os.WriteFile(one, v1.file, 0o600)
	if tr, err := loadTrust(none, one); err != nil || tr.Source != "config" || len(tr.KeyIDs) != 1 {
		t.Fatalf("bundle: %+v %v", tr, err)
	}
	arr := filepath.Join(dir, "arr.json")
	os.WriteFile(arr, []byte("["+string(v1.file)+","+string(v2.file)+"]"), 0o600)
	if tr, err := loadTrust(none, arr); err != nil || len(tr.Sets) != 2 || len(tr.KeyIDs) != 2 {
		t.Fatalf("array: %+v %v", tr, err)
	}
	art := filepath.Join(dir, "artifact.json")
	os.WriteFile(art, []byte(strings.Replace(string(v1.file), sigenv.ContextLicense, sigenv.ContextArtifact, 1)), 0o600)
	empty := filepath.Join(dir, "empty.json")
	os.WriteFile(empty, []byte("[]"), 0o600)
	for name, p := range map[string]string{"artifact context": art, "empty": empty, "missing": filepath.Join(dir, "nope.json")} {
		if _, err := loadTrust(none, p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// ---- controller ----

func TestApplyAndReplace(t *testing.T) {
	f := newFixture(t)
	c := f.controller(t)
	ctx := context.Background()
	if st := c.Status(); st.State != Unlicensed {
		t.Fatalf("start: %s", st.State)
	}
	st, err := c.Apply(ctx, cli, f.vendor.seal(t, payload()), false, "")
	if err != nil {
		t.Fatal(err)
	}
	if st.State != Active || st.LicenseID != "LIC-2027-0001" || st.MaxAgents != 100 || len(st.VendorKeyIDs) != 1 || st.SeatsUsed != nil {
		t.Fatalf("applied: %+v", st)
	}
	if f.auditCount(t, "license.apply") != 1 || f.auditCount(t, "license.state") != 1 {
		t.Fatal("apply and state change must be audited")
	}
	// The same file again.
	if _, err := c.Apply(ctx, cli, f.vendor.seal(t, payload()), false, ""); status(err) != 409 {
		t.Fatalf("duplicate: %v", err)
	}
	// One that ends earlier needs force and a reason.
	earlier := f.vendor.seal(t, payload(func(p map[string]any) {
		p["license_id"] = "LIC-OLD"
		p["not_after"] = ts(t0.AddDate(0, 6, 0))
	}))
	if _, err := c.Apply(ctx, cli, earlier, false, ""); status(err) != 409 {
		t.Fatalf("earlier without force: %v", err)
	}
	if _, err := c.Apply(ctx, cli, earlier, true, " "); status(err) != 400 {
		t.Fatalf("force without reason: %v", err)
	}
	if st, err := c.Apply(ctx, cli, earlier, true, "downgrade agreed with vendor"); err != nil || st.LicenseID != "LIC-OLD" {
		t.Fatalf("forced: %v", err)
	}
	// A later one replaces it without force; history keeps every row.
	later := f.vendor.seal(t, payload(func(p map[string]any) { p["license_id"] = "LIC-NEW"; p["not_after"] = ts(t0.AddDate(2, 0, 0)) }))
	if st, err := c.Apply(ctx, cli, later, false, ""); err != nil || st.LicenseID != "LIC-NEW" {
		t.Fatalf("later: %v", err)
	}
	h, err := c.History(ctx)
	if err != nil || len(h) != 3 || !h[0].Active || h[1].Active || h[1].ReplacedAt == nil {
		t.Fatalf("history: %+v %v", h, err)
	}
	var active int
	f.st.R.QueryRow("SELECT COUNT(*) FROM licenses WHERE active = 1").Scan(&active)
	if active != 1 {
		t.Fatalf("%d active rows", active)
	}
	// A license that starts later would switch features off now.
	future := f.vendor.seal(t, payload(func(p map[string]any) {
		p["license_id"] = "LIC-FUTURE"
		p["issued_at"], p["not_before"], p["not_after"] = ts(t0), ts(t0.AddDate(0, 1, 0)), ts(t0.AddDate(3, 0, 0))
	}))
	if _, err := c.Apply(ctx, cli, future, false, ""); status(err) != 409 {
		t.Fatalf("future while active: %v", err)
	}
}

func TestApplyRejectsAndStoresNothing(t *testing.T) {
	f := newFixture(t)
	c := f.controller(t)
	ctx := context.Background()
	other := newVendor(t)
	b, _ := json.Marshal(payload())
	wrongCtx, _ := sigenv.Seal(sigenv.ContextArtifact, sigenv.TypeLicense, b, f.vendor.signer)
	cases := map[string][]byte{
		"empty":          nil,
		"unknown vendor": other.seal(t, payload()),
		"wrong context":  wrongCtx,
		"other instance": f.vendor.seal(t, payload(func(p map[string]any) { p["instance"] = "sha256:" + strings.Repeat("cd", 32) })),
		"expired": f.vendor.seal(t, payload(func(p map[string]any) {
			p["issued_at"], p["not_before"], p["not_after"] = ts(t0.AddDate(-2, 0, 0)), ts(t0.AddDate(-2, 0, 0)), ts(t0.AddDate(-1, 0, 0))
		})),
	}
	for name, env := range cases {
		if _, err := c.Apply(ctx, cli, env, false, ""); status(err) != 400 {
			t.Errorf("%s: %v", name, err)
		}
	}
	if f.rows(t) != 0 {
		t.Fatal("a rejected license was stored")
	}
	if n := f.auditCount(t, "license.apply"); n != len(cases) {
		t.Fatalf("rejections audited: %d of %d", n, len(cases))
	}
	// Bound to this installation: accepted.
	if _, err := c.Apply(ctx, cli, f.vendor.seal(t, payload(func(p map[string]any) { p["instance"] = f.inst })), false, ""); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleAnnouncesOnce(t *testing.T) {
	f := newFixture(t)
	c := f.controller(t)
	ctx := context.Background()
	if _, err := c.Apply(ctx, cli, f.vendor.seal(t, payload()), false, ""); err != nil {
		t.Fatal(err)
	}
	na := t0.AddDate(1, 0, 0)
	steps := []struct {
		at    time.Time
		state State
	}{
		{na.Add(-31 * 24 * time.Hour), Active},
		{na.Add(-30 * 24 * time.Hour), Active}, // 30-day warning
		{na.Add(-20 * 24 * time.Hour), Active},
		{na.Add(-24 * time.Hour), Active}, // 14, 7 and 1 crossed together: one warning
		{na, Grace},
		{na.Add(36 * time.Hour), Grace}, // grace day 1 warning
		{na.AddDate(0, 0, 21), Expired},
	}
	for _, s := range steps {
		f.clock.set(s.at)
		c.Check(ctx)
		c.Check(ctx) // twice: nothing new
		if st := c.Status(); st.State != s.state {
			t.Fatalf("at %s: %s want %s", s.at, st.State, s.state)
		}
	}
	// unlicensed→active, active→grace, grace→expired
	if n := f.auditCount(t, "license.state"); n != 3 {
		t.Fatalf("license.state events: %d", n)
	}
	var te int
	f.st.R.QueryRow("SELECT COUNT(*) FROM trust_events WHERE type = 'license.state'").Scan(&te)
	if te != 3 {
		t.Fatalf("license.state trust events: %d", te)
	}
	if n := f.auditCount(t, "license.warning"); n != 3 {
		t.Fatalf("license.warning events: %d", n)
	}
	sent := len(*f.notices)
	if sent != 6 {
		t.Fatalf("notices: %d %+v", sent, *f.notices)
	}
	// A restart (new controller, same database) announces nothing again.
	c2 := f.controller(t)
	c2.Check(ctx)
	if f.auditCount(t, "license.state") != 3 || f.auditCount(t, "license.warning") != 3 || len(*f.notices) != sent {
		t.Fatal("restart re-announced")
	}
	// Removing goes back to UNLICENSED.
	if _, err := c2.Remove(ctx, cli, ""); status(err) != 400 {
		t.Fatalf("remove without reason: %v", err)
	}
	if st, err := c2.Remove(ctx, cli, "contract ended"); err != nil || st.State != Unlicensed {
		t.Fatalf("remove: %v", err)
	}
	if _, err := c2.Remove(ctx, cli, "again"); status(err) != 404 {
		t.Fatalf("remove twice: %v", err)
	}
	if f.rows(t) != 1 {
		t.Fatal("remove must keep the row")
	}
}

func TestClockRollback(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	c := f.controller(t)
	if _, err := c.Apply(ctx, cli, f.vendor.seal(t, payload()), false, ""); err != nil {
		t.Fatal(err)
	}
	// Run into GRACE, then turn the clock back a year.
	f.clock.set(t0.AddDate(1, 0, 1))
	c.Check(ctx)
	f.clock.set(t0.AddDate(0, 1, 0))
	st := c.Status()
	if st.State != Grace || !st.ClockSkew {
		t.Fatalf("rollback extended the license: %+v", st)
	}
	c.Check(ctx)
	c.Check(ctx)
	if n := f.auditCount(t, "license.clock_skew"); n != 1 {
		t.Fatalf("clock_skew events: %d", n)
	}
	// The high-water mark survives a restart.
	c2 := f.controller(t)
	if st := c2.Status(); st.State != Grace || !st.ClockSkew {
		t.Fatalf("after restart: %+v", st)
	}
	// Small differences (under an hour) are normal clock jitter.
	f.clock.set(t0.AddDate(1, 0, 1).Add(-59 * time.Minute))
	if st := c2.Status(); st.ClockSkew {
		t.Fatal("59 minutes counted as skew")
	}
	// An operator can forget a clock that was set into the future.
	f.clock.set(t0.AddDate(0, 1, 0))
	if err := c2.ResetClock(ctx, cli, ""); status(err) != 400 {
		t.Fatalf("reset without reason: %v", err)
	}
	if err := c2.ResetClock(ctx, cli, "NTP was wrong"); err != nil {
		t.Fatal(err)
	}
	if st := c2.Status(); st.State != Active || st.ClockSkew {
		t.Fatalf("after reset: %+v", st)
	}
	if f.auditCount(t, "license.clock_reset") != 1 {
		t.Fatal("reset not audited")
	}
}

func TestStoredLicenseNoLongerTrusted(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.controller(t).Apply(ctx, cli, f.vendor.seal(t, payload()), false, ""); err != nil {
		t.Fatal(err)
	}
	// A build that no longer pins the vendor key reports UNLICENSED, with why.
	c := f.controller(t, newVendor(t).trust)
	st := c.Status()
	if st.State != Unlicensed || !strings.Contains(st.Reason, "not accepted") {
		t.Fatalf("%+v", st)
	}
	c.Check(ctx)
	if f.auditCount(t, "license.state") != 2 {
		t.Fatal("the change to unlicensed must be announced")
	}
	// A tampered stored row is not accepted either.
	f.st.W.Exec("UPDATE licenses SET envelope = replace(envelope, 'a', 'b')")
	if st := f.controller(t).Status(); st.State != Unlicensed {
		t.Fatalf("tampered row: %s", st.State)
	}
}

func TestRequire(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	c := f.controller(t)
	if d := c.Require("feature:fleet"); d == nil || d.Type != ProblemMissing {
		t.Fatalf("unlicensed: %+v", d)
	}
	if _, err := c.Apply(ctx, cli, f.vendor.seal(t, payload()), false, ""); err != nil {
		t.Fatal(err)
	}
	if d := c.Require("feature:fleet"); d != nil {
		t.Fatalf("active: %+v", d)
	}
	if d := c.Require("feature:vault:merkle"); d == nil || d.Type != ProblemFeature {
		t.Fatalf("not licensed: %+v", d)
	}
	f.clock.set(t0.AddDate(1, 0, 3))
	if d := c.Require("feature:codesign"); d != nil {
		t.Fatalf("grace: %+v", d)
	}
	f.clock.set(t0.AddDate(1, 0, 30))
	d := c.Require("feature:codesign")
	if d == nil || d.Type != ProblemExpired {
		t.Fatalf("expired: %+v", d)
	}
	p := d.Problem()
	if p["status"] != 402 || p["license_state"] != "expired" || p["expired_at"] != "2028-01-01T00:00:00Z" || p["license_id"] != "LIC-2027-0001" {
		t.Fatalf("problem: %v", p)
	}
	f.clock.set(t0.Add(-time.Hour)) // far behind the high-water mark: evaluated at that mark
	if c.Status().State != Expired {
		t.Fatal("clock rollback must not re-enable features")
	}
}

func TestNotYetValid(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	c := f.controller(t)
	future := f.vendor.seal(t, payload(func(p map[string]any) {
		p["not_before"], p["not_after"] = ts(t0.AddDate(0, 1, 0)), ts(t0.AddDate(1, 0, 0))
	}))
	st, err := c.Apply(ctx, cli, future, false, "")
	if err != nil || st.State != NotYetValid {
		t.Fatalf("%v %+v", err, st)
	}
	if d := c.Require("feature:fleet"); d == nil || d.Type != ProblemMissing {
		t.Fatalf("not yet valid gates like unlicensed: %+v", d)
	}
	f.clock.set(t0.AddDate(0, 1, 0))
	c.Check(ctx)
	if c.Status().State != Active || f.auditCount(t, "license.state") != 2 {
		t.Fatal("not_yet_valid → active")
	}
}

// A license bound to an installation stops counting if the CA it names is
// no longer this CECI's (for example a database copied to a new install).
func TestStoredLicenseOtherInstance(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.controller(t).Apply(ctx, cli, f.vendor.seal(t, payload(func(p map[string]any) { p["instance"] = f.inst })), false, ""); err != nil {
		t.Fatal(err)
	}
	f.inst = "sha256:" + strings.Repeat("ef", 32)
	st := f.controller(t).Status()
	if st.State != Unlicensed || !strings.Contains(st.Reason, "installation") {
		t.Fatalf("%+v", st)
	}
}
