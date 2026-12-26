// Package audit writes the append-only, hash-chained audit log.
//
// There are two chains, one per class:
//   - "event": writes, logins, denials, secret reveals, settings changes. Always logged.
//   - "read":  service reads. Sampled: the first read per (actor, action, resource)
//     in each window is logged, and a follow-up row records how many more reads happened.
//
// Each class is pruned oldest-first on its own retention. Before deleting, the hash
// of the newest deleted row is stored as that class's anchor, so verification can
// start from the oldest remaining row and pruning never looks like tampering.
package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"ceci/internal/config"
	"ceci/internal/store"
)

const (
	ClassEvent = "event"
	ClassRead  = "read"

	OutcomeAllow = "allow"
	OutcomeDeny  = "deny"
	OutcomeError = "error"
)

var genesis = strings.Repeat("0", 64)

// Event is one audit record.
type Event struct {
	ID         int64          `json:"id,omitempty"`
	TS         int64          `json:"ts"`
	Class      string         `json:"class"`
	RequestID  string         `json:"request_id"`
	ActorID    int64          `json:"actor_id"`
	ActorName  string         `json:"actor_name"`
	ActorKind  string         `json:"actor_kind"`
	AuthMethod string         `json:"auth_method"`
	IP         string         `json:"ip"`
	UserAgent  string         `json:"user_agent"`
	Action     string         `json:"action"`
	Resource   string         `json:"resource"`
	Env        string         `json:"env"`
	Outcome    string         `json:"outcome"`
	Reason     string         `json:"reason"`
	Detail     map[string]any `json:"detail,omitempty"`
	Count      int            `json:"count"`
	PrevHash   string         `json:"prev_hash,omitempty"`
	Hash       string         `json:"hash,omitempty"`
}

// hashInput is the canonical form that is hashed (fixed field order).
type hashInput struct {
	TS         int64  `json:"ts"`
	Class      string `json:"class"`
	RequestID  string `json:"request_id"`
	ActorID    int64  `json:"actor_id"`
	ActorName  string `json:"actor_name"`
	ActorKind  string `json:"actor_kind"`
	AuthMethod string `json:"auth_method"`
	IP         string `json:"ip"`
	UserAgent  string `json:"user_agent"`
	Action     string `json:"action"`
	Resource   string `json:"resource"`
	Env        string `json:"env"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason"`
	Detail     string `json:"detail"`
	Count      int    `json:"count"`
}

func computeHash(prev string, e *Event, detail string) string {
	b, _ := json.Marshal(hashInput{e.TS, e.Class, e.RequestID, e.ActorID, e.ActorName, e.ActorKind,
		e.AuthMethod, e.IP, e.UserAgent, e.Action, e.Resource, e.Env, e.Outcome, e.Reason, detail, e.Count})
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte{'\n'})
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// Settings are the runtime-adjustable audit settings (stored in the settings table,
// defaults from ceci.yaml).
type Settings struct {
	Reads            string `json:"reads"`              // sampled | all | none
	ReadSampleWindow string `json:"read_sample_window"` // e.g. "10m"
	RetentionEvents  string `json:"retention_events"`   // e.g. "365d", "0" = forever
	RetentionReads   string `json:"retention_reads"`
	MaxRows          int    `json:"max_rows"` // 0 = no cap
}

func (s Settings) Validate() error {
	switch s.Reads {
	case "sampled", "all", "none":
	default:
		return errors.New("reads must be sampled, all or none")
	}
	for name, v := range map[string]string{"read_sample_window": s.ReadSampleWindow,
		"retention_events": s.RetentionEvents, "retention_reads": s.RetentionReads} {
		if _, err := config.ParseDuration(v); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if w, _ := config.ParseDuration(s.ReadSampleWindow); w < time.Second {
		return errors.New("read_sample_window must be at least 1s")
	}
	if s.MaxRows < 0 {
		return errors.New("max_rows must be >= 0")
	}
	return nil
}

const settingsKey = "audit_settings"

type sample struct {
	first time.Time
	extra int
	base  Event
}

type Logger struct {
	st     *store.Store
	stream io.Writer
	log    *slog.Logger

	mu       sync.RWMutex
	settings Settings

	smu     sync.Mutex
	samples map[string]*sample
	denied  map[string]*denials
}

func New(ctx context.Context, st *store.Store, cfg config.AuditConfig, stream io.Writer, log *slog.Logger) (*Logger, error) {
	l := &Logger{st: st, stream: stream, log: log, samples: map[string]*sample{}, denied: map[string]*denials{}}
	l.settings = Settings{
		Reads:            cfg.Reads,
		ReadSampleWindow: config.FormatDuration(cfg.ReadSampleWindow.D()),
		RetentionEvents:  config.FormatDuration(cfg.Retention.Events.D()),
		RetentionReads:   config.FormatDuration(cfg.Retention.Reads.D()),
		MaxRows:          cfg.MaxRows,
	}
	if v, err := store.GetSetting(ctx, st.R, settingsKey); err == nil {
		var s Settings
		if json.Unmarshal([]byte(v), &s) == nil && s.Validate() == nil {
			l.settings = s
		}
	}
	return l, nil
}

func (l *Logger) Settings() Settings {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.settings
}

// UpdateSettings persists new settings (overriding ceci.yaml) and logs the change.
func (l *Logger) UpdateSettings(ctx context.Context, s Settings, ev Event) error {
	if err := s.Validate(); err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	err := l.st.Tx(ctx, func(tx *store.Tx) error {
		if err := store.SetSetting(ctx, tx, settingsKey, string(b)); err != nil {
			return err
		}
		ev.Action, ev.Resource = "settings.audit.update", "settings/audit"
		ev.Detail = map[string]any{"settings": s}
		return l.LogTx(ctx, tx, ev)
	})
	if err == nil {
		l.mu.Lock()
		l.settings = s
		l.mu.Unlock()
	}
	return err
}

// LogTx appends an event inside an existing write transaction, so the change and
// its audit record commit together.
func (l *Logger) LogTx(ctx context.Context, tx *store.Tx, e Event) error {
	_, err := l.LogTxHash(ctx, tx, e)
	return err
}

// LogTxHash is LogTx that returns the new row's hash, so a record signed in
// the same transaction can point into the chain (RFC-005 section 7.3).
func (l *Logger) LogTxHash(ctx context.Context, tx *store.Tx, e Event) (string, error) {
	if e.Class == "" {
		e.Class = ClassEvent
	}
	if e.Outcome == "" {
		e.Outcome = OutcomeAllow
	}
	if e.Count == 0 {
		e.Count = 1
	}
	if e.TS == 0 {
		e.TS = store.Now()
	}
	detail := ""
	if len(e.Detail) > 0 {
		b, err := json.Marshal(e.Detail)
		if err != nil {
			return "", err
		}
		detail = string(b)
	}
	prev, err := l.headHash(ctx, tx, e.Class)
	if err != nil {
		return "", err
	}
	e.PrevHash = prev
	e.Hash = computeHash(prev, &e, detail)
	res, err := tx.ExecContext(ctx, `INSERT INTO audit(ts, class, request_id, actor_id, actor_name, actor_kind,
		auth_method, ip, user_agent, action, resource, env, outcome, reason, detail, count, prev_hash, hash)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.TS, e.Class, e.RequestID, nullID(e.ActorID), e.ActorName, e.ActorKind, e.AuthMethod, e.IP,
		e.UserAgent, e.Action, e.Resource, e.Env, e.Outcome, e.Reason, detail, e.Count, e.PrevHash, e.Hash)
	if err != nil {
		return "", err
	}
	e.ID, _ = res.LastInsertId()
	if l.stream != nil {
		tx.AfterCommit(func() {
			b, _ := json.Marshal(e)
			l.stream.Write(append(b, '\n'))
		})
	}
	return e.Hash, nil
}

func nullID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

func (l *Logger) headHash(ctx context.Context, q store.Querier, class string) (string, error) {
	var h string
	err := q.QueryRowContext(ctx, "SELECT hash FROM audit WHERE class = ? ORDER BY id DESC LIMIT 1", class).Scan(&h)
	if err == nil {
		return h, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	return l.anchor(ctx, q, class)
}

func (l *Logger) anchor(ctx context.Context, q store.Querier, class string) (string, error) {
	v, err := store.GetSetting(ctx, q, "audit_anchor_"+class)
	if errors.Is(err, store.ErrNotFound) {
		return genesis, nil
	}
	return v, err
}

// Log appends an event in its own transaction. Errors are logged, not returned,
// because the caller's action has already happened.
//
// It is written even when ctx is cancelled: a caller who hangs up right after
// a refused request must not get out of the log that way.
//
// Refusals of callers who are not signed in are limited (see admitDenial):
// anyone can cause them.
func (l *Logger) Log(ctx context.Context, e Event) {
	if e.Outcome == OutcomeDeny && e.ActorID == 0 && !l.admitDenial(e) {
		return
	}
	l.write(ctx, e)
}

func (l *Logger) write(ctx context.Context, e Event) {
	ctx = context.WithoutCancel(ctx)
	err := l.st.Tx(ctx, func(tx *store.Tx) error { return l.LogTx(ctx, tx, e) })
	if err != nil {
		l.log.Error("audit write failed", "err", err, "action", e.Action)
	}
}

const (
	denialWindow  = 10 * time.Minute
	denialsLogged = 20  // rows per action and address in each window
	denialKeys    = 200 // more addresses than this share one key per action
)

// denials counts the refusals of one action and address in a window.
type denials struct {
	first time.Time
	n     int
	base  Event
}

// admitDenial reports whether a refusal of an unknown caller gets a row of its
// own. The first ones from an address do; the rest of the window is counted
// and becomes one row when it ends, so nobody can fill the log from outside.
func (l *Logger) admitDenial(e Event) bool {
	key := e.Action + "|" + network(e.IP)
	now := time.Now()
	l.smu.Lock()
	defer l.smu.Unlock()
	if _, ok := l.denied[key]; !ok && len(l.denied) >= denialKeys {
		key = e.Action + "|"
		e.IP, e.UserAgent, e.ActorName, e.Resource, e.Reason = "", "", "", "", "many addresses"
	}
	d := l.denied[key]
	if d == nil {
		d = &denials{first: now, base: e}
		l.denied[key] = d
	}
	d.n++
	return d.n <= denialsLogged
}

// network is ip, or its /64 for IPv6: one machine has all of those.
func network(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Unmap().Is4() {
		return ip
	}
	p, _ := a.WithZone("").Prefix(64)
	return p.String()
}

// flushDenials writes the counts of the windows that ended (or of all).
func (l *Logger) flushDenials(ctx context.Context, force bool) {
	var done []*denials
	l.smu.Lock()
	for k, d := range l.denied {
		if force || time.Since(d.first) >= denialWindow {
			delete(l.denied, k)
			if d.n > denialsLogged {
				done = append(done, d)
			}
		}
	}
	l.smu.Unlock()
	for _, d := range done {
		e := d.base
		e.TS, e.RequestID, e.Count = 0, "", d.n-denialsLogged
		e.Detail = map[string]any{"repeated": true, "window": config.FormatDuration(denialWindow), "since": d.first.UnixMilli()}
		l.write(ctx, e)
	}
}

// Read records a read according to the sampling settings. override is the
// per-resource setting ("" = use global).
func (l *Logger) Read(ctx context.Context, e Event, override string) {
	s := l.Settings()
	mode := s.Reads
	if override != "" {
		mode = override
	}
	e.Class = ClassRead
	switch mode {
	case "none":
		return
	case "all":
		l.Log(ctx, e)
		return
	}
	window, _ := config.ParseDuration(s.ReadSampleWindow)
	key := fmt.Sprintf("%d|%s|%s|%s", e.ActorID, e.Action, e.Resource, e.Outcome)
	now := time.Now()
	l.smu.Lock()
	cur, ok := l.samples[key]
	if ok && now.Sub(cur.first) < window {
		cur.extra++
		l.smu.Unlock()
		return
	}
	l.samples[key] = &sample{first: now, base: e}
	l.smu.Unlock()
	if ok && cur.extra > 0 {
		l.logSummary(ctx, cur, window)
	}
	l.Log(ctx, e)
}

func (l *Logger) logSummary(ctx context.Context, s *sample, window time.Duration) {
	e := s.base
	e.TS = 0
	e.RequestID = ""
	e.Count = s.extra
	e.Detail = map[string]any{"sampled": true, "window": config.FormatDuration(window),
		"since": s.first.UnixMilli()}
	l.Log(ctx, e)
}

// FlushSamples writes summary rows for sampling windows, and for the windows
// of repeated refusals, that have closed
// (or all of them if force is true, e.g. on shutdown).
func (l *Logger) FlushSamples(ctx context.Context, force bool) {
	l.flushDenials(ctx, force)
	window, _ := config.ParseDuration(l.Settings().ReadSampleWindow)
	now := time.Now()
	var done []*sample
	l.smu.Lock()
	for k, s := range l.samples {
		if force || now.Sub(s.first) >= window {
			delete(l.samples, k)
			if s.extra > 0 {
				done = append(done, s)
			}
		}
	}
	l.smu.Unlock()
	for _, s := range done {
		l.logSummary(ctx, s, window)
	}
}

// Run flushes samples every 30s and prunes hourly until ctx is cancelled.
func (l *Logger) Run(ctx context.Context) {
	flush := time.NewTicker(30 * time.Second)
	prune := time.NewTicker(time.Hour)
	defer flush.Stop()
	defer prune.Stop()
	if _, err := l.Prune(ctx); err != nil {
		l.log.Error("audit prune failed", "err", err)
	}
	for {
		select {
		case <-ctx.Done():
			l.FlushSamples(context.Background(), true)
			return
		case <-flush.C:
			l.FlushSamples(ctx, false)
		case <-prune.C:
			if _, err := l.Prune(ctx); err != nil {
				l.log.Error("audit prune failed", "err", err)
			}
		}
	}
}

// Prune deletes rows past retention and over max_rows. It returns rows deleted per class.
func (l *Logger) Prune(ctx context.Context) (map[string]int64, error) {
	s := l.Settings()
	out := map[string]int64{}
	err := l.st.Tx(ctx, func(tx *store.Tx) error {
		now := store.Now()
		for class, ret := range map[string]string{ClassEvent: s.RetentionEvents, ClassRead: s.RetentionReads} {
			d, _ := config.ParseDuration(ret)
			if d <= 0 {
				continue
			}
			var maxID sql.NullInt64
			if err := tx.QueryRowContext(ctx, "SELECT MAX(id) FROM audit WHERE class = ? AND ts < ?",
				class, now-d.Milliseconds()).Scan(&maxID); err != nil {
				return err
			}
			if maxID.Valid {
				n, err := deleteThrough(ctx, tx, class, maxID.Int64)
				if err != nil {
					return err
				}
				out[class] += n
			}
		}
		if s.MaxRows > 0 {
			var total int64
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit").Scan(&total); err != nil {
				return err
			}
			// Remove reads first, then events, oldest first, leaving room for the prune event.
			excess := total - int64(s.MaxRows) + 1
			for _, class := range []string{ClassRead, ClassEvent} {
				if excess <= 0 {
					break
				}
				var maxID sql.NullInt64
				err := tx.QueryRowContext(ctx, `SELECT MAX(id) FROM (SELECT id FROM audit WHERE class = ?
					ORDER BY id LIMIT ?)`, class, excess).Scan(&maxID)
				if err != nil {
					return err
				}
				if maxID.Valid {
					n, err := deleteThrough(ctx, tx, class, maxID.Int64)
					if err != nil {
						return err
					}
					out[class] += n
					excess -= n
				}
			}
		}
		if out[ClassEvent]+out[ClassRead] == 0 {
			return nil
		}
		return l.LogTx(ctx, tx, Event{Action: "audit.prune", Resource: "audit", ActorName: "system",
			ActorKind: "system", Detail: map[string]any{"deleted_events": out[ClassEvent], "deleted_reads": out[ClassRead]}})
	})
	return out, err
}

// deleteThrough deletes rows of class with id <= maxID after recording the anchor.
func deleteThrough(ctx context.Context, tx *store.Tx, class string, maxID int64) (int64, error) {
	var h string
	if err := tx.QueryRowContext(ctx, "SELECT hash FROM audit WHERE id = ?", maxID).Scan(&h); err != nil {
		return 0, err
	}
	if err := store.SetSetting(ctx, tx, "audit_anchor_"+class, h); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM audit WHERE class = ? AND id <= ?", class, maxID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// VerifyResult reports the state of each chain.
type VerifyResult struct {
	OK     bool                   `json:"ok"`
	Chains map[string]ChainResult `json:"chains"`
}

type ChainResult struct {
	OK       bool   `json:"ok"`
	Rows     int64  `json:"rows"`
	Head     string `json:"head"`
	BrokenAt int64  `json:"broken_at,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Verify recomputes every hash in both chains.
func (l *Logger) Verify(ctx context.Context) (VerifyResult, error) {
	res := VerifyResult{OK: true, Chains: map[string]ChainResult{}}
	for _, class := range []string{ClassEvent, ClassRead} {
		cr, err := l.verifyClass(ctx, class)
		if err != nil {
			return res, err
		}
		res.Chains[class] = cr
		res.OK = res.OK && cr.OK
	}
	return res, nil
}

func (l *Logger) verifyClass(ctx context.Context, class string) (ChainResult, error) {
	prev, err := l.anchor(ctx, l.st.R, class)
	if err != nil {
		return ChainResult{}, err
	}
	rows, err := l.st.R.QueryContext(ctx, `SELECT id, ts, class, request_id, COALESCE(actor_id, 0), actor_name,
		actor_kind, auth_method, ip, user_agent, action, resource, env, outcome, reason, detail, count, prev_hash, hash
		FROM audit WHERE class = ? ORDER BY id`, class)
	if err != nil {
		return ChainResult{}, err
	}
	defer rows.Close()
	cr := ChainResult{OK: true, Head: prev}
	for rows.Next() {
		var e Event
		var detail string
		if err := rows.Scan(&e.ID, &e.TS, &e.Class, &e.RequestID, &e.ActorID, &e.ActorName, &e.ActorKind,
			&e.AuthMethod, &e.IP, &e.UserAgent, &e.Action, &e.Resource, &e.Env, &e.Outcome, &e.Reason,
			&detail, &e.Count, &e.PrevHash, &e.Hash); err != nil {
			return cr, err
		}
		cr.Rows++
		if e.PrevHash != prev {
			cr.OK, cr.BrokenAt, cr.Error = false, e.ID, "prev_hash does not match previous row (row missing or reordered)"
			return cr, nil
		}
		if computeHash(prev, &e, detail) != e.Hash {
			cr.OK, cr.BrokenAt, cr.Error = false, e.ID, "row content does not match its hash (row modified)"
			return cr, nil
		}
		prev = e.Hash
	}
	cr.Head = prev
	return cr, rows.Err()
}

// likeEscape makes %, _ and \ in a LIKE pattern mean themselves.
var likeEscape = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// Query filters for listing. Events are stored with Env "project/env"; an Env
// without a project matches that environment in every project.
type Query struct {
	Class, Action, Resource, Env, Outcome, RequestID, Actor string
	Since, Until                                            int64
	Before                                                  int64 // id cursor
	Limit                                                   int
}

func (l *Logger) List(ctx context.Context, q Query) ([]Event, error) {
	var where []string
	var args []any
	add := func(cond string, v any) { where = append(where, cond); args = append(args, v) }
	if q.Class != "" {
		add("class = ?", q.Class)
	}
	if q.Action != "" {
		add(`action LIKE ? ESCAPE '\'`, likeEscape.Replace(q.Action)+"%")
	}
	if q.Resource != "" {
		add(`resource LIKE ? ESCAPE '\'`, likeEscape.Replace(q.Resource)+"%")
	}
	if strings.Contains(q.Env, "/") {
		add("env = ?", q.Env)
	} else if q.Env != "" { // the environment of this name in any project
		where = append(where, `(env = ? OR env LIKE ? ESCAPE '\')`)
		args = append(args, q.Env, "%/"+likeEscape.Replace(q.Env))
	}
	if q.Outcome != "" {
		add("outcome = ?", q.Outcome)
	}
	if q.RequestID != "" {
		add("request_id = ?", q.RequestID)
	}
	if q.Actor != "" {
		add("actor_name = ?", q.Actor)
	}
	if q.Since > 0 {
		add("ts >= ?", q.Since)
	}
	if q.Until > 0 {
		add("ts <= ?", q.Until)
	}
	if q.Before > 0 {
		add("id < ?", q.Before)
	}
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 100
	}
	sqlq := `SELECT id, ts, class, request_id, COALESCE(actor_id, 0), actor_name, actor_kind, auth_method, ip,
		user_agent, action, resource, env, outcome, reason, detail, count, prev_hash, hash FROM audit`
	if len(where) > 0 {
		sqlq += " WHERE " + strings.Join(where, " AND ")
	}
	sqlq += " ORDER BY id DESC LIMIT ?"
	args = append(args, q.Limit)
	rows, err := l.st.R.QueryContext(ctx, sqlq, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		var detail string
		if err := rows.Scan(&e.ID, &e.TS, &e.Class, &e.RequestID, &e.ActorID, &e.ActorName, &e.ActorKind,
			&e.AuthMethod, &e.IP, &e.UserAgent, &e.Action, &e.Resource, &e.Env, &e.Outcome, &e.Reason,
			&detail, &e.Count, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		if detail != "" {
			_ = json.Unmarshal([]byte(detail), &e.Detail)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
