// Package fleet keeps the host inventory (RFC-005 section 9): heartbeats
// from fleet agents, batched into one write a minute, and the inventory
// queries with keyset paging. Hosts are created by fleet enrollment
// (PR 10); a heartbeat never creates one.
package fleet

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"ceci/internal/audit"
	"ceci/internal/certs"
	"ceci/internal/config"
	"ceci/internal/license"
	"ceci/internal/store"
)

const (
	// FlushEvery is how often buffered heartbeats are written.
	FlushEvery = time.Minute
	// DefaultCheckEvery is assumed for a host that has not said (the
	// agent's default check_every).
	DefaultCheckEvery = 10 * time.Minute
	// StaleFactor: a host is stale when not seen for this many check intervals.
	StaleFactor = 3
	// MaxLimit is the largest inventory page.
	MaxLimit = 500
)

// Error is a user-facing error with an HTTP status.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string   { return e.Msg }
func (e *Error) HTTPStatus() int { return e.Code }

func errf(code int, format string, a ...any) error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// Hosts is the inventory and the heartbeat buffer.
type Hosts struct {
	st    *store.Store
	audit *audit.Logger
	log   *slog.Logger

	mu      sync.Mutex
	pending map[int64]*Beat // by host id, the latest heartbeat
	changes map[int64]map[string]any

	seatsMu sync.Mutex
	seats   int64
	seatsAt time.Time

	certs   *certs.Manager
	license func() license.Status
}

// New returns the host inventory.
func New(st *store.Store, al *audit.Logger, log *slog.Logger) *Hosts {
	return &Hosts{st: st, audit: al, log: log, pending: map[int64]*Beat{}, changes: map[int64]map[string]any{}}
}

// Beat is one heartbeat (POST /v1/agent/heartbeat).
type Beat struct {
	AgentVersion string `json:"agent_version"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	Hostname     string `json:"hostname"`
	UptimeS      int64  `json:"uptime_s"`
	CheckEveryS  int64  `json:"check_every_s"`

	ip string
	at int64
}

func printable(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Check validates a heartbeat.
func (b *Beat) Check() error {
	b.Hostname = strings.TrimSpace(b.Hostname)
	switch {
	case b.Hostname == "" || !printable(b.Hostname, 253):
		return errf(400, "hostname is required (up to 253 characters, no control characters)")
	case !printable(b.AgentVersion, 64) || !printable(b.OS, 32) || !printable(b.Arch, 32):
		return errf(400, "agent_version (64), os and arch (32 each) are short printable strings")
	case b.UptimeS < 0 || b.CheckEveryS < 0 || b.CheckEveryS > 7*86400:
		return errf(400, "uptime_s and check_every_s must not be negative (check_every_s at most 7 days)")
	}
	return nil
}

// Record buffers a heartbeat from the client certificate with serial,
// owned by principalID. It returns the host id, or 0 when that certificate
// is not an active host's (nothing is stored then).
func (h *Hosts) Record(ctx context.Context, serial string, principalID int64, ip string, b Beat) (int64, error) {
	if err := b.Check(); err != nil {
		return 0, err
	}
	var id int64
	var hostname, lastIP, version string
	err := h.st.R.QueryRowContext(ctx, `SELECT id, hostname, last_ip, agent_version FROM hosts
		WHERE serial = ? AND principal_id = ? AND revoked_at IS NULL`, strings.ToLower(serial), principalID).
		Scan(&id, &hostname, &lastIP, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	b.ip, b.at = ip, store.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if prev := h.pending[id]; prev != nil {
		hostname, lastIP, version = prev.Hostname, prev.ip, prev.AgentVersion
	}
	ch := h.changes[id]
	note := func(field, old, now string) {
		if old == now {
			return
		}
		if ch == nil {
			ch = map[string]any{}
			h.changes[id] = ch
		}
		if first, ok := ch[field].(map[string]string); ok {
			first["to"] = now
		} else {
			ch[field] = map[string]string{"from": old, "to": now}
		}
	}
	note("hostname", hostname, b.Hostname)
	note("ip", lastIP, ip)
	note("agent_version", version, b.AgentVersion)
	h.pending[id] = &b
	return id, nil
}

// Flush writes the buffered heartbeats in one transaction, then audits
// changes of hostname, IP or agent version (host.update, sampled read
// chain). A failed write keeps the heartbeats for the next try unless
// newer ones arrived.
func (h *Hosts) Flush(ctx context.Context) error {
	h.mu.Lock()
	batch, changes := h.pending, h.changes
	h.pending, h.changes = map[int64]*Beat{}, map[int64]map[string]any{}
	h.mu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	err := h.st.Tx(ctx, func(tx *store.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `UPDATE hosts SET hostname = ?, hostname_norm = ?, os = ?, arch = ?, agent_version = ?,
			last_ip = ?, last_seen_at = ?, check_every_s = ?, uptime_s = ? WHERE id = ? AND revoked_at IS NULL`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for id, b := range batch {
			if _, err := stmt.ExecContext(ctx, b.Hostname, strings.ToLower(b.Hostname), b.OS, b.Arch, b.AgentVersion, b.ip, b.at,
				b.CheckEveryS, b.UptimeS, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		h.mu.Lock()
		for id, b := range batch {
			if _, newer := h.pending[id]; !newer {
				h.pending[id] = b
			}
		}
		for id, c := range changes {
			if _, newer := h.changes[id]; !newer {
				h.changes[id] = c
			}
		}
		h.mu.Unlock()
		return err
	}
	for id, c := range changes {
		h.audit.Read(ctx, audit.Event{Action: "host.update", Resource: "host/" + strconv.FormatInt(id, 10), ActorName: "system",
			ActorKind: "system", Detail: c}, "")
	}
	return nil
}

// PendingChanges returns the changes waiting to be audited for host id.
func (h *Hosts) PendingChanges(id int64) map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.changes[id]
}

// Pending is how many hosts have a heartbeat waiting to be written.
func (h *Hosts) Pending() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.pending)
}

// Run flushes every FlushEvery and once more when ctx ends.
func (h *Hosts) Run(ctx context.Context) {
	t := time.NewTicker(FlushEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := h.Flush(c); err != nil {
				h.log.Warn("heartbeat flush at shutdown", "err", err)
			}
			cancel()
			return
		case <-t.C:
			if err := h.Flush(ctx); err != nil {
				h.log.Warn("heartbeat flush", "err", err)
			}
		}
	}
}

// InvalidateSeats makes the next Seats count again (after an enrollment
// or a revocation).
func (h *Hosts) InvalidateSeats() {
	h.seatsMu.Lock()
	h.seatsAt = time.Time{}
	h.seatsMu.Unlock()
}

// Seats counts hosts not revoked (the license's seats_used), cached 30 s.
func (h *Hosts) Seats(ctx context.Context) (int64, error) {
	h.seatsMu.Lock()
	defer h.seatsMu.Unlock()
	if !h.seatsAt.IsZero() && time.Since(h.seatsAt) < 30*time.Second {
		return h.seats, nil
	}
	var n int64
	if err := h.st.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM hosts WHERE revoked_at IS NULL").Scan(&n); err != nil {
		return 0, err
	}
	h.seats, h.seatsAt = n, time.Now()
	return n, nil
}

// ---- inventory ----

// Host is one inventory row.
type Host struct {
	ID           int64           `json:"id"`
	Project      string          `json:"project"`
	Service      string          `json:"service"`
	FleetToken   string          `json:"fleet_token,omitempty"`
	Hostname     string          `json:"hostname"`
	OS           string          `json:"os"`
	Arch         string          `json:"arch"`
	AgentVersion string          `json:"agent_version"`
	Serial       string          `json:"serial"`
	NotAfter     int64           `json:"not_after"`
	LastIP       string          `json:"last_ip"`
	LastSeenAt   *int64          `json:"last_seen_at"` // null: never sent a heartbeat
	CheckEveryS  int64           `json:"check_every_s"`
	UptimeS      int64           `json:"uptime_s"`
	Labels       json.RawMessage `json:"labels"`
	EnrolledAt   int64           `json:"enrolled_at"`
	RevokedAt    *int64          `json:"revoked_at"`
	RevokeReason string          `json:"revoke_reason,omitempty"`
	Status       string          `json:"status"` // ok | renew-due | expired | stale | revoked

	notBefore sql.NullInt64
}

// staleAfterSQL is the stale window of a row, in ms.
const staleAfterSQL = `(CASE WHEN h.check_every_s > 0 THEN h.check_every_s ELSE 600 END) * 3000`

// StaleAfter is the stale window for a host checking every checkEveryS seconds.
func StaleAfter(checkEveryS int64) time.Duration {
	if checkEveryS <= 0 {
		return StaleFactor * DefaultCheckEvery
	}
	return StaleFactor * time.Duration(checkEveryS) * time.Second
}

// status: revoked, expired, stale, renew-due (past two thirds of the
// certificate's life), ok.
func (x *Host) status(now int64) string {
	seen := x.EnrolledAt
	if x.LastSeenAt != nil {
		seen = *x.LastSeenAt
	}
	switch {
	case x.RevokedAt != nil:
		return "revoked"
	case x.NotAfter <= now:
		return "expired"
	case now-seen > StaleAfter(x.CheckEveryS).Milliseconds():
		return "stale"
	case x.notBefore.Valid && x.NotAfter > x.notBefore.Int64 && now >= x.notBefore.Int64+(x.NotAfter-x.notBefore.Int64)*2/3:
		return "renew-due"
	}
	return "ok"
}

const hostCols = `h.id, p.name, IFNULL(pr.name, ''), IFNULL(ft.name, ''), h.hostname, h.os, h.arch, h.agent_version, h.serial,
	h.not_after, h.last_ip, h.last_seen_at, h.check_every_s, h.uptime_s, h.labels, h.enrolled_at, h.revoked_at, h.revoke_reason,
	c.not_before`

const hostFrom = ` FROM hosts h JOIN projects p ON p.id = h.project_id LEFT JOIN principals pr ON pr.id = h.principal_id
	LEFT JOIN fleet_tokens ft ON ft.id = h.fleet_token_id LEFT JOIN certificates c ON c.id = h.cert_id`

func scanHost(sc interface{ Scan(...any) error }, now int64) (*Host, error) {
	x := &Host{}
	var labels string
	if err := sc.Scan(&x.ID, &x.Project, &x.Service, &x.FleetToken, &x.Hostname, &x.OS, &x.Arch, &x.AgentVersion, &x.Serial,
		&x.NotAfter, &x.LastIP, &x.LastSeenAt, &x.CheckEveryS, &x.UptimeS, &labels, &x.EnrolledAt, &x.RevokedAt, &x.RevokeReason,
		&x.notBefore); err != nil {
		return nil, err
	}
	if !json.Valid([]byte(labels)) {
		labels = "{}"
	}
	x.Labels = json.RawMessage(labels)
	x.Status = x.status(now)
	return x, nil
}

// Get returns one host of project.
func (h *Hosts) Get(ctx context.Context, project string, id int64) (*Host, error) {
	x, err := scanHost(h.st.R.QueryRowContext(ctx, `SELECT `+hostCols+hostFrom+` WHERE h.id = ? AND p.name = ?`, id, project), store.Now())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errf(404, "project %s has no host %d", project, id)
	}
	return x, err
}

// Query is an inventory query (GET /v1/projects/{p}/hosts).
type Query struct {
	Project       string
	Q             string // hostname substring, case-insensitive
	IP            string
	Serial        string
	ExpiresBefore string // RFC 3339, unix ms, or a duration from now ("7d")
	SeenBefore    string // RFC 3339, unix ms, or a duration ago ("1d")
	State         string // active | revoked | stale | expired
	Sort          string // hostname (default) | not_after | last_seen
	Cursor        string
	Limit         int // default 100, at most MaxLimit
}

// Page is one page of hosts; NextCursor is "" on the last page.
type Page struct {
	Hosts      []Host           `json:"hosts"`
	NextCursor string           `json:"next_cursor"`
	Counts     map[string]int64 `json:"counts,omitempty"` // with ?counts=1: the project's hosts by status
}

var sortCols = map[string]string{"hostname": "h.hostname_norm", "not_after": "h.not_after", "last_seen": "h.last_seen_at"}

type cursor struct {
	S string `json:"s"`
	V any    `json:"v"` // string, number or null
	I int64  `json:"i"`
}

func encodeCursor(c cursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s, sort string) (*cursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	var c cursor
	if err != nil || json.Unmarshal(b, &c) != nil || c.I <= 0 {
		return nil, errf(400, "cursor is not one this server returned")
	}
	if c.S != sort {
		return nil, errf(400, "cursor belongs to sort=%s, not sort=%s", c.S, sort)
	}
	switch v := c.V.(type) {
	case nil:
		if sort != "last_seen" {
			return nil, errf(400, "cursor is not one this server returned")
		}
	case string:
		if sort != "hostname" {
			return nil, errf(400, "cursor is not one this server returned")
		}
	case float64:
		if sort == "hostname" || v != float64(int64(v)) {
			return nil, errf(400, "cursor is not one this server returned")
		}
		c.V = int64(v)
	default:
		return nil, errf(400, "cursor is not one this server returned")
	}
	return &c, nil
}

// when parses a time bound: RFC 3339, unix milliseconds, or a duration
// added to now with sign (+1 for "within", -1 for "ago").
func when(s string, sign int64, now int64) (int64, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UnixMilli(), nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		return n, nil
	}
	if d, err := config.ParseDuration(s); err == nil && d > 0 {
		return now + sign*d.Milliseconds(), nil
	}
	return 0, errf(400, "%q is not a time: use RFC 3339, unix milliseconds or a duration such as 7d", s)
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// List runs an inventory query.
func (h *Hosts) List(ctx context.Context, q Query) (*Page, error) {
	now := store.Now()
	if q.Sort == "" {
		q.Sort = "hostname"
	}
	col, ok := sortCols[q.Sort]
	if !ok {
		return nil, errf(400, "sort must be hostname, not_after or last_seen")
	}
	if q.Limit == 0 {
		q.Limit = 100
	}
	if q.Limit < 1 || q.Limit > MaxLimit {
		return nil, errf(400, "limit must be between 1 and %d", MaxLimit)
	}
	where, args, err := filterSQL(q, now)
	if err != nil {
		return nil, err
	}
	if q.Cursor != "" {
		c, err := decodeCursor(q.Cursor, q.Sort)
		if err != nil {
			return nil, err
		}
		if c.V == nil { // last_seen: NULLs sort first
			where = append(where, "((h.last_seen_at IS NULL AND h.id > ?) OR h.last_seen_at IS NOT NULL)")
			args = append(args, c.I)
		} else {
			where = append(where, "("+col+", h.id) > (?, ?)")
			args = append(args, c.V, c.I)
		}
	}
	sqlq := `SELECT ` + hostCols + hostFrom + ` WHERE ` + strings.Join(where, " AND ") + ` ORDER BY ` + col + `, h.id LIMIT ?`
	rows, err := h.st.R.QueryContext(ctx, sqlq, append(args, q.Limit+1)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	page := &Page{Hosts: []Host{}}
	for rows.Next() {
		x, err := scanHost(rows, now)
		if err != nil {
			return nil, err
		}
		page.Hosts = append(page.Hosts, *x)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(page.Hosts) > q.Limit {
		page.Hosts = page.Hosts[:q.Limit]
		last := page.Hosts[q.Limit-1]
		c := cursor{S: q.Sort, I: last.ID}
		switch q.Sort {
		case "hostname":
			c.V = strings.ToLower(last.Hostname)
		case "not_after":
			c.V = last.NotAfter
		default:
			if last.LastSeenAt != nil {
				c.V = *last.LastSeenAt
			}
		}
		page.NextCursor = encodeCursor(c)
	}
	return page, nil
}

// filterSQL turns q's filters (not its cursor) into WHERE terms.
func filterSQL(q Query, now int64) ([]string, []any, error) {
	where := []string{"p.name = ?"}
	args := []any{q.Project}
	if q.Q != "" {
		if len(q.Q) > 253 {
			return nil, nil, errf(400, "q is too long")
		}
		where = append(where, `h.hostname_norm LIKE ? ESCAPE '\'`)
		args = append(args, "%"+likeEscape(strings.ToLower(q.Q))+"%")
	}
	if q.IP != "" {
		a, err := netip.ParseAddr(q.IP)
		if err != nil {
			return nil, nil, errf(400, "ip must be an IP address")
		}
		where = append(where, "h.last_ip = ?")
		args = append(args, a.Unmap().String())
	}
	if q.Serial != "" {
		where = append(where, "h.serial = ?")
		args = append(args, strings.ToLower(q.Serial))
	}
	if q.ExpiresBefore != "" {
		t, err := when(q.ExpiresBefore, 1, now)
		if err != nil {
			return nil, nil, err
		}
		where = append(where, "h.not_after < ?")
		args = append(args, t)
	}
	if q.SeenBefore != "" {
		t, err := when(q.SeenBefore, -1, now)
		if err != nil {
			return nil, nil, err
		}
		where = append(where, "COALESCE(h.last_seen_at, 0) < ?")
		args = append(args, t)
	}
	switch q.State {
	case "":
	case "active":
		where = append(where, "h.revoked_at IS NULL")
	case "revoked":
		where = append(where, "h.revoked_at IS NOT NULL")
	case "expired":
		where = append(where, "h.revoked_at IS NULL AND h.not_after <= ?")
		args = append(args, now)
	case "stale":
		where = append(where, "h.revoked_at IS NULL AND h.not_after > ? AND COALESCE(h.last_seen_at, h.enrolled_at) < ? - "+staleAfterSQL)
		args = append(args, now, now)
	default:
		return nil, nil, errf(400, "state must be active, revoked, stale or expired")
	}
	return where, args, nil
}

// ListSQL returns the query List runs for q without a cursor (tests check
// its plan).
func ListSQL(sort string) string {
	return `SELECT ` + hostCols + hostFrom + ` WHERE p.name = ? ORDER BY ` + sortCols[sort] + `, h.id LIMIT ?`
}

// statusSQL computes Host.status in SQL (same order and arithmetic).
const statusSQL = `CASE WHEN h.revoked_at IS NOT NULL THEN 'revoked'
	WHEN h.not_after <= ?1 THEN 'expired'
	WHEN ?1 - COALESCE(h.last_seen_at, h.enrolled_at) > ` + staleAfterSQL + ` THEN 'stale'
	WHEN c.not_before IS NOT NULL AND h.not_after > c.not_before AND ?1 >= c.not_before + (h.not_after - c.not_before) * 2 / 3 THEN 'renew-due'
	ELSE 'ok' END`

// Counts returns the number of hosts in each status (ceci_hosts).
func (h *Hosts) Counts(ctx context.Context) (map[string]int64, error) { return h.CountsFor(ctx, "") }

// CountsFor is Counts for one project ("" = every project).
func (h *Hosts) CountsFor(ctx context.Context, project string) (map[string]int64, error) {
	rows, err := h.st.R.QueryContext(ctx, `SELECT `+statusSQL+` AS st, COUNT(*) FROM hosts h
		LEFT JOIN certificates c ON c.id = h.cert_id
		WHERE ?2 = '' OR h.project_id = (SELECT id FROM projects WHERE name = ?2) GROUP BY st`, store.Now(), project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{"ok": 0, "renew-due": 0, "expired": 0, "stale": 0, "revoked": 0}
	for rows.Next() {
		var st string
		var n int64
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}
