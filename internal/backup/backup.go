// Package backup makes consistent copies of CECI's database, on demand and on
// a schedule, checks them, keeps the newest few and records how it went.
package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"ceci/internal/audit"
	"ceci/internal/config"
	"ceci/internal/crypto"
	"ceci/internal/store"
)

const statusKey = "backup.last"

// File is one backup in the backup folder.
type File struct {
	Name      string `json:"name"`
	Bytes     int64  `json:"bytes"`
	CreatedAt int64  `json:"created_at"`
	// Protected: encrypted with the backup password that was set at the time.
	Protected bool `json:"protected"`
}

// Status is the last backup and the next planned one.
type Status struct {
	Schedule   string `json:"schedule"` // "" when off
	Dir        string `json:"dir"`
	Keep       int    `json:"keep"`
	NextAt     int64  `json:"next_at,omitempty"`
	LastAt     int64  `json:"last_at,omitempty"`
	LastOK     bool   `json:"last_ok"`
	LastFile   string `json:"last_file,omitempty"`
	LastBytes  int64  `json:"last_bytes,omitempty"`
	LastError  string `json:"last_error,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	// Stale is true when backups are scheduled but none succeeded for more
	// than twice the schedule's interval (or ever).
	Stale bool `json:"stale"`
	// Password is what new backups are encrypted with; nil without one.
	Password *Password `json:"password,omitempty"`
}

type Manager struct {
	st    *store.Store
	cfg   config.BackupConfig
	audit *audit.Logger
	log   *slog.Logger
	sched *Schedule
	mu    sync.Mutex // one backup at a time
}

func New(st *store.Store, cfg config.BackupConfig, al *audit.Logger, log *slog.Logger) (*Manager, error) {
	m := &Manager{st: st, cfg: cfg, audit: al, log: log}
	if cfg.Schedule != "" && cfg.Schedule != "off" {
		s, err := ParseSchedule(cfg.Schedule)
		if err != nil {
			return nil, fmt.Errorf("backup.schedule: %w", err)
		}
		m.sched = s
	}
	return m, nil
}

// Scheduled reports whether backups are made by themselves.
func (m *Manager) Scheduled() bool { return m.sched != nil }

// Run makes scheduled backups until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	if m.sched == nil {
		return
	}
	for {
		next := m.sched.Next(time.Now())
		if next.IsZero() {
			return
		}
		t := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
			if _, err := m.RunNow(ctx, audit.Event{ActorName: "scheduler", ActorKind: "system"}); err != nil {
				m.log.Error("scheduled backup failed", "err", err)
			}
		}
	}
}

// RunNow makes a backup, checks it, removes old ones beyond keep, records
// the result and writes an audit event attributed to actor.
func (m *Manager) RunNow(ctx context.Context, actor audit.Event) (File, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	start := time.Now()
	f, err := m.make(ctx, start)
	st := Status{LastAt: start.UnixMilli(), LastOK: err == nil, LastFile: f.Name, LastBytes: f.Bytes,
		DurationMS: time.Since(start).Milliseconds()}
	if err != nil {
		st.LastError = err.Error()
	}
	b, _ := json.Marshal(st)
	if serr := store.SetSetting(ctx, m.st.W, statusKey, string(b)); serr != nil {
		m.log.Error("record backup status", "err", serr)
	}
	pruned := []string{}
	if err == nil {
		pruned = m.prune()
	}
	e := actor
	e.Action, e.Resource = "system.backup", "database"
	if e.Detail == nil {
		e.Detail = map[string]any{}
	}
	e.Detail["file"], e.Detail["bytes"], e.Detail["duration_ms"], e.Detail["removed"] = f.Name, f.Bytes, st.DurationMS, pruned
	if err != nil {
		e.Outcome, e.Reason = audit.OutcomeError, err.Error()
	}
	m.audit.Log(ctx, e)
	return f, err
}

func (m *Manager) make(ctx context.Context, now time.Time) (File, error) {
	if err := os.MkdirAll(m.cfg.Dir, 0o700); err != nil {
		return File{}, fmt.Errorf("backup folder: %w", err)
	}
	// An unreadable setting fails the backup rather than skip the password.
	pw, err := m.CurrentPassword(ctx)
	if err != nil {
		return File{}, err
	}
	ext := ".db"
	if pw != nil {
		ext += ProtectedExt
	}
	name := "ceci-" + now.Format("20060102-150405") + ext
	for i := 1; fileExists(filepath.Join(m.cfg.Dir, name)); i++ {
		name = fmt.Sprintf("ceci-%s-%d%s", now.Format("20060102-150405"), i, ext)
	}
	path := filepath.Join(m.cfg.Dir, name)
	tmp := path + ".partial"
	if pw != nil {
		// The copy without a password stays beside the database: the backup
		// folder may be synced to another machine.
		tmp = m.st.Path() + ".backup.partial"
	}
	_ = os.Remove(tmp)
	if err := m.st.Backup(ctx, tmp); err != nil {
		os.Remove(tmp)
		return File{}, err
	}
	if err := Verify(ctx, tmp); err != nil {
		os.Remove(tmp)
		return File{}, fmt.Errorf("the copy failed its check: %w", err)
	}
	if pw != nil {
		enc := path + ".partial"
		err := encryptFile(tmp, enc, pw)
		if rerr := os.Remove(tmp); err == nil {
			err = rerr
		}
		if err != nil {
			os.Remove(enc)
			return File{}, fmt.Errorf("encrypt the copy: %w", err)
		}
		tmp = enc
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return File{}, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return File{}, err
	}
	return File{Name: name, Bytes: fi.Size(), CreatedAt: fi.ModTime().UnixMilli(), Protected: pw != nil}, nil
}

// Verify opens a backup read-only and runs SQLite's integrity check.
func Verify(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var res string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&res); err != nil {
		return fmt.Errorf("not a CECI database: %w", err)
	}
	if res != "ok" {
		return fmt.Errorf("damaged: %s", res)
	}
	var n int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM settings WHERE k = 'master_key_check'").Scan(&n); err != nil || n != 1 {
		return errors.New("not a CECI database (no master key check)")
	}
	var v int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if latest := store.SchemaVersion(); v > latest {
		return &store.NewerSchemaError{Database: v, Binary: latest}
	}
	return nil
}

// CheckKey makes sure kr is the master key the backup was made with, the
// same way CECI checks it at start.
func CheckKey(ctx context.Context, path string, kr *crypto.Keyring) error {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var v string
	if err := db.QueryRowContext(ctx, "SELECT v FROM settings WHERE k = 'master_key_check'").Scan(&v); err != nil {
		return errors.New("not a CECI database (no master key check)")
	}
	var ct, dek []byte
	if _, err := fmt.Sscanf(v, "%x:%x", &ct, &dek); err != nil {
		return fmt.Errorf("damaged master key check: %w", err)
	}
	if _, err := kr.Open(ct, dek, []byte("master_key_check")); err != nil {
		return fmt.Errorf("this backup was made with another master key than %s: restoring it would leave its data unreadable", kr.ID())
	}
	return nil
}

// List returns the backups in the folder, newest first.
func (m *Manager) List() ([]File, error) {
	ents, err := os.ReadDir(m.cfg.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return []File{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []File{}
	for _, e := range ents {
		protected := strings.HasSuffix(e.Name(), ".db"+ProtectedExt)
		if e.IsDir() || !strings.HasPrefix(e.Name(), "ceci-") || !protected && !strings.HasSuffix(e.Name(), ".db") {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, File{Name: e.Name(), Bytes: fi.Size(), CreatedAt: fi.ModTime().UnixMilli(), Protected: protected})
	}
	sort.Slice(out, func(i, j int) bool { return newer(out[i].Name, out[j].Name) })
	return out, nil
}

// newer reports whether backup a was made after b, from their names: they hold
// the time, then -1, -2, ... for more backups in the same second.
func newer(a, b string) bool {
	stem := func(n string) string { return strings.TrimSuffix(strings.TrimSuffix(n, ProtectedExt), ".db") }
	a, b = stem(a), stem(b)
	const timed = len("ceci-20060102-150405")
	if len(a) != len(b) && len(a) >= timed && len(b) >= timed && a[:timed] == b[:timed] {
		return len(a) > len(b)
	}
	return a > b
}

// prune removes the oldest backups beyond keep and returns their names.
func (m *Manager) prune() []string {
	removed := []string{}
	if m.cfg.Keep <= 0 {
		return removed
	}
	list, err := m.List()
	if err != nil {
		return removed
	}
	for _, f := range list[min(m.cfg.Keep, len(list)):] {
		if err := os.Remove(filepath.Join(m.cfg.Dir, f.Name)); err == nil {
			removed = append(removed, f.Name)
		}
	}
	return removed
}

// Status returns the recorded last backup and the next planned one.
func (m *Manager) Status(ctx context.Context) Status {
	st := Status{}
	if v, err := store.GetSetting(ctx, m.st.R, statusKey); err == nil {
		_ = json.Unmarshal([]byte(v), &st)
	}
	st.Dir, st.Keep = m.cfg.Dir, m.cfg.Keep
	st.Password, _ = m.CurrentPassword(ctx) // a damaged one shows as a failed backup
	if m.sched == nil {
		return st
	}
	st.Schedule = m.sched.String()
	now := time.Now()
	next := m.sched.Next(now)
	st.NextAt = next.UnixMilli()
	// Stale: the last good backup is older than twice the gap between runs.
	gap := m.sched.Next(next).Sub(next)
	lastGood := st.LastAt
	if !st.LastOK {
		lastGood = m.lastGoodAt()
	}
	st.Stale = lastGood == 0 && m.startedLongAgo(ctx, 2*gap) || lastGood != 0 && now.Sub(time.UnixMilli(lastGood)) > 2*gap
	return st
}

// lastGoodAt is the newest backup file's time, when the last run failed.
func (m *Manager) lastGoodAt() int64 {
	list, err := m.List()
	if err != nil || len(list) == 0 {
		return 0
	}
	return list[0].CreatedAt
}

// startedLongAgo avoids calling a brand-new install "stale" before its first run.
func (m *Manager) startedLongAgo(ctx context.Context, d time.Duration) bool {
	var created int64
	_ = m.st.R.QueryRowContext(ctx, "SELECT COALESCE(MIN(created_at), 0) FROM principals").Scan(&created)
	return created != 0 && time.Since(time.UnixMilli(created)) > d
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
