// Package store wraps the SQLite database: one writer connection, a pool of
// readers, embedded migrations and after-commit hooks.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

//go:embed migrations/*.sql
var migrations embed.FS

var ErrNotFound = errors.New("not found")

type Store struct {
	W    *sql.DB // single writer connection (SQLite allows one writer)
	R    *sql.DB // read pool
	path string
}

func dsn(path string, extra string) string {
	return "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)" +
		"&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)" + extra
}

// Open opens (creating if needed) the database at path and runs migrations.
func Open(ctx context.Context, path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	w, err := sql.Open("sqlite", dsn(path, "&_txlock=immediate"))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	w.SetConnMaxLifetime(0)
	s := &Store{W: w, path: path}
	if err := s.migrate(ctx); err != nil {
		w.Close()
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	r, err := sql.Open("sqlite", dsn(path, "&_pragma=query_only(1)"))
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(8)
	s.R = r
	return s, nil
}

// ErrInUse: another process has the database open.
var ErrInUse = errors.New("the database is in use")

// OpenExclusive opens an existing database for one offline job: nothing else
// can open it until Close, and it fails with ErrInUse while something else
// (a running CECI) has it open. Reads and writes share one connection, so
// inside Tx neither W nor R may be used. Commits are flushed to disk.
func OpenExclusive(ctx context.Context, path string) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	// locking_mode has to come before the first access, so it leads.
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(2000)&_pragma=locking_mode(EXCLUSIVE)"+
		"&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(FULL)&_txlock=exclusive")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(0)
	s := &Store{W: db, R: db, path: path}
	// An empty write transaction takes the lock; the connection then keeps it.
	err = s.Tx(ctx, func(*Tx) error { return nil })
	if err == nil {
		err = s.migrate(ctx)
	}
	if err != nil {
		db.Close()
		var se *sqlite.Error
		if errors.As(err, &se) && se.Code()&0xff == sqlite3.SQLITE_BUSY {
			return nil, ErrInUse
		}
		return nil, err
	}
	return s, nil
}

// Compact rewrites the database file without its free pages, which can still
// hold old versions of changed rows, and empties the write-ahead log.
func (s *Store) Compact(ctx context.Context) error {
	if _, err := s.W.ExecContext(ctx, "VACUUM"); err != nil {
		return err
	}
	var busy, logged, moved int
	if err := s.W.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logged, &moved); err != nil {
		return err
	}
	if busy != 0 {
		return ErrInUse
	}
	return nil
}

// Path is the database file.
func (s *Store) Path() string { return s.path }

func (s *Store) Close() error {
	_, _ = s.W.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	err1 := s.R.Close()
	err2 := s.W.Close()
	return errors.Join(err1, err2)
}

func (s *Store) migrate(ctx context.Context) error {
	var current int
	if err := s.W.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
		return err
	}
	entries, err := fs.ReadDir(migrations, "migrations")
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	type mig struct {
		name string
		n    int
	}
	var todo []mig
	latest := 0
	for _, e := range entries {
		n, err := strconv.Atoi(strings.SplitN(e.Name(), "_", 2)[0])
		if err != nil {
			return fmt.Errorf("bad migration name %s", e.Name())
		}
		latest = max(latest, n)
		if n > current {
			todo = append(todo, mig{e.Name(), n})
		}
	}
	// A database written by a newer CECI has tables and columns this binary
	// does not know about. Opening it would silently ignore them (and a later
	// upgrade would skip their migrations), so refuse before touching it.
	if current > latest {
		return &NewerSchemaError{Database: current, Binary: latest}
	}
	for _, m := range todo {
		body, err := migrations.ReadFile("migrations/" + m.name)
		if err != nil {
			return err
		}
		if err := s.applyMigration(ctx, m.name, m.n, string(body)); err != nil {
			return err
		}
	}
	return nil
}

// NewerSchemaError: the database was written by a newer CECI than this binary.
type NewerSchemaError struct{ Database, Binary int }

func (e *NewerSchemaError) Error() string {
	return fmt.Sprintf("the database schema is version %d but this CECI only knows up to version %d: "+
		"it was used by a newer CECI. Run that version again, or restore a backup made with this version", e.Database, e.Binary)
}

// SchemaVersion is the highest migration built into this binary.
func SchemaVersion() int {
	entries, _ := fs.ReadDir(migrations, "migrations")
	v := 0
	for _, e := range entries {
		if n, err := strconv.Atoi(strings.SplitN(e.Name(), "_", 2)[0]); err == nil {
			v = max(v, n)
		}
	}
	return v
}

// applyMigration runs one migration with foreign keys off, as SQLite
// recommends for table rebuilds, and checks them before committing.
func (s *Store) applyMigration(ctx context.Context, name string, n int, body string) error {
	conn, err := s.W.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys = OFF"); err != nil {
		return err
	}
	defer conn.ExecContext(context.Background(), "PRAGMA foreign_keys = ON")
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, body); err != nil {
		return fmt.Errorf("migration %s: %w", name, err)
	}
	rows, err := tx.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	bad := rows.Next()
	rows.Close()
	if bad {
		return fmt.Errorf("migration %s: foreign key check failed", name)
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", n)); err != nil {
		return err
	}
	return tx.Commit()
}

// Tx is a write transaction with after-commit hooks.
type Tx struct {
	*sql.Tx
	after []func()
}

// AfterCommit registers fn to run only if the transaction commits.
func (t *Tx) AfterCommit(fn func()) { t.after = append(t.after, fn) }

// Tx runs fn in a write transaction. Never use s.W inside fn (it would deadlock):
// use the given tx.
func (s *Store) Tx(ctx context.Context, fn func(tx *Tx) error) error {
	stx, err := s.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	// Also when fn panics: there is one write connection, and a transaction
	// left open would block every later write. After Commit it does nothing.
	defer stx.Rollback()
	tx := &Tx{Tx: stx}
	if err := fn(tx); err != nil {
		return err
	}
	if err := stx.Commit(); err != nil {
		return err
	}
	for _, f := range tx.after {
		f()
	}
	return nil
}

// Backup writes a consistent copy of the database to out.
func (s *Store) Backup(ctx context.Context, out string) error {
	if _, err := os.Stat(out); err == nil {
		return fmt.Errorf("%s already exists", out)
	}
	_, err := s.W.ExecContext(ctx, "VACUUM INTO ?", out)
	if err == nil {
		_ = os.Chmod(out, 0o600)
	}
	return err
}

// Querier is satisfied by *sql.DB and *sql.Tx / *Tx.
type Querier interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

func GetSetting(ctx context.Context, q Querier, k string) (string, error) {
	var v string
	err := q.QueryRowContext(ctx, "SELECT v FROM settings WHERE k = ?", k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return v, err
}

func SetSetting(ctx context.Context, q Querier, k, v string) error {
	_, err := q.ExecContext(ctx, "INSERT INTO settings(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", k, v)
	return err
}

// Now returns the current time in unix milliseconds (the unit used in all tables).
func Now() int64 { return time.Now().UnixMilli() }
