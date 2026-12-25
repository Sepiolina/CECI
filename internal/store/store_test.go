package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestRefusesNewerDatabase(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ceci.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	var v int
	s.R.QueryRow("PRAGMA user_version").Scan(&v)
	if v != SchemaVersion() || v < 8 {
		t.Fatalf("user_version %d, SchemaVersion %d", v, SchemaVersion())
	}
	if _, err := s.W.Exec("PRAGMA user_version = 999"); err != nil {
		t.Fatal(err)
	}
	s.Close()

	_, err = Open(ctx, path)
	var ne *NewerSchemaError
	if !errors.As(err, &ne) || ne.Database != 999 || ne.Binary != SchemaVersion() {
		t.Fatalf("newer database opened: %v", err)
	}
	// Same version opens again.
	s2, err := Open(ctx, filepath.Join(t.TempDir(), "other.db"))
	if err != nil {
		t.Fatal(err)
	}
	s2.Close()
}

// A bug that panics inside a transaction fails one request, not every later
// write: there is only one write connection.
func TestPanicEndsTransaction(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "ceci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	func() {
		defer func() { _ = recover() }()
		_ = s.Tx(ctx, func(tx *Tx) error {
			_ = SetSetting(ctx, tx, "x", "1")
			panic("bug")
		})
	}()
	if err := s.Tx(ctx, func(tx *Tx) error { return SetSetting(ctx, tx, "y", "1") }); err != nil {
		t.Fatal(err)
	}
	if _, err := GetSetting(ctx, s.R, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the panicked transaction was kept: %v", err)
	}
}
