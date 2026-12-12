package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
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
