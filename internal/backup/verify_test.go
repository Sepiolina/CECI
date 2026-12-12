package backup

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"ceci/internal/store"
)

// A backup made by a newer CECI is refused before anything is replaced.
func TestVerifyRefusesNewerBackup(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "b.db")
	s, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(ctx, s.W, "master_key_check", "x"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err := Verify(ctx, path); err != nil {
		t.Fatalf("current backup: %v", err)
	}
	s, _ = store.Open(ctx, path)
	s.W.Exec("PRAGMA user_version = 999")
	s.Close()
	var ne *store.NewerSchemaError
	if err := Verify(ctx, path); !errors.As(err, &ne) {
		t.Fatalf("newer backup: %v", err)
	}
}
