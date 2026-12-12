package certs

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"ceci/internal/store"
)

// TestClaimRechecksExpiry: a request that expires between being read and
// being decided is refused by the conditional UPDATE itself.
func TestClaimRechecksExpiry(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	var pid int64
	if err := st.R.QueryRow("SELECT id FROM projects WHERE name = 'default'").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	insert := func(expires int64) int64 {
		res, err := st.W.Exec(`INSERT INTO signing_requests(project_id, kind, request, requested_by, requested_by_name, requested_by_kind,
			created_at, expires_at) VALUES(?, 'cert', '{}', 1, 'ci', 'service', ?, ?)`, pid, store.Now(), expires)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	who := Actor{ID: 2, Name: "bea", Kind: "user"}
	try := func(id int64) error {
		// As read a moment ago: still pending.
		r := &SigningRequest{ID: id, Project: "default", Status: "pending"}
		return st.Tx(ctx, func(tx *store.Tx) error { return claim(ctx, tx, r, "issued", who, "") })
	}
	var e *Error
	if err := try(insert(time.Now().Add(-time.Millisecond).UnixMilli())); !errors.As(err, &e) || e.Code != 409 {
		t.Fatalf("expired: %v", err)
	}
	live := insert(time.Now().Add(time.Hour).UnixMilli())
	if err := try(live); err != nil {
		t.Fatalf("live: %v", err)
	}
	if err := try(live); !errors.As(err, &e) || e.Code != 409 {
		t.Fatalf("second decision: %v", err)
	}
}
