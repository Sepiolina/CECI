package audit

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"ceci/internal/config"
	"ceci/internal/store"
)

func newLogger(t *testing.T) (*Logger, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	l, err := New(context.Background(), st, config.Default().Audit, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return l, st
}

func TestChainAndTamper(t *testing.T) {
	ctx := context.Background()
	l, st := newLogger(t)
	for i := 0; i < 5; i++ {
		l.Log(ctx, Event{Action: "x.write", Resource: "r", ActorName: "a"})
		l.Log(ctx, Event{Class: ClassRead, Action: "x.read", Resource: "r", ActorName: "a"})
	}
	res, err := l.Verify(ctx)
	if err != nil || !res.OK || res.Chains[ClassEvent].Rows != 5 || res.Chains[ClassRead].Rows != 5 {
		t.Fatalf("verify: %+v %v", res, err)
	}
	if _, err := st.W.Exec("UPDATE audit SET actor_name = 'mallory' WHERE id = 3"); err != nil {
		t.Fatal(err)
	}
	res, _ = l.Verify(ctx)
	if res.OK {
		t.Fatal("tampering not detected")
	}
}

func TestPruneKeepsChainValid(t *testing.T) {
	ctx := context.Background()
	l, st := newLogger(t)
	for i := 0; i < 6; i++ {
		l.Log(ctx, Event{Class: ClassRead, Action: "x.read", Resource: "r"})
		l.Log(ctx, Event{Action: "x.write", Resource: "r"})
	}
	// Age the first 3 rows of each class past retention.
	old := time.Now().Add(-400 * 24 * time.Hour).UnixMilli()
	if _, err := st.W.Exec("UPDATE audit SET ts = ? WHERE id <= 6", old); err != nil {
		t.Fatal(err)
	}
	// ts is hashed, so rewrite hashes as if those rows were written long ago.
	rehash(t, l, st)
	n, err := l.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n[ClassRead] != 3 || n[ClassEvent] != 3 {
		t.Fatalf("pruned %v", n)
	}
	res, _ := l.Verify(ctx)
	if !res.OK {
		t.Fatalf("chain invalid after prune: %+v", res)
	}
}

func TestSampling(t *testing.T) {
	ctx := context.Background()
	l, st := newLogger(t)
	for i := 0; i < 10; i++ {
		l.Read(ctx, Event{Action: "kv.get", Resource: "env/x/kv/c/k", ActorID: 1}, "")
	}
	l.FlushSamples(ctx, true)
	var rows, total int
	st.R.QueryRow("SELECT COUNT(*), SUM(count) FROM audit WHERE class = 'read'").Scan(&rows, &total)
	if rows != 2 || total != 10 {
		t.Fatalf("want 2 rows totalling 10 reads, got %d rows / %d", rows, total)
	}
}

func rehash(t *testing.T, l *Logger, st *store.Store) {
	for _, class := range []string{ClassEvent, ClassRead} {
		list, _ := l.List(context.Background(), Query{Class: class, Limit: 500})
		prev := genesis
		for i := len(list) - 1; i >= 0; i-- {
			e := list[i]
			h := computeHash(prev, &e, "")
			if _, err := st.W.Exec("UPDATE audit SET prev_hash = ?, hash = ? WHERE id = ?", prev, h, e.ID); err != nil {
				t.Fatal(err)
			}
			prev = h
		}
	}
}

// Someone who hangs up right after a refused request is still in the log.
func TestLogAfterHangUp(t *testing.T) {
	l, st := newLogger(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	l.Log(ctx, Event{Action: "authz.admin", Outcome: OutcomeDeny})
	var n int
	if err := st.R.QueryRow("SELECT COUNT(*) FROM audit").Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d events, %v", n, err)
	}
}

func TestListFilters(t *testing.T) {
	ctx := context.Background()
	l, _ := newLogger(t)
	for _, e := range []Event{
		{Action: "a", Resource: "r_1", Env: "shop/dev"},
		{Action: "a", Resource: "rx1", Env: "blog/dev"},
		{Action: "a", Resource: "r_1", Env: "shop/predev"},
		{Action: "a", Resource: "r_1", Env: "dev"}, // written before there were projects
	} {
		l.Log(ctx, e)
	}
	for _, c := range []struct {
		q    Query
		want int
	}{
		{Query{Env: "dev"}, 3},
		{Query{Env: "shop/dev"}, 1},
		{Query{Env: "%dev"}, 0},
		{Query{Resource: "r_"}, 3},
	} {
		got, err := l.List(ctx, c.q)
		if err != nil || len(got) != c.want {
			t.Errorf("%+v: %d events, want %d (%v)", c.q, len(got), c.want, err)
		}
	}
}
