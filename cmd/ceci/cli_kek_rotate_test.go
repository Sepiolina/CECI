package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"ceci/internal/backup"
	"ceci/internal/config"
	"ceci/internal/crypto"
	"ceci/internal/store"
)

func loadKey(t *testing.T, path string) *crypto.Keyring {
	t.Helper()
	kr, err := crypto.LoadKEK("file:" + path)
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

func opensWith(dbPath string, kr *crypto.Keyring) bool {
	return backup.CheckKey(context.Background(), dbPath, kr) == nil
}

// caKeyDEK is the wrapped data key of one real record, the CA's private key.
func caKeyDEK(t *testing.T, cfgPath string) (name string, ct, dek []byte) {
	t.Helper()
	a, err := openApp(context.Background(), cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.Store.R.QueryRow("SELECT name, key_enc, dek FROM certificates WHERE length(dek) > 0 ORDER BY id LIMIT 1").Scan(&name, &ct, &dek); err != nil {
		t.Fatal(err)
	}
	return name, ct, dek
}

// TestKEKRotate: the key file is replaced, only the new key opens the
// database and its records, no old data key stays in the file, and a backup
// from before is restored with the old key onto the new one.
func TestKEKRotate(t *testing.T) {
	dir := t.TempDir()
	cfgPath, keyPath, dbPath := initInstall(t, dir)
	oldKey := loadKey(t, keyPath)
	_, _, oldDEK := caKeyDEK(t, cfgPath)
	bak := filepath.Join(dir, "data", "backups", "ceci-old.db")
	os.MkdirAll(filepath.Dir(bak), 0o700)
	if err := cmdBackup([]string{"--config", cfgPath, "--out", bak}); err != nil {
		t.Fatal(err)
	}

	if err := cmdKEK([]string{"rotate", "--config", cfgPath}); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("no confirmation asked: %v", err)
	}
	if err := cmdKEK([]string{"rotate", "--config", cfgPath, "--yes"}); err != nil {
		t.Fatal(err)
	}
	newKey := loadKey(t, keyPath)
	if newKey.ID() == oldKey.ID() || !opensWith(dbPath, newKey) || opensWith(dbPath, oldKey) {
		t.Fatal("the database was not moved to the new key")
	}
	if st, _ := os.Stat(keyPath); runtime.GOOS != "windows" && st.Mode().Perm() != 0o400 {
		t.Fatalf("key file mode %v", st.Mode().Perm())
	}
	if _, err := os.Stat(keyPath + ".new"); err == nil {
		t.Fatal("the pending key file is still there")
	}
	if kept := loadKey(t, keyPath+".old-"+oldKey.ID()); kept.ID() != oldKey.ID() {
		t.Fatal("the old key was not kept")
	}
	// A real record opens with the new key only, and the old wrapped data key
	// is gone from the file and the log, not just from the table.
	name, ct, dek := caKeyDEK(t, cfgPath)
	if _, err := newKey.Open(ct, dek, []byte("certkey/"+name)); err != nil {
		t.Fatalf("CA key: %v", err)
	}
	if _, err := oldKey.Open(ct, dek, []byte("certkey/"+name)); err == nil {
		t.Fatal("the old key still opens the CA key")
	}
	if b, _ := os.ReadFile(bak); !bytes.Contains(b, oldDEK) {
		t.Fatal("test is broken: the old data key is not in the backup either")
	}
	for _, p := range []string{dbPath, dbPath + "-wal"} {
		if b, _ := os.ReadFile(p); bytes.Contains(b, oldDEK) {
			t.Fatalf("%s still holds a data key wrapped by the old master key", p)
		}
	}
	// The change is in the audit log, and the chain still verifies.
	a, err := openApp(context.Background(), cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	a.Store.R.QueryRow("SELECT COUNT(*) FROM audit WHERE action = 'system.master_key.rotate' AND detail LIKE '%' || ? || '%'", newKey.ID()).Scan(&n)
	res, err := a.Audit.Verify(context.Background())
	cfg := a.Config
	a.Close()
	if n != 1 || err != nil || !res.OK {
		t.Fatalf("audit: %d events, %v %v", n, res, err)
	}
	if l := backupsWithKey(context.Background(), cfg, oldKey); len(l) != 1 || l[0] != bak {
		t.Fatalf("copies under the old key: %v", l)
	}
	var buf bytes.Buffer
	d := newDoctor(&buf)
	d.checkFileKey("file:"+keyPath, true)
	if d.warnings != 1 {
		t.Fatalf("doctor does not mention the old key:\n%s", buf.String())
	}

	// The old backup needs the old key, and ends up under the new one.
	freePort(t, cfgPath)
	if err := cmdRestore([]string{"--config", cfgPath, "--yes", bak}); err == nil || !strings.Contains(err.Error(), "--backup-key") {
		t.Fatalf("restore without the old key: %v", err)
	}
	if err := cmdRestore([]string{"--config", cfgPath, "--yes", "--backup-key", "file:" + keyPath + ".old-" + oldKey.ID(), bak}); err != nil {
		t.Fatal(err)
	}
	if !opensWith(dbPath, newKey) || !opensWith(bak, oldKey) {
		t.Fatal("restore did not move the copy (only) to the new key")
	}
	name, ct, dek = caKeyDEK(t, cfgPath)
	if _, err := newKey.Open(ct, dek, []byte("certkey/"+name)); err != nil {
		t.Fatalf("CA key after restore: %v", err)
	}
	if b, _ := os.ReadFile(dbPath); bytes.Contains(b, oldDEK) {
		t.Fatal("the restored database still holds a data key wrapped by the old master key")
	}
}

// freePort gives the config a listen address nothing uses.
func freePort(t *testing.T, cfgPath string) {
	t.Helper()
	b, _ := os.ReadFile(cfgPath)
	s := strings.Replace(string(b), "listen: 127.0.0.1:8080", "listen: 127.0.0.1:0", 1)
	if err := os.WriteFile(cfgPath, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestKEKRotateInterrupted: stop after every step; CECI's data is never lost,
// a start in between says what to do, and running it again finishes.
func TestKEKRotateInterrupted(t *testing.T) {
	t.Cleanup(func() { rotateStep = func(string) error { return nil } })
	for _, step := range []string{"key written", "database changed", "compacted"} {
		t.Run(step, func(t *testing.T) {
			cfgPath, keyPath, dbPath := initInstall(t, t.TempDir())
			oldKey := loadKey(t, keyPath)
			crash := errors.New("crash")
			rotateStep = func(s string) error {
				if s == step {
					return crash
				}
				return nil
			}
			if err := cmdKEK([]string{"rotate", "--config", cfgPath, "--yes"}); !errors.Is(err, crash) {
				t.Fatalf("not interrupted: %v", err)
			}
			pending := loadKey(t, keyPath+".new")
			changed := step != "key written"
			if opensWith(dbPath, pending) != changed || opensWith(dbPath, oldKey) == changed {
				t.Fatal("the database is under neither or both keys")
			}
			a, err := openApp(context.Background(), cfgPath)
			if err == nil {
				a.Close()
			}
			if changed && (err == nil || !strings.Contains(err.Error(), "ceci kek rotate")) || !changed && err != nil {
				t.Fatalf("start after the crash: %v", err)
			}
			rotateStep = func(string) error { return nil }
			if err := cmdKEK([]string{"rotate", "--config", cfgPath, "--yes"}); err != nil {
				t.Fatal(err)
			}
			now := loadKey(t, keyPath)
			if now.ID() == oldKey.ID() || !opensWith(dbPath, now) || changed && now.ID() != pending.ID() {
				t.Fatal("the second run did not finish the change")
			}
			caKeyDEK(t, cfgPath) // starts
			if _, err := os.Stat(keyPath + ".new"); err == nil {
				t.Fatal("the pending key file is still there")
			}
			loadKey(t, keyPath+".old-"+oldKey.ID())
		})
	}

	t.Run("half-written key", func(t *testing.T) {
		cfgPath, keyPath, dbPath := initInstall(t, t.TempDir())
		os.WriteFile(keyPath+".new", []byte("AAAA"), 0o400)
		if err := cmdKEK([]string{"rotate", "--config", cfgPath, "--yes"}); err != nil {
			t.Fatal(err)
		}
		if !opensWith(dbPath, loadKey(t, keyPath)) {
			t.Fatal("not changed")
		}
	})
}

// TestKEKRotateRefuses: with CECI running, a record the key does not open, or
// encrypted data the command does not know, nothing changes.
func TestKEKRotateRefuses(t *testing.T) {
	ctx := context.Background()
	cfgPath, keyPath, dbPath := initInstall(t, t.TempDir())
	before, _ := os.ReadFile(keyPath)
	refused := func(want string) {
		t.Helper()
		err := cmdKEK([]string{"rotate", "--config", cfgPath, "--yes"})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %q", err, want)
		}
		if b, _ := os.ReadFile(keyPath); !bytes.Equal(b, before) || !opensWith(dbPath, loadKey(t, keyPath)) {
			t.Fatal("a refused change left something behind")
		}
		if l, _ := filepath.Glob(keyPath + ".*"); len(l) != 0 {
			t.Fatalf("files left: %v", l)
		}
	}
	change := func(q string) {
		t.Helper()
		a, err := openApp(ctx, cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		if _, err := a.Store.W.Exec(q); err != nil {
			t.Fatal(err)
		}
	}

	a, err := openApp(ctx, cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	refused("stop CECI first")
	a.Close()

	change("CREATE TABLE future (id INTEGER PRIMARY KEY, dek BLOB)")
	refused("future.dek")
	change("DROP TABLE future")
	change("INSERT INTO settings(k, v) SELECT 'future_secret', v FROM settings WHERE k = 'master_key_check'")
	refused("settings/future_secret")
	change("DELETE FROM settings WHERE k = 'future_secret'")
	change("UPDATE certificates SET dek = randomblob(61) WHERE id = (SELECT MIN(id) FROM certificates)")
	refused("does not open")
}

// TestKEKRotateOut: a key that is not a file is changed with --out; the new
// key is only in that file until the operator switches master_key.
func TestKEKRotateOut(t *testing.T) {
	dir := t.TempDir()
	cfgPath, keyPath, dbPath := initInstall(t, dir)
	oldKey := loadKey(t, keyPath)
	b, _ := os.ReadFile(keyPath)
	t.Setenv("CECI_TEST_KEK", strings.TrimSpace(string(b)))
	c, _ := os.ReadFile(cfgPath)
	cfgText := strings.Replace(string(c), "file:"+keyPath, "env:CECI_TEST_KEK", 1)
	if cfgText == string(c) {
		t.Fatal("master_key not found in the config")
	}
	os.WriteFile(cfgPath, []byte(cfgText), 0o600)
	if cfg, _, err := config.Load(cfgPath); err != nil || cfg.MasterKey != "env:CECI_TEST_KEK" {
		t.Fatalf("config: %v", err)
	}

	if err := cmdKEK([]string{"rotate", "--config", cfgPath, "--yes"}); err == nil || !strings.Contains(err.Error(), "--out") {
		t.Fatalf("without --out: %v", err)
	}
	if err := cmdKEK([]string{"rotate", "--config", cfgPath, "--yes", "--out", keyPath}); err == nil {
		t.Fatal("--out overwrote a file")
	}
	out := filepath.Join(dir, "new.key")
	// The second run finds the change done and only says again what is left.
	for range 2 {
		if err := cmdKEK([]string{"rotate", "--config", cfgPath, "--yes", "--out", out}); err != nil {
			t.Fatal(err)
		}
		if next := loadKey(t, out); !opensWith(dbPath, next) || opensWith(dbPath, oldKey) {
			t.Fatal("the database was not moved to the new key")
		}
	}
	if after, _ := os.ReadFile(keyPath); !bytes.Equal(after, b) {
		t.Fatal("--out changed another key file")
	}
	b, _ = os.ReadFile(out)
	t.Setenv("CECI_TEST_KEK", strings.TrimSpace(string(b)))
	caKeyDEK(t, cfgPath)
}

// TestOpenExclusive: one side keeps the other out, in both directions.
func TestOpenExclusive(t *testing.T) {
	ctx := context.Background()
	_, _, dbPath := initInstall(t, t.TempDir())
	x, err := store.OpenExclusive(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.OpenExclusive(ctx, dbPath); !errors.Is(err, store.ErrInUse) {
		t.Fatalf("second exclusive open: %v", err)
	}
	x.Close()
	if _, err := store.OpenExclusive(ctx, dbPath+"-nope"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing database: %v", err)
	}
}
