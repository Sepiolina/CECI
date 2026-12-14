package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ceci/internal/crypto"
)

func initInstall(t *testing.T, dir string) (cfgPath, keyPath, dbPath string) {
	t.Helper()
	cfgPath = filepath.Join(dir, "ceci.yaml")
	data := filepath.Join(dir, "data")
	if err := cmdInit([]string{"--data-dir", data, "--config-out", cfgPath, "--password", "a-long-test-password"}); err != nil {
		t.Fatal(err)
	}
	return cfgPath, filepath.Join(data, "master.key"), filepath.Join(data, "ceci.db")
}

// TestKEKSplitCombine: split the master key 3-of-5, rebuild it from every
// 3-subset and check it against the database and a backup; fewer shares,
// typos, mixed splits and another installation's database are refused.
func TestKEKSplitCombine(t *testing.T) {
	dir := t.TempDir()
	cfgPath, keyPath, dbPath := initInstall(t, dir)
	keyBefore, _ := os.ReadFile(keyPath)
	kr, err := crypto.LoadKEK("file:" + keyPath)
	if err != nil {
		t.Fatal(err)
	}
	bak := filepath.Join(dir, "backup.db")
	if err := cmdBackup([]string{"--config", cfgPath, "--out", bak}); err != nil {
		t.Fatal(err)
	}

	sharesDir := filepath.Join(dir, "shares")
	// The default key comes from the config.
	if err := cmdKEK([]string{"split", "--threshold", "3", "--shares", "5", "--config", cfgPath, "--out", sharesDir}); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(keyPath); string(after) != string(keyBefore) {
		t.Fatal("split changed the running key file")
	}
	share := func(i int) string { return filepath.Join(sharesDir, "share-"+string(rune('0'+i))+".txt") }
	b, _ := os.ReadFile(share(2))
	if !strings.Contains(string(b), "ceci-share-v1-"+kr.ID()+"-3of5-2-") || !strings.Contains(string(b), "Any 3 shares") {
		t.Fatalf("share file:\n%s", b)
	}
	// Splitting again into the same directory refuses to overwrite.
	if err := cmdKEK([]string{"split", "--threshold", "3", "--shares", "5", "--key", "file:" + keyPath, "--out", sharesDir}); err == nil {
		t.Fatal("split overwrote existing shares")
	}

	// Every 3-subset rebuilds the key and opens the database.
	n := 0
	for a := 1; a <= 5; a++ {
		for b := a + 1; b <= 5; b++ {
			for c := b + 1; c <= 5; c++ {
				if err := cmdKEK([]string{"combine", "--check", dbPath, share(a), share(b), share(c)}); err != nil {
					t.Fatalf("shares %d,%d,%d: %v", a, b, c, err)
				}
				n++
			}
		}
	}
	if n != 10 {
		t.Fatalf("checked %d subsets", n)
	}
	// Four shares work too, and so does share text typed on the command line.
	line := func(i int) string {
		b, _ := os.ReadFile(share(i))
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "ceci-share-v1-") {
				return l
			}
		}
		t.Fatal("no share line")
		return ""
	}
	out := filepath.Join(dir, "rebuilt.key")
	if err := cmdKEK([]string{"combine", "--out", out, "--check", bak, share(1), line(3), share(4), share(5)}); err != nil {
		t.Fatal(err)
	}
	rebuilt, err := crypto.LoadKEK("file:" + out)
	if err != nil || rebuilt.ID() != kr.ID() {
		t.Fatalf("rebuilt key: %v", err)
	}
	if err := cmdKEK([]string{"combine", "--out", out, share(1), share(2), share(3)}); err == nil {
		t.Fatal("combine overwrote --out")
	}

	// Refusals.
	if err := cmdKEK([]string{"combine", "--check", dbPath, share(1), share(2)}); err == nil || !strings.Contains(err.Error(), "3 are needed") {
		t.Fatalf("two shares: %v", err)
	}
	if err := cmdKEK([]string{"combine", "--check", dbPath, share(1), share(1), share(2)}); err == nil {
		t.Fatal("a duplicate share was accepted")
	}
	if err := cmdKEK([]string{"combine", share(1), share(2), share(3)}); err == nil {
		t.Fatal("combine without --out or --check")
	}
	l := line(2)
	swap := byte('A')
	if l[40] == 'A' {
		swap = 'B'
	}
	typo := l[:40] + string(swap) + l[41:]
	if err := cmdKEK([]string{"combine", "--check", dbPath, share(1), typo, share(3)}); err == nil {
		t.Fatal("a mistyped share was accepted")
	}

	// A second split of the same key: mixing it with the first does not
	// rebuild the key, and the key id check says so.
	other := filepath.Join(dir, "shares2")
	if err := cmdKEK([]string{"split", "--threshold", "3", "--shares", "5", "--key", "file:" + keyPath, "--out", other}); err != nil {
		t.Fatal(err)
	}
	err = cmdKEK([]string{"combine", "--check", dbPath, share(1), share(2), filepath.Join(other, "share-3.txt")})
	if err == nil || !strings.Contains(err.Error(), "do not rebuild key") {
		t.Fatalf("mixed splits: %v", err)
	}

	// Another installation's database does not open with this key.
	_, _, otherDB := initInstall(t, filepath.Join(dir, "second"))
	if err := cmdKEK([]string{"combine", "--check", otherDB, share(1), share(2), share(3)}); err == nil {
		t.Fatal("check passed against another installation")
	}

	// Argument checks.
	for _, args := range [][]string{
		{"split", "--threshold", "1", "--shares", "3", "--key", "file:" + keyPath, "--out", filepath.Join(dir, "x1")},
		{"split", "--threshold", "4", "--shares", "3", "--key", "file:" + keyPath, "--out", filepath.Join(dir, "x2")},
		{"split", "--threshold", "2", "--shares", "3", "--key", "file:" + filepath.Join(dir, "nope"), "--out", filepath.Join(dir, "x3")},
		{"nope"},
	} {
		if err := cmdKEK(args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "x1")); err == nil {
		t.Error("a refused split created its directory")
	}
}
