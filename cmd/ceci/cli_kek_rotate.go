package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/term"

	"ceci/internal/app"
	"ceci/internal/backup"
	"ceci/internal/config"
	"ceci/internal/crypto"
	"ceci/internal/rekey"
	"ceci/internal/store"
)

// ceci kek rotate: replace the master key of an existing database, offline.
//
// The database changes in one transaction, but the key lives outside it, so
// the order is what keeps every crash recoverable: the new key is on disk
// before the database needs it, and the old key file is replaced last. Running
// the command again finishes a change that stopped in between.

// rotateStep is called between the steps; tests stop there like a crash would.
var rotateStep = func(step string) error { return nil }

func cmdKEKRotate(args []string) error {
	fs := flag.NewFlagSet("kek rotate", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	envFile := fs.String("env-file", "", "read KEY=VALUE settings from this file first")
	out := fs.String("out", "", "write the new key to this new file instead of replacing the current key file")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	if pos := parseFlags(fs, args); len(pos) != 0 {
		return errors.New("usage: ceci kek rotate [--config FILE] [--env-file FILE] [--out FILE] [--yes]")
	}
	if *envFile != "" {
		if err := loadEnvFile(*envFile); err != nil {
			return err
		}
	}
	cfg, _, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	db := cfg.DBPath()
	if _, err := os.Stat(db); err != nil {
		return fmt.Errorf("no database to change: %w", err)
	}
	if owner := foreignOwner(db); owner != "" {
		return fmt.Errorf("%s belongs to the user %s: run this as that user (sudo -u %s ceci kek rotate)", db, owner, owner)
	}
	cur, err := crypto.LoadKEK(cfg.MasterKey)
	if err != nil {
		return err
	}

	// keyFile is the file to replace, or "" when the operator switches
	// master_key to the new file.
	keyFile, newFile := "", *out
	if newFile == "" {
		p, ok := strings.CutPrefix(cfg.MasterKey, "file:")
		if !ok {
			return fmt.Errorf("master_key is %s:…, which this command cannot replace: pass --out FILE for the new key", crypto.KeySource(cfg.MasterKey))
		}
		if keyFile, err = filepath.EvalSymlinks(p); err != nil {
			return err
		}
		newFile = keyFile + rekey.PendingSuffix
	}
	krs := []*crypto.Keyring{cur}
	pendingExists := false
	if _, err := os.Lstat(newFile); err == nil {
		pendingExists = true
		// Unreadable means an earlier run stopped while writing it, before
		// it changed the database.
		if pending, err := crypto.LoadKEK("file:" + newFile); err == nil && pending.ID() != cur.ID() {
			krs = append(krs, pending)
		}
	}

	if !*yes {
		fmt.Printf("This gives %s a new master key. CECI must be stopped.\n", db)
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New("pass --yes to change the master key without a prompt")
		}
		fmt.Print("Change the master key? [y/N] ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return errors.New("not changed")
		}
	}

	ctx := context.Background()
	a, err := app.OpenExclusive(ctx, cfg, app.NewLogger("error"), krs...)
	if errors.Is(err, store.ErrInUse) {
		return fmt.Errorf("%s is in use: stop CECI first, then run this again", db)
	}
	if err != nil {
		return err
	}
	defer a.Close()

	next := a.Keyring
	if next == cur {
		if pendingExists {
			// The database still uses the current key, so nothing needs this file.
			if keyFile == "" {
				return fmt.Errorf("%s already exists (not overwritten)", newFile)
			}
			if err := removeKeyFile(newFile); err != nil {
				return err
			}
		}
		if next, err = changeKey(ctx, a, cur, keyFile, newFile); err != nil {
			return err
		}
	} else {
		fmt.Println("An earlier change of the master key was interrupted: finishing it.")
	}

	// The database now needs the new key: from here on, carry on and report.
	if err := a.Store.Compact(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not clean up the database file (%v): it can still hold data keys that open with the old key.\n"+
			"Free some disk space and run `ceci kek rotate` again.\n", err)
	}
	if err := rotateStep("compacted"); err != nil {
		return err
	}
	oldFile := ""
	if keyFile != "" {
		if oldFile, err = keepOldKey(keyFile, cur); err != nil {
			return unfinished(err)
		}
		if err := replaceKeyFile(newFile, keyFile); err != nil {
			return unfinished(err)
		}
		if got, err := crypto.LoadKEK(cfg.MasterKey); err != nil || got.ID() != next.ID() {
			return fmt.Errorf("%s does not hold the new key %s (%v)", keyFile, next.ID(), err)
		}
	}
	printRotated(ctx, cfg, cur, next, oldFile, newFile)
	return nil
}

func unfinished(err error) error {
	return fmt.Errorf("the database has the new master key, but the key file was not replaced: %w\n"+
		"CECI does not start until that is done: fix this and run `ceci kek rotate` again", err)
}

// changeKey writes a new key to newFile and moves the database to it.
func changeKey(ctx context.Context, a *app.App, cur *crypto.Keyring, keyFile, newFile string) (*crypto.Keyring, error) {
	if err := crypto.GenerateKEKFile(newFile); err != nil {
		return nil, fmt.Errorf("write the new key: %w (nothing was changed)", err)
	}
	next, err := crypto.LoadKEK("file:" + newFile)
	if err == nil {
		err = syncFile(newFile)
	}
	if err == nil && keyFile != "" {
		_, err = keepOldKey(keyFile, cur) // now, so that a full disk stops us before the database changes
	}
	if err != nil {
		removeKeyFile(newFile)
		return nil, fmt.Errorf("%w (nothing was changed)", err)
	}
	if err := rotateStep("key written"); err != nil {
		return nil, err
	}
	n := 0
	err = a.Store.Tx(ctx, func(tx *store.Tx) error {
		var err error
		if n, err = rekey.Rewrap(ctx, tx, cur, next); err != nil {
			return err
		}
		e := auditCLI("system.master_key.rotate", "database")
		e.Detail = map[string]any{"from": cur.ID(), "to": next.ID(), "records": n}
		return a.Audit.LogTx(ctx, tx, e)
	})
	if err != nil {
		// The new key goes only if the database certainly does not need it.
		if ok, cerr := rekey.Opens(ctx, a.Store.R, cur); cerr == nil && ok {
			removeKeyFile(newFile)
			if keyFile != "" {
				removeKeyFile(oldKeyFile(keyFile, cur)) // a copy of the key that stays in use
			}
			return nil, fmt.Errorf("the master key was not changed: %w", err)
		}
		return nil, fmt.Errorf("changing the master key failed: %w\nKeep %s and run `ceci kek rotate` again", err, newFile)
	}
	fmt.Printf("%d encrypted records moved from master key %s to %s\n", n, cur.ID(), next.ID())
	return next, rotateStep("database changed")
}

func oldKeyFile(keyFile string, cur *crypto.Keyring) string { return keyFile + ".old-" + cur.ID() }

// keepOldKey copies the current key next to itself: backups made before the
// change still need it.
func keepOldKey(keyFile string, cur *crypto.Keyring) (string, error) {
	old := oldKeyFile(keyFile, cur)
	if kr, err := crypto.LoadKEK("file:" + old); err == nil && kr.ID() == cur.ID() {
		return old, nil
	}
	b, err := os.ReadFile(keyFile)
	if err != nil {
		return "", err
	}
	defer clear(b)
	_ = removeKeyFile(old) // half-written by an interrupted run
	if err := writeNew(old, b, 0o400); err != nil {
		return "", err
	}
	return old, syncFile(old)
}

func replaceKeyFile(from, to string) error {
	makeWritable(to)
	if err := os.Rename(from, to); err != nil {
		return err
	}
	return syncDir(filepath.Dir(to))
}

func removeKeyFile(p string) error {
	makeWritable(p)
	return os.Remove(p)
}

// makeWritable lifts the read-only attribute, which on Windows also stops a
// file from being replaced or deleted.
func makeWritable(p string) {
	if runtime.GOOS == "windows" {
		_ = os.Chmod(p, 0o600)
	}
}

// syncFile flushes a new file and its directory entry to disk.
func syncFile(p string) error {
	flag := os.O_RDONLY
	if runtime.GOOS == "windows" { // flushing needs write access there
		makeWritable(p)
		defer os.Chmod(p, 0o400)
		flag = os.O_RDWR
	}
	f, err := os.OpenFile(p, flag, 0)
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return syncDir(filepath.Dir(p))
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" { // directories cannot be flushed there
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func printRotated(ctx context.Context, cfg *config.Config, cur, next *crypto.Keyring, oldFile, newFile string) {
	fmt.Printf("The master key is now %s.\n\nNext:\n", next.ID())
	if oldFile != "" {
		fmt.Println("  - start CECI and run `ceci doctor`")
		fmt.Printf("  - save a copy of the new key, away from the backups: %s\n", strings.TrimPrefix(cfg.MasterKey, "file:"))
	} else {
		abs, _ := filepath.Abs(newFile)
		fmt.Printf("  - CECI does not start until master_key is the new key, which is in %s\n", abs)
		switch crypto.KeySource(cfg.MasterKey) {
		case "env":
			fmt.Printf("    put its content in the variable %s\n", strings.TrimPrefix(cfg.MasterKey, "env:"))
		case "cred":
			fmt.Printf("    seal it: ceci kek seal --to systemd-creds --name %s --key file:%s --out NEW.cred\n", strings.TrimPrefix(cfg.MasterKey, "cred:"), abs)
		case "dpapi":
			fmt.Printf("    seal it: ceci kek seal --to dpapi --key file:%s --out NEW.dpapi\n", abs)
		default:
			fmt.Printf("    in ceci.yaml:  master_key: file:%s\n", abs)
		}
		fmt.Println("  - save a copy of the new key, away from the backups, then start CECI and run `ceci doctor`")
	}
	fmt.Println("  - make a new backup (ceci backup), and new shares if you use them (ceci kek split)")
	if old := backupsWithKey(ctx, cfg, cur); len(old) > 0 {
		fmt.Println("\nThese copies of the database still open with the old key. Delete them once you have a new backup:")
		for _, p := range old {
			fmt.Println("  " + p)
		}
	}
	if locked, _ := filepath.Glob(filepath.Join(cfg.Backup.Dir, "*.db"+backup.ProtectedExt)); len(locked) > 0 {
		fmt.Printf("\nPassword-protected backups cannot be checked here. Those in %s (*.db%s) made before now need the old key too.\n",
			cfg.Backup.Dir, backup.ProtectedExt)
	}
	fmt.Printf("\nBackups made before now need the old key (%s): ceci restore --backup-key file:OLDKEY BACKUP.db\n", cur.ID())
	if oldFile != "" {
		fmt.Printf("It is kept in %s: move it off this machine, or delete it with those backups.\n", oldFile)
	}
	fmt.Println("If the old key leaked together with a copy of the database or a backup, everything in that copy can be")
	fmt.Println("read: change those passwords, tokens and certificates too. A new master key does not undo that.")
}

// backupsWithKey lists the copies of the database on this machine that kr opens.
func backupsWithKey(ctx context.Context, cfg *config.Config, kr *crypto.Keyring) []string {
	var out []string
	for _, pattern := range []string{filepath.Join(cfg.Backup.Dir, "*.db"), filepath.Join(cfg.DataDir, "*.db"), cfg.DBPath() + ".before-*"} {
		list, _ := filepath.Glob(pattern)
		for _, p := range list {
			if p != cfg.DBPath() && !slices.Contains(out, p) && backup.CheckKey(ctx, p, kr) == nil {
				out = append(out, p)
			}
		}
	}
	return out
}
