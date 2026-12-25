package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"ceci/internal/app"
	"ceci/internal/backup"
	"ceci/internal/config"
	"ceci/internal/crypto"
	"ceci/internal/rekey"
	"ceci/internal/store"
)

// cmdRestore replaces the database with a backup. CECI must be stopped. The
// current database is kept next to it first, so a restore can be undone.
func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	backupKey := fs.String("backup-key", "", "master key the backup was made with, if it was changed since: file:PATH, env:VAR, …")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	pos := parseFlags(fs, args)
	if len(pos) != 1 {
		return errors.New("usage: ceci restore [--config FILE] [--yes] [--backup-key SPEC] BACKUP.db[.age]")
	}
	src := pos[0]
	ctx := context.Background()
	cfg, _, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(src); err != nil {
		return err
	}
	from := src
	protected, err := backup.IsProtected(src)
	if err != nil {
		return err
	}
	if protected { // downloaded from the web app
		pw, err := readBackupPassword()
		if err != nil {
			return err
		}
		plain := cfg.DBPath() + ".decrypted"
		if err := os.Remove(plain); err != nil && !errors.Is(err, os.ErrNotExist) { // left by an interrupted restore
			return err
		}
		if err := backup.Unprotect(src, plain, pw); err != nil {
			return fmt.Errorf("%s: %w", src, err)
		}
		defer os.Remove(plain)
		src = plain
	}
	if err := backup.Verify(ctx, src); err != nil {
		return fmt.Errorf("%s: %w", from, err)
	}
	kr, err := crypto.LoadKEK(cfg.MasterKey)
	if err != nil {
		return err
	}
	srcKey := kr
	if *backupKey != "" {
		if srcKey, err = crypto.LoadKEK(*backupKey); err != nil {
			return err
		}
	}
	if err := backup.CheckKey(ctx, src, srcKey); err != nil {
		if *backupKey == "" {
			return fmt.Errorf("%w. If the master key was changed since, pass the old one: --backup-key file:OLDKEY", err)
		}
		return err
	}
	// CECI holds the database open while it runs; replacing it underneath
	// would corrupt it. Its listen address being taken means it is running.
	if ln, err := net.Listen("tcp", cfg.Listen); err != nil {
		return fmt.Errorf("CECI seems to be running (%s is in use): stop it first, then restore", cfg.Listen)
	} else {
		ln.Close()
	}
	db := cfg.DBPath()
	fmt.Printf("This replaces %s with %s.\nThe current database is kept as a copy first.\n", db, from)
	if !*yes {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New("pass --yes to restore without a prompt")
		}
		fmt.Print("Restore? [y/N] ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return errors.New("not restored")
		}
	}
	saved := ""
	if _, err := os.Stat(db); err == nil {
		base := db + ".before-restore-" + time.Now().Format("20060102-150405")
		saved = base
		for i := 1; ; i++ { // two restores within a second
			if _, err := os.Stat(saved); err != nil {
				break
			}
			saved = fmt.Sprintf("%s-%d", base, i)
		}
		st, err := store.Open(ctx, db) // a clean copy, with anything still in the WAL
		if err != nil {
			return fmt.Errorf("open the current database: %w", err)
		}
		err = st.Backup(ctx, saved)
		st.Close()
		if err != nil {
			return fmt.Errorf("keep the current database: %w", err)
		}
	}
	restoring := db + ".restoring"
	if err := removeWAL(restoring); err != nil { // left by an interrupted restore
		return err
	}
	if err := copyFile(src, restoring); err != nil {
		return err
	}
	if srcKey.ID() != kr.ID() {
		if err := rekeyFile(ctx, restoring, srcKey, kr); err != nil {
			os.Remove(restoring)
			return fmt.Errorf("move the backup to the current master key: %w (nothing was restored)", err)
		}
	}
	if err := removeWAL(db); err != nil {
		return err
	}
	if err := os.Rename(restoring, db); err != nil {
		return err
	}
	// Open it the normal way (migrations, key check) and record the restore.
	a, err := app.Open(ctx, cfg, app.NewLogger("error"))
	if err != nil {
		return fmt.Errorf("the restored database does not open: %w (the previous one is %s)", err, saved)
	}
	e := auditCLI("system.restore", "database")
	e.Detail = map[string]any{"from": from, "previous_saved_as": saved}
	if srcKey.ID() != kr.ID() {
		e.Detail["backup_master_key"] = srcKey.ID()
	}
	a.Audit.Log(ctx, e)
	a.Close()
	fmt.Println("Restored. Start CECI again.")
	if saved != "" {
		fmt.Println("The previous database is kept as", saved)
	}
	return nil
}

// readBackupPassword asks for the password of a protected backup, or reads
// it from the first line of stdin.
func readBackupPassword() (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, "Password of this backup: ")
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("this backup is password-protected: run the command in a terminal, or pass the password on stdin")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// rekeyFile moves a database that is not in use from one master key to another.
func rekeyFile(ctx context.Context, path string, from, to *crypto.Keyring) error {
	st, err := store.OpenExclusive(ctx, path)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Tx(ctx, func(tx *store.Tx) error {
		_, err := rekey.Rewrap(ctx, tx, from, to)
		return err
	}); err != nil {
		return err
	}
	return st.Compact(ctx)
}

func removeWAL(db string) error {
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(db + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
