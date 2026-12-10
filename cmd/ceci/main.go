// Command ceci is the CECI server and admin CLI.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"ceci/internal/app"
	"ceci/internal/auth"
	"ceci/internal/config"
	"ceci/internal/crypto"
	"ceci/internal/server"
	"ceci/internal/store"
)

// Set by the build: -ldflags "-X main.version=..."
var version = "dev"

const usage = `CECI - Certificate, Environment, Collections kv Interface

Usage:
  ceci init     [--data-dir DIR] [--admin NAME] [--password PW]   create data dir, master key, config, first owner
  ceci serve    [--config FILE]                                   run the server
  ceci admin    reset-password NAME [--config FILE]               set a new password for a user
  ceci audit    verify|prune [--config FILE]                      check the audit hash chains / apply retention
  ceci backup   --out FILE [--config FILE]                        write a consistent copy of the database
  ceci version

Config is read from --config, ./ceci.yaml or /etc/ceci/ceci.yaml; CECI_* env vars override it.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "serve":
		err = cmdServe(args)
	case "admin":
		err = cmdAdmin(args)
	case "audit":
		err = cmdAudit(args)
	case "backup":
		err = cmdBackup(args)
	case "version", "--version", "-v":
		fmt.Println("ceci", version)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// parseFlags parses flags that may appear before or after positional args.
func parseFlags(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		_ = fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func openApp(ctx context.Context, cfgPath string) (*app.App, error) {
	cfg, _, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	return app.Open(ctx, cfg, app.NewLogger(cfg.LogLevel))
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dataDir := fs.String("data-dir", "./data", "data directory")
	admin := fs.String("admin", "admin", "first owner username")
	password := fs.String("password", "", "first owner password (generated if empty)")
	cfgOut := fs.String("config-out", "ceci.yaml", "where to write the config file (skipped if it exists)")
	parseFlags(fs, args)

	abs, err := filepath.Abs(*dataDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return err
	}
	keyPath := filepath.Join(abs, "master.key")
	if _, err := os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
		if err := crypto.GenerateKEKFile(keyPath); err != nil {
			return err
		}
		fmt.Println("created master key:", keyPath, "(back this file up separately - without it the data cannot be decrypted)")
	} else {
		fmt.Println("master key exists:", keyPath)
	}
	if _, err := os.Stat(*cfgOut); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(*cfgOut, []byte(fmt.Sprintf(config.Example, abs, keyPath)), 0o600); err != nil {
			return err
		}
		fmt.Println("created config:", *cfgOut)
	} else {
		fmt.Println("config exists:", *cfgOut, "(not modified)")
	}
	cfg := config.Default()
	cfg.DataDir, cfg.MasterKey = abs, "file:"+keyPath
	ctx := context.Background()
	a, err := app.Open(ctx, cfg, app.NewLogger("warn"))
	if err != nil {
		return err
	}
	defer a.Close()
	if *password != "" {
		if err := auth.ValidatePassword(*password); err != nil {
			return err
		}
	}
	created, pw, err := a.Bootstrap(ctx, *admin, *password)
	if err != nil {
		return err
	}
	if created {
		fmt.Printf("created owner %q with environments dev, staging, prod\n", *admin)
		if *password == "" {
			fmt.Printf("\n  username: %s\n  password: %s\n\n  (shown once - change it after signing in)\n\n", *admin, pw)
		}
	} else {
		fmt.Println("database already has users; nothing to bootstrap")
	}
	fmt.Println("start with: ceci serve --config", *cfgOut)
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	parseFlags(fs, args)
	cfg, used, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	log := app.NewLogger(cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if strings.HasPrefix(cfg.MasterKey, "file:") {
		kp := strings.TrimPrefix(cfg.MasterKey, "file:")
		if _, err := os.Stat(kp); errors.Is(err, os.ErrNotExist) {
			if _, err := os.Stat(cfg.DBPath()); errors.Is(err, os.ErrNotExist) {
				// First run without `ceci init`: create the key next to the database.
				if err := crypto.GenerateKEKFile(kp); err != nil {
					return err
				}
				log.Warn("created a new master key - back it up", "path", kp)
			}
		}
	}
	a, err := app.Open(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer a.Close()
	if created, pw, err := a.Bootstrap(ctx, "admin", ""); err != nil {
		return err
	} else if created {
		pwFile := filepath.Join(cfg.DataDir, "initial-admin-password")
		_ = os.WriteFile(pwFile, []byte(pw+"\n"), 0o600)
		log.Warn("first run: created owner 'admin'; the password is in the file below (delete it after signing in)", "file", pwFile)
	}

	srv, err := server.New(server.Deps{Config: cfg, Store: a.Store, Keyring: a.Keyring, Audit: a.Audit, Log: log, Version: version})
	if err != nil {
		return err
	}
	bg, cancelBG := context.WithCancel(context.Background())
	auditDone := make(chan struct{})
	go func() { a.Audit.Run(bg); close(auditDone) }()
	go srv.Run(bg)

	hs := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 60 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
	errCh := make(chan error, 1)
	useTLS := cfg.TLS.CertFile != ""
	go func() {
		var err error
		if useTLS {
			hs.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			err = hs.ListenAndServeTLS(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		} else {
			err = hs.ListenAndServe()
		}
		if !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	log.Info("ceci started", "version", version, "listen", scheme+"://"+cfg.Listen, "config", used,
		"data_dir", cfg.DataDir, "master_key_id", a.Keyring.ID())
	if !useTLS && !strings.HasPrefix(cfg.Listen, "127.") && !strings.HasPrefix(cfg.Listen, "localhost") && !strings.HasPrefix(cfg.Listen, "[::1]") {
		log.Warn("serving plain HTTP on a non-loopback address; configure tls.cert_file/key_file or a TLS reverse proxy")
	}

	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err := <-errCh:
		cancelBG()
		return err
	}
	shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = hs.Shutdown(shCtx)
	cancelBG()
	<-auditDone
	return nil
}

func cmdAdmin(args []string) error {
	fs := flag.NewFlagSet("admin", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	pos := parseFlags(fs, args)
	if len(pos) != 2 || pos[0] != "reset-password" {
		return errors.New("usage: ceci admin reset-password NAME")
	}
	ctx := context.Background()
	a, err := openApp(ctx, *cfgPath)
	if err != nil {
		return err
	}
	defer a.Close()
	pw, err := readPassword()
	if err != nil {
		return err
	}
	return a.Store.Tx(ctx, func(tx *store.Tx) error {
		var id int64
		if err := tx.QueryRowContext(ctx, "SELECT id FROM principals WHERE name = ? AND kind = 'user'", pos[1]).Scan(&id); err != nil {
			return fmt.Errorf("user %q not found", pos[1])
		}
		if err := auth.SetPassword(ctx, tx, id, pos[1], pw); err != nil {
			return err
		}
		fmt.Println("password updated; existing sessions were signed out")
		return a.Audit.LogTx(ctx, tx, auditCLI("auth.password.reset", "principal/"+pos[1]))
	})
}

func readPassword() (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, "New password: ")
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		fmt.Fprint(os.Stderr, "Repeat: ")
		b2, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		if string(b) != string(b2) {
			return "", errors.New("passwords do not match")
		}
		return string(b), nil
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func cmdAudit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	pos := parseFlags(fs, args)
	if len(pos) != 1 {
		return errors.New("usage: ceci audit verify|prune")
	}
	ctx := context.Background()
	a, err := openApp(ctx, *cfgPath)
	if err != nil {
		return err
	}
	defer a.Close()
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	switch pos[0] {
	case "verify":
		res, err := a.Audit.Verify(ctx)
		if err != nil {
			return err
		}
		enc.Encode(res)
		if !res.OK {
			return errors.New("audit log verification FAILED")
		}
		return nil
	case "prune":
		res, err := a.Audit.Prune(ctx)
		if err != nil {
			return err
		}
		return enc.Encode(map[string]any{"deleted": res})
	}
	return errors.New("usage: ceci audit verify|prune")
}

func cmdBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	out := fs.String("out", "", "output file")
	parseFlags(fs, args)
	if *out == "" {
		*out = fmt.Sprintf("ceci-backup-%s.db", time.Now().Format("20060102-150405"))
	}
	ctx := context.Background()
	a, err := openApp(ctx, *cfgPath)
	if err != nil {
		return err
	}
	defer a.Close()
	if err := a.Store.Backup(ctx, *out); err != nil {
		return err
	}
	a.Audit.Log(ctx, auditCLI("system.backup", "database"))
	fmt.Println("backup written to", *out, "(it is encrypted with the same master key; back that up separately)")
	return nil
}
