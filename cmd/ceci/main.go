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
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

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
  ceci ca       show|rotate-intermediate [--config FILE]          internal certificate authority

Service-side commands (talk to a CECI server):
  ceci enroll   --server URL --token T --ca-fingerprint FP --out DIR    get a certificate for a key made here
  ceci renew    --server URL --dir DIR                                  renew that certificate over mTLS
  ceci run      [--project P] [--env E] [--config NAME]... [--cert NAME] -- CMD  run CMD with configs and certs injected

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
	case "ca":
		err = cmdCA(args)
	case "enroll":
		err = cmdEnroll(args)
	case "renew":
		err = cmdRenew(args)
	case "run":
		err = cmdRun(args)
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
	m, err := a.Certs(ctx)
	if err != nil {
		return err
	}
	fmt.Println("internal CA ready, root fingerprint:", m.CAInfo().Fingerprint)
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
	created, firstPW, err := a.Bootstrap(ctx, "admin", "")
	if err != nil {
		return err
	} else if created {
		pw := firstPW
		pwFile := filepath.Join(cfg.DataDir, "initial-admin-password")
		_ = os.WriteFile(pwFile, []byte(pw+"\n"), 0o600)
		log.Warn("first run: created owner 'admin'; the password is in the file below (delete it after signing in)", "file", pwFile)
	}

	cm, err := a.Certs(ctx)
	if err != nil {
		return err
	}
	if err := cm.EnsureServerCert(ctx); err != nil {
		return err
	}
	srv, err := server.New(server.Deps{Config: cfg, Store: a.Store, Keyring: a.Keyring, Audit: a.Audit, Certs: cm, Log: log, Version: version})
	if err != nil {
		return err
	}
	bg, cancelBG := context.WithCancel(context.Background())
	auditDone := make(chan struct{})
	go func() { a.Audit.Run(bg); close(auditDone) }()
	go srv.Run(bg)

	newHTTP := func(addr string, tc *tls.Config) *http.Server {
		return &http.Server{Addr: addr, Handler: srv.Handler(), TLSConfig: tc, ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 60 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second,
			ErrorLog: slogErrorLog(log)}
	}
	var mainTLS *tls.Config
	switch {
	case cfg.TLS.CertFile != "":
		kp, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		if err != nil {
			cancelBG()
			return fmt.Errorf("tls: %w", err)
		}
		mainTLS = cm.TLSConfig(&kp, false)
	case cfg.TLS.Internal:
		mainTLS = cm.TLSConfig(nil, false)
	}
	servers := []*http.Server{newHTTP(cfg.Listen, mainTLS)}
	if cfg.MTLSListen != "" && cfg.MTLSListen != cfg.Listen {
		servers = append(servers, newHTTP(cfg.MTLSListen, cm.TLSConfig(nil, cfg.TLS.ClientAuth == "require")))
	}
	// Claim every port first, so a busy port is reported before "CECI is running".
	listeners := make([]net.Listener, 0, len(servers))
	for _, hs := range servers {
		ln, err := net.Listen("tcp", hs.Addr)
		if err != nil {
			for _, l := range listeners {
				l.Close()
			}
			cancelBG()
			return listenError(hs.Addr, err)
		}
		listeners = append(listeners, ln)
	}
	errCh := make(chan error, len(servers))
	for i, hs := range servers {
		go func(hs *http.Server, ln net.Listener) {
			var err error
			if hs.TLSConfig != nil {
				err = hs.ServeTLS(ln, "", "")
			} else {
				err = hs.Serve(ln)
			}
			if !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("%s: %w", hs.Addr, err)
			}
		}(hs, listeners[i])
	}
	scheme := "http"
	if mainTLS != nil {
		scheme = "https"
	}
	attrs := []any{"version", version, "listen", scheme + "://" + cfg.Listen}
	if len(servers) > 1 {
		attrs = append(attrs, "mtls", "https://"+cfg.MTLSListen, "client_auth", cfg.TLS.ClientAuth)
	}
	log.Info("ceci started", append(attrs, "config", used, "data_dir", cfg.DataDir, "master_key_id", a.Keyring.ID(),
		"ca_fingerprint", cm.CAInfo().Fingerprint)...)
	if term.IsTerminal(int(os.Stderr.Fd())) {
		fmt.Fprint(os.Stderr, banner(cfg, scheme, len(servers) > 1, created, firstPW))
	}
	if mainTLS == nil && !strings.HasPrefix(cfg.Listen, "127.") && !strings.HasPrefix(cfg.Listen, "localhost") && !strings.HasPrefix(cfg.Listen, "[::1]") {
		log.Warn("serving plain HTTP on a non-loopback address; set tls.internal: true, tls.cert_file/key_file or use a TLS reverse proxy")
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
	for _, hs := range servers {
		_ = hs.Shutdown(shCtx)
	}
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

// banner is the friendly "it's running" box shown when serve runs in a terminal.
func banner(cfg *config.Config, scheme string, mtls, first bool, pw string) string {
	open := cfg.PublicURL
	if open == "" || strings.Contains(open, "0.0.0.0") {
		host, port, _ := net.SplitHostPort(cfg.Listen)
		if host == "" || host == "0.0.0.0" || host == "::" || strings.HasPrefix(host, "127.") {
			host = "localhost"
		}
		open = scheme + "://" + net.JoinHostPort(host, port)
	}
	lines := []string{"CECI is running", "", "  Open in your browser:  " + open}
	if mtls {
		host, port, _ := net.SplitHostPort(cfg.MTLSListen)
		if host == "" || host == "0.0.0.0" || strings.HasPrefix(host, "127.") {
			host = "localhost"
		}
		lines = append(lines, "  Apps with certificates: https://"+net.JoinHostPort(host, port))
	}
	if first {
		lines = append(lines, "", "  First start! Sign in with:", "    user      admin", "    password  "+pw,
			"  (also saved in "+filepath.Join(cfg.DataDir, "initial-admin-password")+"; delete it after signing in)")
	}
	lines = append(lines, "", "  Back up the "+cfg.DataDir+" folder: without its master.key nothing can be read.", "  Stop: press Ctrl+C or close this window.")
	w := 0
	for _, l := range lines {
		w = max(w, utf8.RuneCountInString(l))
	}
	var b strings.Builder
	b.WriteString("\n╭" + strings.Repeat("─", w+2) + "╮\n")
	for _, l := range lines {
		b.WriteString("│ " + l + strings.Repeat(" ", w-utf8.RuneCountInString(l)) + " │\n")
	}
	b.WriteString("╰" + strings.Repeat("─", w+2) + "╯\n\n")
	return b.String()
}

// listenError explains a port that cannot be used in plain words.
func listenError(addr string, err error) error {
	_, port, _ := net.SplitHostPort(addr)
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		return fmt.Errorf("port %s is already used by another program (is CECI already running?). "+
			"Stop that program, or pick another port: listen / mtls_listen in ceci.yaml, or CECI_LISTEN in .env", port)
	case errors.Is(err, syscall.EACCES):
		return fmt.Errorf("not allowed to use port %s: ports below 1024 need administrator rights; pick a port like 8080", port)
	}
	return fmt.Errorf("cannot listen on %s: %w", addr, err)
}
