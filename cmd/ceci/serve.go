package main

import (
	"context"
	"crypto/tls"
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
	"ceci/internal/backup"
	"ceci/internal/config"
	"ceci/internal/crypto"
	"ceci/internal/server"
)

// serveOpts controls one run of the server.
type serveOpts struct {
	cfgPath string
	envFile string
	service bool   // started by the Windows service manager: no terminal
	ready   func() // called once every port is bound
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	envFile := fs.String("env-file", "", "read KEY=VALUE settings from this file first (variables already set win)")
	parseFlags(fs, args)
	o := serveOpts{cfgPath: *cfgPath, envFile: *envFile}
	if runningAsService() {
		return runService(o)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, o)
}

// serve runs CECI until ctx is cancelled or a listener fails.
func serve(ctx context.Context, o serveOpts) error {
	if o.envFile != "" {
		if err := loadEnvFile(o.envFile); err != nil {
			return err
		}
	}
	cfg, used, err := config.Load(o.cfgPath)
	if err != nil {
		return err
	}
	log := app.NewLogger(cfg.LogLevel)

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
	bm, err := backup.New(a.Store, cfg.Backup, a.Audit, log)
	if err != nil {
		return err
	}
	lic, err := a.License(ctx, cm)
	if err != nil {
		return err
	}
	srv, err := server.New(server.Deps{Config: cfg, Store: a.Store, Keyring: a.Keyring, Audit: a.Audit, Certs: cm, Backups: bm, License: lic, Log: log, Version: version})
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
	case cfg.TLS.ACME.Enabled():
		// The order itself starts once the listeners are up (Manager.Run).
		if err := cm.LoadACMEServerCert(ctx); err != nil {
			log.Error("tls.acme: the stored certificate is not usable; serving CECI's internal one", "err", err)
		}
		mainTLS = cm.ACMETLSConfig()
	}
	servers := []*http.Server{newHTTP(cfg.Listen, mainTLS)}
	if cfg.MTLSListen != "" && cfg.MTLSListen != cfg.Listen {
		servers = append(servers, newHTTP(cfg.MTLSListen, cm.TLSConfig(nil, cfg.TLS.ClientAuth == "require")))
	}
	if cfg.ACME.HTTPListen != "" {
		servers = append(servers, &http.Server{Addr: cfg.ACME.HTTPListen, Handler: srv.ACMEChallengeHandler(),
			ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
			IdleTimeout: 30 * time.Second, ErrorLog: slogErrorLog(log)})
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
	if o.ready != nil {
		o.ready()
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
	if cfg.MTLSListen != "" && cfg.MTLSListen != cfg.Listen {
		attrs = append(attrs, "mtls", "https://"+cfg.MTLSListen, "client_auth", cfg.TLS.ClientAuth)
	}
	if cfg.ACME.HTTPListen != "" {
		attrs = append(attrs, "acme_http", "http://"+cfg.ACME.HTTPListen)
	}
	log.Info("ceci started", append(attrs, "config", used, "data_dir", cfg.DataDir, "master_key_id", a.Keyring.ID(),
		"ca_fingerprint", cm.CAInfo().Fingerprint)...)
	if !o.service && term.IsTerminal(int(os.Stderr.Fd())) {
		fmt.Fprint(os.Stderr, banner(cfg, scheme, len(servers) > 1, created, firstPW))
	}
	if mainTLS == nil && !strings.HasPrefix(cfg.Listen, "127.") && !strings.HasPrefix(cfg.Listen, "localhost") && !strings.HasPrefix(cfg.Listen, "[::1]") {
		log.Warn("serving plain HTTP on a non-loopback address; set tls.internal: true, tls.acme, tls.cert_file/key_file or use a TLS reverse proxy")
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
	case addrInUse(err):
		return fmt.Errorf("port %s is already used by another program (is CECI already running?). "+
			"Stop that program, or pick another port: listen / mtls_listen in ceci.yaml, or CECI_LISTEN in .env", port)
	case accessDenied(err):
		return fmt.Errorf("not allowed to use port %s: %s", port, accessHint)
	}
	return fmt.Errorf("cannot listen on %s: %w", addr, err)
}

// loadEnvFile sets KEY=VALUE lines from a .env file. Variables that are
// already set win, so the real environment can still override the file.
func loadEnvFile(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("env file: %w", err)
	}
	text := strings.TrimPrefix(string(b), "\ufeff")
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" || strings.ContainsAny(k, " \t") {
			return fmt.Errorf("%s line %d: expected KEY=VALUE", path, i+1)
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, v)
		}
	}
	return nil
}
