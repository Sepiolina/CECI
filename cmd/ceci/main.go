// Command ceci is the CECI server and admin CLI.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"ceci/internal/app"
	"ceci/internal/auth"
	"ceci/internal/config"
	"ceci/internal/crypto"
	"ceci/internal/store"
)

// Set by the build: -ldflags "-X main.version=..."
var version = "dev"

const usage = `CECI - Certificate, Environment, Collections kv Interface

Usage:
  ceci init     [--data-dir DIR] [--admin NAME] [--password PW]   create data dir, master key, config, first owner
  ceci serve    [--config FILE] [--env-file FILE]                 run the server
  ceci doctor   [--config FILE] [--env-file FILE]                 check this installation and explain what to fix
  ceci service  install|remove|start|stop|status                  Windows: run CECI as a service
  ceci admin    reset-password NAME | reset-totp NAME [--config FILE]               new password, or remove two-factor sign-in (lost phone)
  ceci admin    reset-passkeys NAME [--config FILE]                                 remove all passkeys of a user
  ceci audit    verify|prune [--config FILE]                      check the audit hash chains / apply retention
  ceci backup   --out FILE [--config FILE]                        write a consistent copy of the database
  ceci restore  [--config FILE] [--yes] [--backup-key SPEC] BACKUP.db[.age]   replace the database with a backup (CECI stopped)
  ceci agent    [--config agent.yaml] [--once]                    keep this host's certificates up to date (--example for a settings file)
  ceci health   [--config FILE]                                   exit 0 when the CECI on this machine is ready (Docker HEALTHCHECK)
  ceci ca       show|rotate-intermediate|rotate-codesign [--config FILE]  internal certificate authority
  ceci license  show|apply FILE|verify FILE|reset-clock           the signed license file (see ceci license help)
  ceci kek      rotate|split|combine|seal|unseal                  change, split or seal the master key (see ceci kek help)

Service-side commands (talk to a CECI server):
  ceci enroll   --server URL --token T --ca-fingerprint FP --out DIR    get a certificate for a key made here
  ceci renew    --server URL --dir DIR                                  renew that certificate over mTLS
  ceci sign-cert --project P [--ttl 1h] [--out DIR] [--wait]            short-lived code-signing certificate for a key made here
  ceci verify-bundle --digest ALG:HEX (--attestation F --release-keys F | --sig F --cert F --ca F --root F) [--online URL]
                                                                        check a signed digest offline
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
	case "restore":
		err = cmdRestore(args)
	case "agent":
		err = cmdAgent(args)
	case "health":
		err = cmdHealth(args)
	case "ca":
		err = cmdCA(args)
	case "license":
		err = cmdLicense(args)
	case "kek":
		err = cmdKEK(args)
	case "doctor", "check":
		err = cmdDoctor(args)
	case "service":
		err = cmdService(args)
	case "enroll":
		err = cmdEnroll(args)
	case "renew":
		err = cmdRenew(args)
	case "sign-cert":
		err = cmdSignCert(args)
	case "verify-bundle":
		err = cmdVerifyBundle(args)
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
	var code exitCode
	if errors.As(err, &code) {
		os.Exit(int(code))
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

func cmdAdmin(args []string) error {
	fs := flag.NewFlagSet("admin", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	pos := parseFlags(fs, args)
	if len(pos) != 2 || (pos[0] != "reset-password" && pos[0] != "reset-totp" && pos[0] != "reset-passkeys") {
		return errors.New("usage: ceci admin reset-password NAME | reset-totp NAME | reset-passkeys NAME")
	}
	ctx := context.Background()
	a, err := openApp(ctx, *cfgPath)
	if err != nil {
		return err
	}
	defer a.Close()
	if pos[0] == "reset-totp" { // a lost phone: the server's console is the way back in
		return a.Store.Tx(ctx, func(tx *store.Tx) error {
			var id int64
			if err := tx.QueryRowContext(ctx, "SELECT id FROM principals WHERE name = ? AND kind = 'user'", pos[1]).Scan(&id); err != nil {
				return fmt.Errorf("user %q not found", pos[1])
			}
			res, err := tx.ExecContext(ctx, "DELETE FROM totp WHERE principal_id = ?", id)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return fmt.Errorf("%s has no two-factor sign-in", pos[1])
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE principal_id = ?", id); err != nil {
				return err
			}
			fmt.Println("two-factor sign-in removed for", pos[1], "- they can sign in with the password and set it up again")
			return a.Audit.LogTx(ctx, tx, auditCLI("auth.totp.reset", "principal/"+pos[1]))
		})
	}
	if pos[0] == "reset-passkeys" {
		return a.Store.Tx(ctx, func(tx *store.Tx) error {
			var id int64
			if err := tx.QueryRowContext(ctx, "SELECT id FROM principals WHERE name = ? AND kind = 'user'", pos[1]).Scan(&id); err != nil {
				return fmt.Errorf("user %q not found", pos[1])
			}
			res, err := tx.ExecContext(ctx, "DELETE FROM passkeys WHERE principal_id = ?", id)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				return fmt.Errorf("%s has no passkeys", pos[1])
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE principal_id = ?", id); err != nil {
				return err
			}
			fmt.Printf("removed %d passkey(s) of %s and signed them out - they can sign in with the password\n", n, pos[1])
			return a.Audit.LogTx(ctx, tx, auditCLI("auth.passkey.reset", "principal/"+pos[1]))
		})
	}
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
		var keys int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM passkeys WHERE principal_id = ?", id).Scan(&keys); err != nil {
			return err
		}
		if keys > 0 {
			fmt.Printf("%d passkey(s) of %s still work; remove them with: ceci admin reset-passkeys %s\n", keys, pos[1], pos[1])
		}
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
