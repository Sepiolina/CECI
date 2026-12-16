package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"ceci/internal/backup"
	"ceci/internal/config"
	"ceci/internal/crypto"
)

// ceci kek seal / unseal (RFC-006): offline, like split and combine. Sealing
// never edits the config or removes the plain key: it proves the sealed copy
// opens and matches the database, then says what to change.

// systemdCreds runs systemd-creds with stdin and returns its stdout; tests
// replace it.
var systemdCreds = func(stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.Command("systemd-creds", args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("systemd-creds not found: it needs systemd 250 or later")
		}
		return nil, fmt.Errorf("systemd-creds %s: %v: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// keyFromFlags loads the key named by --key, or master_key from the config.
func keyFromFlags(keySpec, cfgPath string) ([]byte, *config.Config, error) {
	cfg, _, cerr := config.Load(cfgPath)
	if keySpec == "" {
		if cerr != nil {
			return nil, nil, fmt.Errorf("no --key and no config: %w", cerr)
		}
		keySpec = cfg.MasterKey
	}
	if cerr != nil {
		cfg = nil
	}
	key, err := crypto.LoadKEKBytes(keySpec)
	return key, cfg, err
}

func cmdKEKSeal(args []string) error {
	fs := flag.NewFlagSet("kek seal", flag.ExitOnError)
	to := fs.String("to", "", "systemd-creds (Linux, TPM) or dpapi (Windows)")
	out := fs.String("out", "", "sealed file to write (e.g. /etc/ceci/master.cred or C:\\ProgramData\\CECI\\master.dpapi)")
	keySpec := fs.String("key", "", "key to seal: file:PATH, env:VAR, … (default: master_key from the config)")
	cfgPath := fs.String("config", "", "config file, for the default --key and --check")
	check := fs.String("check", "", "database or backup to check the sealed key against (default: the config's database, if present)")
	withKey := fs.String("with-key", "host+tpm2", "systemd-creds: host+tpm2, tpm2 or host")
	name := fs.String("name", "master.key", "systemd-creds: credential name (master_key: cred:NAME)")
	scope := fs.String("scope", crypto.DPAPIMachine, "dpapi: machine (any process on this machine) or service (only this account)")
	parseFlags(fs, args)
	if *out == "" || (*to != "systemd-creds" && *to != "dpapi") {
		return errors.New("usage: ceci kek seal --to systemd-creds|dpapi --out FILE [--key SPEC] [--check DB]")
	}
	if _, err := os.Lstat(*out); err == nil {
		return fmt.Errorf("%s already exists (not overwritten)", *out)
	}
	key, cfg, err := keyFromFlags(*keySpec, *cfgPath)
	if err != nil {
		return err
	}
	defer clear(key)
	kr, err := crypto.NewKeyring(key)
	if err != nil {
		return err
	}
	text := crypto.EncodeKEK(key)
	defer clear(text)

	var sealed, back []byte
	var spec string
	switch *to {
	case "systemd-creds":
		switch *withKey {
		case "host+tpm2", "tpm2", "host":
		default:
			return errors.New("--with-key must be host+tpm2, tpm2 or host")
		}
		if _, err := crypto.CredentialPath(*name); err != nil && !strings.Contains(err.Error(), "CREDENTIALS_DIRECTORY") {
			return err
		}
		// The key goes in on stdin and the sealed credential comes out on
		// stdout: the plain key never touches the disk here.
		if sealed, err = systemdCreds(text, "encrypt", "--name="+*name, "--with-key="+*withKey, "-", "-"); err != nil {
			return err
		}
		if back, err = systemdCreds(sealed, "decrypt", "--name="+*name, "-", "-"); err != nil {
			return fmt.Errorf("the sealed copy does not open: %w", err)
		}
		spec = "cred:" + *name
	case "dpapi":
		if sealed, err = crypto.SealDPAPI(text, *scope); err != nil {
			return err
		}
		if back, err = crypto.UnsealDPAPI(sealed); err != nil {
			return fmt.Errorf("the sealed copy does not open: %w", err)
		}
		abs, _ := filepath.Abs(*out)
		spec = "dpapi:" + abs
	}
	raw, err := crypto.DecodeKey(back)
	clear(back)
	var got *crypto.Keyring
	if err == nil {
		got, err = crypto.NewKeyring(raw)
		clear(raw)
	}
	if err != nil || got.ID() != kr.ID() {
		return errors.New("the sealed copy does not rebuild the same key: nothing written")
	}
	db := *check
	if db == "" && cfg != nil {
		if _, err := os.Stat(cfg.DBPath()); err == nil {
			db = cfg.DBPath()
		}
	}
	if db != "" {
		if err := backup.CheckKey(context.Background(), db, got); err != nil {
			return err
		}
	}
	if err := writeNew(*out, sealed, 0o400); err != nil {
		return err
	}
	fmt.Printf("sealed master key %s to %s (%s)\n", kr.ID(), *out, *to)
	if db != "" {
		fmt.Printf("checked: %s opens with the sealed key\n", db)
	}
	fmt.Println("\nTo use it:")
	if *to == "systemd-creds" {
		abs, _ := filepath.Abs(*out)
		fmt.Printf("  - systemctl edit ceci, add:\n       [Service]\n       LoadCredentialEncrypted=%s:%s\n", *name, abs)
	}
	fmt.Printf("  - in ceci.yaml:  master_key: %s\n", spec)
	if *to == "dpapi" && *scope == crypto.DPAPIService {
		fmt.Println("    (service scope: run this command as the account the CECI service runs as)")
	}
	fmt.Println("  - restart CECI and run `ceci doctor`")
	fmt.Println("  - keep an offline copy (ceci kek split), then delete the plain key file:")
	fmt.Println("    a sealed key does not open on other hardware.")
	return nil
}

func cmdKEKUnseal(args []string) error {
	fs := flag.NewFlagSet("kek unseal", flag.ExitOnError)
	out := fs.String("out", "", "plain key file to write (refuses to overwrite)")
	keySpec := fs.String("key", "", "sealed key: dpapi:PATH, cred:NAME, … (default: master_key from the config)")
	cfgPath := fs.String("config", "", "config file, for the default --key")
	parseFlags(fs, args)
	if *out == "" {
		return errors.New("usage: ceci kek unseal --out FILE [--key SPEC]")
	}
	key, _, err := keyFromFlags(*keySpec, *cfgPath)
	if err != nil {
		return err
	}
	defer clear(key)
	kr, err := crypto.NewKeyring(key)
	if err != nil {
		return err
	}
	if err := writeNew(*out, crypto.EncodeKEK(key), 0o400); err != nil {
		return err
	}
	fmt.Printf("wrote a plain copy of master key %s to %s: keep it offline, it opens anywhere\n", kr.ID(), *out)
	return nil
}
