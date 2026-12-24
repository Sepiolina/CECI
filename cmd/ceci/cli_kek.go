package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ceci/internal/backup"
	"ceci/internal/config"
	"ceci/internal/crypto"
	"ceci/internal/shamir"
)

// ceci kek rotate is in cli_kek_rotate.go, seal and unseal in cli_kek_seal.go.
//
// ceci kek split|combine: offline Shamir splitting of cold backup copies of
// the master key (RFC-005 section 10.3, decision C13). Neither command talks
// to a server or opens a network connection, and neither is ever needed to
// start CECI: the running key file is not changed.

const kekUsage = `Usage:
  ceci kek rotate [--config FILE] [--env-file FILE] [--out FILE] [--yes]
      give the database a new master key, for example after the old one leaked (CECI
      stopped). A file: key is replaced where it is and the old one kept next to it;
      any other source needs --out for the new key. If it is interrupted, run it again.
  ceci kek split --threshold K --shares N --out DIR [--key file:PATH|env:VAR] [--config FILE]
      write share-1.txt … share-N.txt to DIR; any K of them rebuild the master key
      (default key: master_key from the config). Store the shares apart.
  ceci kek combine [--out FILE] [--check DB] SHARE...
      rebuild the master key from K shares (share files, or the share text itself)
      and check it against a database or backup made with it (--check). At least
      one of --out and --check is required; --check alone is a recovery drill.
  ceci kek seal --to systemd-creds|dpapi --out FILE [--key SPEC] [--config FILE] [--check DB]
                [--with-key host+tpm2|tpm2|host] [--name master.key] [--scope machine|service]
      seal a copy of the master key to this machine (RFC-006): systemd-creds (Linux,
      TPM) or DPAPI (Windows). Proves the sealed copy opens and matches the database,
      then prints the config line to switch to. Nothing else is changed.
  ceci kek unseal --out FILE [--key SPEC] [--config FILE]
      write a plain copy of the key (for moving to new hardware); only works where
      the key opens.
`

func cmdKEK(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, kekUsage)
		return exitCode(2)
	}
	switch args[0] {
	case "rotate":
		return cmdKEKRotate(args[1:])
	case "split":
		return cmdKEKSplit(args[1:])
	case "combine":
		return cmdKEKCombine(args[1:])
	case "seal":
		return cmdKEKSeal(args[1:])
	case "unseal":
		return cmdKEKUnseal(args[1:])
	case "help", "--help", "-h":
		fmt.Print(kekUsage)
		return nil
	}
	fmt.Fprintf(os.Stderr, "unknown kek command %q\n\n%s", args[0], kekUsage)
	return exitCode(2)
}

func cmdKEKSplit(args []string) error {
	fs := flag.NewFlagSet("kek split", flag.ExitOnError)
	k := fs.Int("threshold", 0, "shares needed to rebuild the key (2-255)")
	n := fs.Int("shares", 0, "shares to write (threshold-255)")
	keySpec := fs.String("key", "", "master key: file:PATH or env:VAR (default: master_key from the config)")
	cfgPath := fs.String("config", "", "config file, for the default --key")
	out := fs.String("out", "", "directory for share-1.txt … share-N.txt")
	parseFlags(fs, args)
	if *k == 0 || *n == 0 || *out == "" {
		return errors.New("usage: ceci kek split --threshold K --shares N --out DIR [--key SPEC]")
	}
	if *keySpec == "" {
		cfg, _, err := config.Load(*cfgPath)
		if err != nil {
			return fmt.Errorf("no --key and no config: %w", err)
		}
		*keySpec = cfg.MasterKey
	}
	key, err := crypto.LoadKEKBytes(*keySpec)
	if err != nil {
		return err
	}
	defer clear(key)
	kr, err := crypto.NewKeyring(key)
	if err != nil {
		return err
	}
	shares, err := shamir.SplitKey(key, kr.ID(), *k, *n)
	if err != nil {
		return err
	}
	// Prove the split before anything is written: the first K shares rebuild it.
	back, _, err := shamir.CombineKey(shares[:*k])
	if err != nil || string(back) != string(key) {
		return errors.New("internal error: the shares do not rebuild the key")
	}
	clear(back)

	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	paths := make([]string, len(shares))
	for i := range shares {
		paths[i] = filepath.Join(*out, fmt.Sprintf("share-%d.txt", i+1))
		if _, err := os.Lstat(paths[i]); err == nil {
			return fmt.Errorf("%s already exists: use an empty directory", paths[i])
		}
	}
	date := time.Now().UTC().Format("2006-01-02")
	for i, s := range shares {
		body := fmt.Sprintf(`CECI master key share %d of %d. Any %d shares rebuild the key.
Key id: %s   Split on: %s (UTC)

Keep this share apart from the others (a safe, a sealed envelope). It is
useless on its own. To rebuild the key after a loss, on any machine:

  ceci kek combine share-a.txt share-b.txt share-c.txt --out master.key --check ceci.db

The line below is the share. Its last 8 characters are a checksum, so a
typing mistake is detected.

%s
`, s.X, s.Total, s.Threshold, s.KEKID, date, s.Encode())
		if err := writeNew(paths[i], []byte(body), 0o400); err != nil {
			return err
		}
	}
	fmt.Printf("master key %s split into %d shares, any %d rebuild it:\n", kr.ID(), *n, *k)
	for _, p := range paths {
		fmt.Println("  " + p)
	}
	fmt.Println("Move each share to a different place, then delete them here. The running key file was not changed.")
	return nil
}

func cmdKEKCombine(args []string) error {
	fs := flag.NewFlagSet("kek combine", flag.ExitOnError)
	out := fs.String("out", "", "write the rebuilt master key here (refuses to overwrite)")
	check := fs.String("check", "", "a CECI database or backup made with this key, to check the result against")
	pos := parseFlags(fs, args)
	if len(pos) == 0 || (*out == "" && *check == "") {
		return errors.New("usage: ceci kek combine [--out FILE] [--check DB] SHARE... (--out or --check is required)")
	}
	var shares []shamir.KeyShare
	for _, arg := range pos {
		s, err := readShare(arg)
		if err != nil {
			return err
		}
		shares = append(shares, s)
	}
	key, kekID, err := shamir.CombineKey(shares)
	if err != nil {
		return err
	}
	defer clear(key)
	kr, err := crypto.NewKeyring(key)
	if err != nil {
		return err
	}
	if kr.ID() != kekID {
		return fmt.Errorf("the shares do not rebuild key %s (they are from different splits, or too few were given)", kekID)
	}
	fmt.Printf("rebuilt master key %s from %d shares\n", kekID, len(shares))
	if *check != "" {
		if _, err := os.Stat(*check); err != nil {
			return err
		}
		if err := backup.CheckKey(context.Background(), *check, kr); err != nil {
			return err
		}
		fmt.Printf("checked: %s opens with this key\n", *check)
	}
	if *out != "" {
		if err := writeNew(*out, crypto.EncodeKEK(key), 0o400); err != nil {
			return err
		}
		fmt.Printf("wrote %s; point master_key at file:%s to use it\n", *out, *out)
	}
	return nil
}

// readShare reads a share given as a file name or as the share text itself.
func readShare(arg string) (shamir.KeyShare, error) {
	if strings.HasPrefix(strings.TrimSpace(arg), "ceci-share-") {
		s, err := shamir.Parse(arg)
		if err != nil {
			return s, fmt.Errorf("share %q: %w", arg, err)
		}
		return s, nil
	}
	b, err := os.ReadFile(arg)
	if err != nil {
		return shamir.KeyShare{}, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "ceci-share-") {
			s, err := shamir.Parse(line)
			if err != nil {
				return s, fmt.Errorf("%s: %w", arg, err)
			}
			return s, nil
		}
	}
	return shamir.KeyShare{}, fmt.Errorf("%s: no share line (ceci-share-v1-…) found", arg)
}

// writeNew creates path with mode and content; it never overwrites.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists (not overwritten)", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
