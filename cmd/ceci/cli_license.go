package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"ceci/internal/config"
	"ceci/internal/license"
	"ceci/internal/sigenv"
)

const licenseUsage = `usage:
  ceci license show [--json] [--config FILE]                       the license and its state
  ceci license apply FILE [--force --reason R] [--config FILE]     verify FILE and make it the active license
  ceci license verify FILE [--keys vendor-keys.json] [--config FILE]   check FILE offline; stores nothing
  ceci license reset-clock --reason R [--config FILE]              forget a clock that was set into the future`

// cmdLicense works on the local data directory like `ceci ca`. A running
// server picks up a change within a minute.
func cmdLicense(args []string) error {
	return runLicense(args, os.Stdout)
}

func runLicense(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("license", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "config file")
	force := fs.Bool("force", false, "apply a license that ends before the active one")
	reason := fs.String("reason", "", "why (required with --force and for reset-clock)")
	keys := fs.String("keys", "", "verify: a ceci-trust/v1 vendor key file to check against")
	asJSON := fs.Bool("json", false, "show: print JSON")
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return fmt.Errorf("%v\n%s", err, licenseUsage)
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	if len(pos) == 0 {
		return errors.New(licenseUsage)
	}
	ctx := context.Background()
	switch {
	case pos[0] == "verify" && len(pos) == 2:
		return licenseVerify(out, pos[1], *keys, *cfgPath)
	case pos[0] == "show" && len(pos) == 1:
		a, err := openApp(ctx, *cfgPath)
		if err != nil {
			return err
		}
		defer a.Close()
		cm, err := a.Certs(ctx)
		if err != nil {
			return err
		}
		lc, err := a.License(ctx, cm)
		if err != nil {
			return err
		}
		st := lc.Status()
		if *asJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		printLicense(out, st)
		return nil
	case pos[0] == "apply" && len(pos) == 2:
		env, err := readLimited(pos[1])
		if err != nil {
			return err
		}
		a, err := openApp(ctx, *cfgPath)
		if err != nil {
			return err
		}
		defer a.Close()
		cm, err := a.Certs(ctx)
		if err != nil {
			return err
		}
		lc, err := a.License(ctx, cm)
		if err != nil {
			return err
		}
		st, err := lc.Apply(ctx, auditCLI("", ""), env, *force, *reason)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, "license applied (a running CECI picks it up within a minute)")
		printLicense(out, st)
		return nil
	case pos[0] == "reset-clock" && len(pos) == 1:
		a, err := openApp(ctx, *cfgPath)
		if err != nil {
			return err
		}
		defer a.Close()
		cm, err := a.Certs(ctx)
		if err != nil {
			return err
		}
		lc, err := a.License(ctx, cm)
		if err != nil {
			return err
		}
		if err := lc.ResetClock(ctx, auditCLI("", ""), *reason); err != nil {
			return err
		}
		fmt.Fprintln(out, "clock high-water mark reset to now; restart a running CECI to use it")
		return nil
	}
	return errors.New(licenseUsage)
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, sigenv.MaxEnvelopeSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > sigenv.MaxEnvelopeSize {
		return nil, fmt.Errorf("%s: a license file is at most %d bytes", path, sigenv.MaxEnvelopeSize)
	}
	return b, nil
}

// licenseVerify checks a file without a database or network.
func licenseVerify(out io.Writer, path, keysPath, cfgPath string) error {
	env, err := readLimited(path)
	if err != nil {
		return err
	}
	var trust license.Trust
	if keysPath != "" {
		trust, err = license.TrustFromFile(keysPath)
	} else {
		bundle := ""
		if cfg, _, cerr := config.Load(cfgPath); cerr == nil {
			bundle = cfg.License.TrustBundle
		}
		trust, err = license.LoadTrust(bundle)
	}
	if err != nil {
		return err
	}
	l, kids, err := trust.Verify(env)
	if err != nil {
		return fmt.Errorf("NOT VALID: %w", err)
	}
	fmt.Fprintf(out, "VALID: signed by %s (keys: %s)\n", strings.Join(kids, ", "), trust.Source)
	fmt.Fprintf(out, "license:    %s\ncustomer:   %s\nvalid:      %s to %s, grace %d days\n", l.LicenseID, l.Customer.Name,
		l.NotBefore, l.NotAfter, l.GracePeriodDays)
	fmt.Fprintf(out, "features:   %s\n", strings.Join(l.Features, ", "))
	if l.Limits.MaxAgents > 0 {
		fmt.Fprintf(out, "max agents: %d\n", l.Limits.MaxAgents)
	}
	if l.Instance != "" {
		fmt.Fprintf(out, "instance:   %s (checked when applied: must be this CECI's CA fingerprint, see `ceci ca show`)\n", l.Instance)
	}
	fmt.Fprintf(out, "state now:  %s (by this computer's clock)\n", license.Eval(l, time.Now()))
	return nil
}

func printLicense(out io.Writer, st license.Status) {
	fmt.Fprintf(out, "state:      %s\n", st.State)
	if st.LicenseID != "" {
		fmt.Fprintf(out, "license:    %s\ncustomer:   %s\n", st.LicenseID, st.Customer)
		fmt.Fprintf(out, "valid:      %s to %s, grace until %s\n", day(st.NotBefore), day(st.NotAfter), day(st.GraceEnd))
		fmt.Fprintf(out, "features:   %s\n", strings.Join(st.Features, ", "))
		if st.MaxAgents > 0 {
			fmt.Fprintf(out, "max agents: %d\n", st.MaxAgents)
		}
		fmt.Fprintf(out, "signed by:  %s\n", strings.Join(st.VendorKeyIDs, ", "))
	}
	keys := strings.Join(st.TrustedKeyIDs, ", ")
	if keys == "" {
		keys = "none"
	}
	fmt.Fprintf(out, "vendor keys (%s): %s\n", st.TrustSource, keys)
	if st.ClockSkew {
		fmt.Fprintf(out, "clock:      the system clock is behind %s; licenses are evaluated at that time\n",
			time.UnixMilli(st.HighWater).UTC().Format(time.RFC3339))
	}
	fmt.Fprintln(out, st.Text())
}

func day(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02") }
