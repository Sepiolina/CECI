package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"ceci/internal/app"
	"ceci/internal/attest"
	"ceci/internal/backup"
	"ceci/internal/certs"
	"ceci/internal/config"
	"ceci/internal/crypto"
	"ceci/internal/pki"
	"ceci/internal/sigenv"
	"ceci/internal/store"
)

// cmdDoctor checks an installation and explains each problem in plain words.
// It never creates the database or a master key.
func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	envFile := fs.String("env-file", "", "read KEY=VALUE settings from this file first, like the start scripts do")
	parseFlags(fs, args)
	d := newDoctor(os.Stdout)
	d.title()
	if *envFile != "" {
		if err := loadEnvFile(*envFile); err != nil {
			d.fail("Settings", err.Error(), "")
			return d.finish()
		}
	}
	d.run(context.Background(), *cfgPath)
	return d.finish()
}

type doctor struct {
	w                  io.Writer
	color              bool
	okSym, warnSym     string
	failSym, infoSym   string
	problems, warnings int
}

func newDoctor(w io.Writer) *doctor {
	d := &doctor{w: w, okSym: "✓", warnSym: "!", failSym: "✗", infoSym: "·"}
	if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) && os.Getenv("NO_COLOR") == "" {
		d.color = runtime.GOOS != "windows" || os.Getenv("WT_SESSION") != "" // Windows Terminal understands colors
	}
	if runtime.GOOS == "windows" && os.Getenv("WT_SESSION") == "" {
		d.okSym, d.failSym = "√", "×" // in every console font
	}
	return d
}

func (d *doctor) paint(code, s string) string {
	if !d.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (d *doctor) title() {
	fmt.Fprintln(d.w, d.paint("1;35", "CECI doctor")+"  checks this CECI and says what to fix")
	fmt.Fprintln(d.w)
}

func (d *doctor) line(sym, code, name, detail, hint string) {
	pad := 16 - utf8.RuneCountInString(name)
	fmt.Fprintf(d.w, "  %s %s%s %s\n", d.paint(code, sym), name, strings.Repeat(" ", max(pad, 1)), detail)
	if hint != "" {
		fmt.Fprintf(d.w, "      %s %s\n", d.paint(code, "→"), hint)
	}
}

func (d *doctor) ok(name, detail string)   { d.line(d.okSym, "32", name, detail, "") }
func (d *doctor) info(name, detail string) { d.line(d.infoSym, "90", name, detail, "") }
func (d *doctor) warn(name, detail, hint string) {
	d.warnings++
	d.line(d.warnSym, "33", name, detail, hint)
}
func (d *doctor) fail(name, detail, hint string) {
	d.problems++
	d.line(d.failSym, "31", name, detail, hint)
}

func (d *doctor) finish() error {
	fmt.Fprintln(d.w)
	switch {
	case d.problems > 0:
		fmt.Fprintln(d.w, d.paint("1;31", fmt.Sprintf("%s to fix", plural(d.problems, "problem")))+
			fmt.Sprintf(", %s. Fix the lines marked %s, then run this again.", plural(d.warnings, "warning"), d.failSym))
		return exitCode(1)
	case d.warnings > 0:
		fmt.Fprintln(d.w, d.paint("1;33", "Works, with "+plural(d.warnings, "warning"))+": see the lines marked !")
	default:
		fmt.Fprintln(d.w, d.paint("1;32", "All good!"))
	}
	return nil
}

// exitCode ends the program with this code and no extra message.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func (d *doctor) run(ctx context.Context, cfgPath string) {
	cfg, used, err := config.Load(cfgPath)
	if err != nil {
		d.fail("Settings", err.Error(), "fix ceci.yaml (or the CECI_* variables in .env), or start again from a fresh release")
		return
	}
	if used == "" {
		d.warn("Settings", "no ceci.yaml found, using built-in defaults", "run this in the CECI folder, or pass --config path/to/ceci.yaml")
	} else {
		d.ok("Settings", used)
	}

	// Data folder.
	dataDir, _ := filepath.Abs(cfg.DataDir)
	haveDB := fileExists(cfg.DBPath())
	if st, err := os.Stat(dataDir); err != nil {
		d.info("Data folder", dataDir+" (created on first start)")
	} else if !st.IsDir() {
		d.fail("Data folder", dataDir+" is a file, not a folder", "move that file away or change data_dir in ceci.yaml")
		return
	} else if f, err := os.CreateTemp(dataDir, ".doctor-*"); err != nil {
		d.fail("Data folder", dataDir+" is read-only for this user", "run CECI as the user that owns this folder, or give it write access")
	} else {
		f.Close()
		os.Remove(f.Name())
		d.ok("Data folder", dataDir)
	}

	// Master key.
	keyOK := d.checkKey(cfg, haveDB)

	// Database and everything inside it.
	if !haveDB {
		d.info("Database", "not created yet (first start creates it)")
	} else if owner := foreignOwner(cfg.DBPath()); owner != "" {
		d.warn("Database", "not opened: it belongs to the user "+owner+", but this check runs as root",
			"run it as that user: sudo -u "+owner+" ./ceci doctor --config ceci.yaml")
	} else if keyOK {
		d.checkDatabase(ctx, cfg)
	}

	// Ports.
	scheme := "http"
	if cfg.TLS.Enabled() {
		scheme = "https"
	}
	running := d.checkPort("Web address", scheme, cfg.Listen, false)
	if cfg.MTLSListen != "" && cfg.MTLSListen != "off" && cfg.MTLSListen != cfg.Listen {
		d.checkPort("App port (mTLS)", "https", cfg.MTLSListen, running)
	}
	if cfg.ACME.HTTPListen != "" {
		d.checkPort("ACME http-01", "http", cfg.ACME.HTTPListen, running)
	}
	if scheme == "http" && !loopback(cfg.Listen) && !strings.HasPrefix(cfg.PublicURL, "https://") {
		d.warn("HTTPS", "off, but CECI listens on the network ("+cfg.Listen+"): passwords would travel unencrypted",
			"set tls.internal: true in ceci.yaml, or put CECI behind an HTTPS proxy and set public_url")
	} else if scheme == "https" {
		d.ok("HTTPS", "on")
	}
	d.checkPostQuantum(cfg, scheme == "https" || cfg.MTLSListen != "")
	serviceDoctor(d)
}

func (d *doctor) checkKey(cfg *config.Config, haveDB bool) bool {
	spec := cfg.MasterKey
	switch crypto.KeySource(spec) {
	case "file":
		return d.checkFileKey(spec, haveDB)
	case "cred":
		return d.checkCredKey(spec)
	case "dpapi":
		return d.checkDPAPIKey(spec)
	}
	if _, err := crypto.LoadKEK(spec); err != nil {
		d.fail("Master key", err.Error(), "set the variable named in master_key before starting CECI")
		return false
	}
	d.ok("Master key", "from "+spec)
	return true
}

func (d *doctor) checkFileKey(spec string, haveDB bool) bool {
	p := strings.TrimPrefix(spec, "file:")
	st, err := os.Stat(p)
	if err != nil {
		if haveDB {
			d.fail("Master key", p+" is missing", "put master.key back from your backup: without it the data cannot be read")
		} else {
			d.info("Master key", "not created yet (first start creates "+p+")")
		}
		return false
	}
	if _, err := crypto.LoadKEK(spec); err != nil {
		d.fail("Master key", err.Error(), "this file is damaged: put master.key back from your backup")
		return false
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		d.warn("Master key", fmt.Sprintf("%s can be read by other users (%v)", p, st.Mode().Perm()), "chmod 600 "+p)
		return true
	}
	if to := sealingAvailable(); to != "" && haveDB {
		d.warn("Master key", p+" is a plain file: a copy of this disk opens every secret",
			"seal it to this machine: ceci kek split first (offline copy), then ceci kek seal --to "+to+" --out "+sealedName(p, to))
		return true
	}
	if old, _ := filepath.Glob(p + ".old-*"); len(old) > 0 {
		d.warn("Master key", "an old master key is still here: "+strings.Join(old, ", "),
			"move it off this machine (backups made before the change need it), or delete it together with those backups")
		return true
	}
	d.ok("Master key", p)
	return true
}

func (d *doctor) checkCredKey(spec string) bool {
	name := strings.TrimPrefix(spec, "cred:")
	if os.Getenv("CREDENTIALS_DIRECTORY") == "" {
		// Normal from a shell: systemd hands the credential to the service only.
		d.warn("Master key", "sealed systemd credential "+name+": only the CECI service can open it, so the database was not checked",
			"run the check inside the unit: sudo systemd-run -P --wait -p LoadCredentialEncrypted="+name+":/etc/ceci/master.cred -p User=ceci ceci doctor --config /etc/ceci/ceci.yaml")
		return false
	}
	if _, err := crypto.LoadKEK(spec); err != nil {
		d.fail("Master key", err.Error(), "check LoadCredentialEncrypted= in the unit (systemctl cat ceci); if the TPM was reset, restore the key with ceci kek combine and seal it again")
		return false
	}
	d.ok("Master key", "sealed systemd credential "+name)
	return true
}

func (d *doctor) checkDPAPIKey(spec string) bool {
	p := strings.TrimPrefix(spec, "dpapi:")
	b, err := os.ReadFile(p)
	if err != nil {
		d.fail("Master key", err.Error(), "put the sealed key back, or restore the key with ceci kek combine and seal it again")
		return false
	}
	scope, err := crypto.DPAPIScope(b)
	if err != nil {
		d.fail("Master key", p+": "+err.Error(), "this file is not a sealed CECI key: restore it, or seal again with ceci kek seal --to dpapi")
		return false
	}
	if _, err := crypto.LoadKEK(spec); err != nil {
		if scope == crypto.DPAPIService {
			d.warn("Master key", p+" is sealed to the service account and does not open for this user",
				"run ceci doctor as the account the CECI service runs as; if it fails there too, restore with ceci kek combine and seal again")
			return false
		}
		d.fail("Master key", err.Error(), "the key was sealed on another machine: restore it with ceci kek combine, then ceci kek seal --to dpapi")
		return false
	}
	d.ok("Master key", "sealed with DPAPI ("+scope+" scope): "+p)
	return true
}

// sealingAvailable names the kek seal target this host supports, or "".
func sealingAvailable() string {
	if crypto.DPAPIAvailable {
		return "dpapi"
	}
	if runtime.GOOS != "linux" || !fileExists("/dev/tpmrm0") {
		return ""
	}
	if _, err := exec.LookPath("systemd-creds"); err != nil {
		return ""
	}
	return "systemd-creds"
}

func sealedName(plain, to string) string {
	ext := ".cred"
	if to == "dpapi" {
		ext = ".dpapi"
	}
	return strings.TrimSuffix(plain, filepath.Ext(plain)) + ext
}

func (d *doctor) checkDatabase(ctx context.Context, cfg *config.Config) {
	a, err := app.Open(ctx, cfg, app.NewLogger("error"))
	if err != nil {
		hint := ""
		var newer *store.NewerSchemaError
		switch {
		case strings.Contains(err.Error(), "was interrupted"):
			hint = "stop CECI and run ceci kek rotate again"
		case strings.Contains(err.Error(), "does not match"):
			hint = "this master.key belongs to another database: use the key that was saved with this data folder"
		case errors.As(err, &newer):
			hint = "install the newer CECI again; going back a version needs a backup made by this version (ceci restore)"
		}
		d.fail("Database", err.Error(), hint)
		return
	}
	defer a.Close()
	var check string
	var version int
	_ = a.Store.R.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version)
	if err := a.Store.R.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&check); err != nil || check != "ok" {
		d.fail("Database", fmt.Sprintf("damaged (%v%s)", err, check), "stop CECI and restore the newest backup (ceci backup makes one)")
		return
	}
	size := ""
	if st, err := os.Stat(cfg.DBPath()); err == nil {
		size = fmt.Sprintf(", %.1f MB", float64(st.Size())/(1<<20))
	}
	d.ok("Database", fmt.Sprintf("%s (schema %d%s)", cfg.DBPath(), version, size))

	d.checkBackups(ctx, cfg, a)

	var plain int
	_ = a.Store.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM collections WHERE encrypted = 0").Scan(&plain)
	if plain > 0 {
		d.warn("Encryption", fmt.Sprintf("%s store values unencrypted in the database", plural(plain, "collection")),
			"move their keys to an encrypted collection (the default), then delete the old one")
	} else {
		d.ok("Encryption", "every stored value and private key is AES-256-GCM encrypted")
	}

	d.checkLicense(ctx, a)
	d.checkTokens(ctx, cfg, a)

	if res, err := a.Audit.Verify(ctx); err != nil {
		d.fail("Audit log", err.Error(), "")
	} else if !res.OK {
		d.fail("Audit log", "the history was changed outside CECI", "run `ceci audit verify` for details; restore a backup if this was not expected")
	} else {
		var rows int64
		for _, c := range res.Chains {
			rows += c.Rows
		}
		d.ok("Audit log", fmt.Sprintf("%d events, nothing changed", rows))
	}

	var users, owners int
	_ = a.Store.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM principals WHERE kind = 'user' AND disabled = 0").Scan(&users)
	_ = a.Store.R.QueryRowContext(ctx, `SELECT COUNT(DISTINCT p.id) FROM principals p JOIN role_bindings b ON b.principal_id = p.id
		WHERE p.kind = 'user' AND p.disabled = 0 AND b.role = 'owner'`).Scan(&owners)
	switch {
	case users == 0:
		d.info("Sign-in", "no users yet (first start creates admin)")
	case owners == 0:
		d.warn("Sign-in", plural(users, "user")+", but no active owner", "ceci admin reset-password NAME helps if the owner lost the password")
	default:
		d.ok("Sign-in", plural(users, "user")+", "+plural(owners, "owner"))
	}
	if pw := filepath.Join(cfg.DataDir, "initial-admin-password"); fileExists(pw) {
		d.warn("First password", pw+" still exists", "sign in, change the password, then delete this file")
	}

	cm, err := a.Certs(ctx)
	if err != nil {
		d.fail("Certificates", err.Error(), "")
		return
	}
	ca := cm.CAInfo()
	soonest := min(ca.Root.NotAfter, ca.Intermediate.NotAfter)
	switch days := time.Until(time.UnixMilli(soonest)).Hours() / 24; {
	case days < 0:
		d.fail("Own CA", "CECI's certificate authority has expired", "rotate it: ceci ca rotate-intermediate")
	case days < 90:
		d.warn("Own CA", fmt.Sprintf("CECI's certificate authority expires in %.0f days", days), "rotate it: ceci ca rotate-intermediate")
	default:
		d.ok("Own CA", "CECI's certificate authority, valid until "+time.UnixMilli(soonest).Format("2006-01-02"))
	}
	var signing int
	_ = a.Store.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM projects WHERE json_extract(signing_policy, '$.enabled') = 1`).Scan(&signing)
	switch cs := cm.CodesignInfo(); {
	case cs == nil && signing == 0:
		d.info("Code signing", "not used (no project has signing enabled)")
	case cs == nil:
		d.info("Code signing", plural(signing, "project")+" can sign; the code-signing CA is created with the first signer certificate")
	case time.Until(time.UnixMilli(cs.NotAfter)) < 90*24*time.Hour:
		d.warn("Code signing", "the code-signing CA expires "+time.UnixMilli(cs.NotAfter).Format("2006-01-02"), "rotate it: ceci ca rotate-codesign")
	default:
		d.ok("Code signing", fmt.Sprintf("%s can sign; CA at /pki/codesign-ca.pem, valid until %s", plural(signing, "project"),
			time.UnixMilli(cs.NotAfter).Format("2006-01-02")))
	}
	d.checkReleaseKeys(ctx, cfg, a)
	list, err := cm.List(ctx, certs.ListFilter{})
	if err != nil {
		d.fail("Certificates", err.Error(), "")
		return
	}
	var expired, soon []string
	for _, c := range list {
		switch c.Status {
		case "expired":
			expired = append(expired, c.Name)
		case "critical", "warning":
			soon = append(soon, c.Name)
		}
	}
	switch {
	case len(expired) > 0:
		d.warn("Certificates", fmt.Sprintf("%d expired: %s", len(expired), short(expired)), "renew or delete them on the Certificates page")
	case len(soon) > 0:
		d.warn("Certificates", fmt.Sprintf("%d expire soon: %s", len(soon), short(soon)), "renew them on the Certificates page")
	default:
		d.ok("Certificates", fmt.Sprintf("%d tracked, none expiring soon", len(list)))
	}
	d.checkACME(ctx, cm)
}

// checkACME reports ACME accounts, solvers and automatic renewals (RFC-007).
func (d *doctor) checkACME(ctx context.Context, cm *certs.Manager) {
	h, err := cm.CheckACME(ctx)
	if err == nil && h.OwnHTTPS != "" {
		const fix = "until then CECI serves its internal certificate; see docs/guides/acme.md"
		if h.OwnHTTPSOK {
			d.ok("HTTPS certificate", h.OwnHTTPS)
		} else {
			d.warn("HTTPS certificate", "tls.acme: "+h.OwnHTTPS, fix)
		}
	}
	switch {
	case err != nil:
		d.fail("ACME", err.Error(), "")
		return
	case h.Accounts == 0:
		return // not used
	case len(h.Unreachable) > 0:
		d.warn("ACME", "directory not reachable: "+strings.Join(h.Unreachable, "; "),
			"check the network or proxy to the CA; renewals fail until it answers")
	default:
		d.ok("ACME", plural(h.Accounts, "account")+", directory reachable")
	}
	for _, p := range h.SolverIssue {
		d.fail("ACME solver", p, "fix the solver in Settings, or PUT /v1/acme/solvers/NAME")
	}
	if len(h.Failing) > 0 {
		d.warn("ACME renewals", short(h.Failing), "see GET /v1/certs/NAME/acme for the CA's answer, then test the solver: POST /v1/acme/solvers/NAME/test")
	}
	if len(h.Manual) > 0 {
		d.info("ACME renewals", "auto-renew is off for "+short(h.Manual))
	}
	if len(h.HostLate) > 0 {
		d.warn("ACME renewals", "due for more than a day, waiting for their host: "+short(h.HostLate),
			"check that `ceci agent` runs on the host and has the certificate with acme: true")
	}
}

// checkReleaseKeys: which algorithms sign release attestations. A key set
// from before ML-DSA-65 stays in use until an owner rotates it.
func (d *doctor) checkReleaseKeys(ctx context.Context, cfg *config.Config, a *app.App) {
	keys, err := attest.New(a.Store, a.Keyring, a.Audit).List(ctx)
	if err != nil {
		d.fail("Release keys", err.Error(), "")
		return
	}
	var algs []string
	for _, k := range keys {
		if k.State == attest.StateActive {
			algs = append(algs, k.Alg)
		}
	}
	slices.Sort(algs)
	switch {
	case len(algs) == 0: // made with the first attestation
	case slices.Contains(algs, sigenv.AlgMLDSA65):
		d.ok("Release keys", strings.Join(algs, " and ")+", published at /pki/release-keys.json")
	case cfg.PKI.ReleaseKeys == "ed25519":
		d.info("Release keys", "Ed25519 only, as pki.release_keys says (not post-quantum)")
	default:
		d.info("Release keys", "Ed25519 only, from before ML-DSA-65. Once your verifiers can check ML-DSA-65, an owner rotates them: "+
			"POST /v1/pki/release-keys/rotate; then give verifiers the new /pki/release-keys.json")
	}
}

// checkTokens: POST /v1/auth/token needs public_url as the token issuer
// (RFC-005 section 6.4), and the build may still carry the placeholder
// enterprise number for CECI's certificate OIDs (decision C9).
func (d *doctor) checkTokens(ctx context.Context, cfg *config.Config, a *app.App) {
	var audiences int
	_ = a.Store.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM token_audiences").Scan(&audiences)
	switch {
	case cfg.PublicURL == "" && audiences > 0:
		d.warn("Service tokens", plural(audiences, "audience")+" set up, but public_url is empty: minting is refused (503)",
			"set public_url in ceci.yaml to the address services use, e.g. https://ceci.example.com")
	case cfg.PublicURL == "":
		d.info("Service tokens", "off until public_url is set in ceci.yaml (it is the token issuer)")
	default:
		d.ok("Service tokens", "issuer "+cfg.PublicURL+", keys at "+strings.TrimRight(cfg.PublicURL, "/")+"/.well-known/jwks.json")
	}
	if pki.PENIsPlaceholder() {
		d.info("Certificate OIDs", fmt.Sprintf("pre-release build: placeholder enterprise number %d (RFC 5612)", pki.PEN))
	}
}

func short(names []string) string {
	if len(names) > 3 {
		return strings.Join(names[:3], ", ") + ", …"
	}
	return strings.Join(names, ", ")
}

// checkPort reports whether addr is free, used by CECI, or used by another program.
func (d *doctor) checkPort(name, scheme, addr string, ceciRunning bool) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		d.fail(name, fmt.Sprintf("%q is not host:port", addr), "use something like 127.0.0.1:8080")
		return false
	}
	ln, err := net.Listen("tcp", addr)
	if err == nil {
		ln.Close()
		d.ok(name, fmt.Sprintf("port %s is free (CECI is not running)", port))
		return false
	}
	if !addrInUse(err) {
		d.fail(name, listenError(addr, err).Error(), "")
		return false
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	url := scheme + "://" + net.JoinHostPort(host, port)
	if ceciRunning || isCECI(url) {
		d.ok(name, "CECI is running at "+url)
		return true
	}
	d.fail(name, "port "+port+" is used by another program",
		"stop that program, or pick another port in ceci.yaml (listen / mtls_listen) or .env (CECI_LISTEN)")
	return false
}

func isCECI(url string) bool {
	hc := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		// Only asks "who is there?" on this computer; nothing secret is sent.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := hc.Get(url + "/readyz")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return resp.Header.Get("X-Request-ID") != "" && strings.Contains(string(b), "status")
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// checkPostQuantum reports the post-quantum posture: 256-bit symmetric keys at
// rest, and hybrid ML-KEM key exchange on CECI's HTTPS listeners.
func (d *doctor) checkPostQuantum(cfg *config.Config, https bool) {
	switch {
	case !https:
		d.info("Post-quantum", "data at rest uses AES-256; turn on HTTPS to also protect traffic")
	case cfg.TLS.PostQuantum == "require":
		d.ok("Post-quantum", "AES-256 at rest; HTTPS accepts only TLS 1.3 with hybrid ML-KEM key exchange")
	default:
		d.ok("Post-quantum", "AES-256 at rest; HTTPS offers hybrid ML-KEM key exchange first (classical clients still allowed)")
	}
}

// checkBackups reports the backup schedule and how the last backup went.
func (d *doctor) checkBackups(ctx context.Context, cfg *config.Config, a *app.App) {
	bm, err := backup.New(a.Store, cfg.Backup, a.Audit, app.NewLogger("error"))
	if err != nil {
		d.fail("Backups", err.Error(), "fix backup.schedule in ceci.yaml, e.g. \"0 3 * * *\" for 03:00 every day")
		return
	}
	st := bm.Status(ctx)
	files, _ := bm.List()
	copies := plural(len(files), "copy")
	if len(files) != 1 {
		copies = fmt.Sprintf("%d copies", len(files))
	}
	switch {
	case st.Schedule == "":
		d.warn("Backups", "not scheduled ("+copies+" in "+st.Dir+")", "set backup.schedule in ceci.yaml, or run `ceci backup` regularly")
	case st.LastAt != 0 && !st.LastOK:
		d.warn("Backups", "the last backup failed: "+st.LastError, "check that "+st.Dir+" exists and is writable, then run `ceci backup`")
	case st.Stale:
		d.warn("Backups", "no backup for longer than the schedule ("+st.Schedule+") allows", "is CECI running? run `ceci backup` now")
	case st.LastAt == 0:
		d.info("Backups", "scheduled ("+st.Schedule+"), first one at "+time.UnixMilli(st.NextAt).Format("2006-01-02 15:04"))
	default:
		d.ok("Backups", fmt.Sprintf("last %s ago, %s in %s, next %s", time.Since(time.UnixMilli(st.LastAt)).Round(time.Minute),
			copies, st.Dir, time.UnixMilli(st.NextAt).Format("2006-01-02 15:04")))
	}
}

// checkLicense reports the vendor keys and the license state. No license is
// fine: everything except licensed M5 features works without one.
func (d *doctor) checkLicense(ctx context.Context, a *app.App) {
	var ca int
	_ = a.Store.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM certificates WHERE source = 'ca'").Scan(&ca)
	if ca == 0 { // a.Certs would create the CA; the doctor only looks
		d.info("License", "checked after the first start")
		return
	}
	cm, err := a.Certs(ctx)
	if err != nil {
		d.warn("License", "cannot check: "+err.Error(), "")
		return
	}
	lc, err := a.License(ctx, cm)
	if err != nil {
		d.fail("License", err.Error(), "fix license.trust_bundle in ceci.yaml, or remove it")
		return
	}
	st := lc.Status()
	keys := "no vendor keys"
	if len(st.TrustedKeyIDs) > 0 {
		keys = "vendor keys (" + st.TrustSource + "): " + strings.Join(st.TrustedKeyIDs, ", ")
	}
	switch {
	case st.ClockSkew:
		d.warn("License", string(st.State)+"; the system clock is behind the latest time CECI has seen",
			"fix the clock; if it was wrongly set into the future before, run `ceci license reset-clock --reason ...`")
	case st.State == "unlicensed" && st.Reason != "":
		d.warn("License", st.Reason, "upload a license this build accepts (Settings → License)")
	case st.State == "grace" || st.State == "expired" || (st.State == "active" && st.DaysLeft < 30):
		d.warn("License", st.Text(), "")
	case st.State == "unlicensed":
		d.info("License", "none ("+keys+"); licensed M5 features are off, everything else works")
	default:
		d.ok("License", st.Text()+" "+keys)
	}
}
