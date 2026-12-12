package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"ceci/internal/config"
	"ceci/internal/configs"
	"ceci/internal/pki"
)

func slogErrorLog(l *slog.Logger) *log.Logger { return slog.NewLogLogger(l.Handler(), slog.LevelWarn) }

// ---- ceci ca ----

func cmdCA(args []string) error {
	fs := flag.NewFlagSet("ca", flag.ExitOnError)
	cfgPath := fs.String("config", "", "config file")
	pos := parseFlags(fs, args)
	if len(pos) != 1 || (pos[0] != "show" && pos[0] != "rotate-intermediate" && pos[0] != "rotate-codesign") {
		return errors.New("usage: ceci ca show|rotate-intermediate|rotate-codesign")
	}
	ctx := context.Background()
	a, err := openApp(ctx, *cfgPath)
	if err != nil {
		return err
	}
	defer a.Close()
	m, err := a.Certs(ctx)
	if err != nil {
		return err
	}
	if pos[0] == "rotate-intermediate" {
		in, err := m.RotateIntermediate(ctx, auditCLI("", ""))
		if err != nil {
			return err
		}
		fmt.Println("new intermediate CA:", in.Subject, "valid until", time.UnixMilli(in.NotAfter).UTC().Format(time.DateOnly))
		fmt.Println("existing certificates stay valid; restart `ceci serve` to re-issue its server certificate")
		return nil
	}
	if pos[0] == "rotate-codesign" {
		in, err := m.RotateCodesign(ctx, auditCLI("", ""))
		if err != nil {
			return err
		}
		fmt.Println("new code-signing CA:", in.Subject, "valid until", time.UnixMilli(in.NotAfter).UTC().Format(time.DateOnly))
		fmt.Println("signer certificates of the old one stay valid until they expire; publish the new /pki/codesign-ca.pem to verifiers")
		return nil
	}
	info := m.CAInfo()
	fmt.Printf("root:          %s\n               valid until %s\n", info.Root.Subject, time.UnixMilli(info.Root.NotAfter).UTC().Format(time.DateOnly))
	fmt.Printf("intermediate:  %s\n               valid until %s\n", info.Intermediate.Subject, time.UnixMilli(info.Intermediate.NotAfter).UTC().Format(time.DateOnly))
	if cs := m.CodesignInfo(); cs != nil {
		fmt.Printf("code signing:  %s\n               valid until %s\n", cs.Subject, time.UnixMilli(cs.NotAfter).UTC().Format(time.DateOnly))
	}
	fmt.Printf("fingerprint:   %s\n\n", info.Fingerprint)
	os.Stdout.Write(m.RootPEM())
	return nil
}

// ---- client helpers ----

type client struct {
	base  string
	token string
	http  *http.Client
}

// clientFlags are shared by the service-side commands.
type clientFlags struct {
	server, token, dir, certFile, keyFile, caFile *string
}

func addClientFlags(fs *flag.FlagSet) clientFlags {
	return clientFlags{
		server:   fs.String("server", os.Getenv("CECI_SERVER"), "CECI URL, e.g. https://127.0.0.1:8443 (env CECI_SERVER)"),
		token:    fs.String("token", "", "API token (env CECI_TOKEN)"),
		dir:      fs.String("dir", "", "directory with cert.pem, key.pem and ca.pem for mTLS"),
		certFile: fs.String("cert-file", os.Getenv("CECI_CERT"), "client certificate (env CECI_CERT)"),
		keyFile:  fs.String("key-file", os.Getenv("CECI_KEY"), "client key (env CECI_KEY)"),
		caFile:   fs.String("ca-file", os.Getenv("CECI_CA"), "CA to trust for the server (env CECI_CA)"),
	}
}

func (f clientFlags) client() (*client, error) {
	if *f.server == "" {
		return nil, errors.New("set --server or CECI_SERVER")
	}
	c := &client{base: strings.TrimRight(*f.server, "/"), token: *f.token}
	if c.token == "" {
		c.token = os.Getenv("CECI_TOKEN")
	}
	if *f.dir != "" {
		*f.certFile, *f.keyFile, *f.caFile = filepath.Join(*f.dir, "cert.pem"), filepath.Join(*f.dir, "key.pem"), filepath.Join(*f.dir, "ca.pem")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if *f.caFile != "" {
		b, err := os.ReadFile(*f.caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("%s has no certificates", *f.caFile)
		}
		tc.RootCAs = pool
	}
	if *f.certFile != "" {
		kp, err := tls.LoadX509KeyPair(*f.certFile, *f.keyFile)
		if err != nil {
			return nil, fmt.Errorf("client certificate: %w", err)
		}
		tc.Certificates = []tls.Certificate{kp}
	}
	if c.token == "" && len(tc.Certificates) == 0 {
		return nil, errors.New("no credentials: set CECI_TOKEN, or --dir / CECI_CERT + CECI_KEY for mTLS")
	}
	c.http = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment}}
	return c, nil
}

func (c *client) do(method, path string, body any) ([]byte, error) {
	_, out, err := c.doStatus(method, path, body)
	return out, err
}

// doStatus is do that also returns the status of a successful answer.
func (c *client) doStatus(method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return 0, nil, err
	}
	if resp.StatusCode >= 300 {
		var p struct {
			Detail string `json:"detail"`
		}
		if json.Unmarshal(out, &p) == nil && p.Detail != "" {
			return resp.StatusCode, nil, fmt.Errorf("%s %s: %s (%d)", method, path, p.Detail, resp.StatusCode)
		}
		return resp.StatusCode, nil, fmt.Errorf("%s %s: %s", method, path, resp.Status)
	}
	return resp.StatusCode, out, nil
}

func normFingerprint(s string) string {
	s = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "sha256:"))
	return strings.NewReplacer(":", "", " ", "").Replace(s)
}

// fetchPinnedCA downloads ca.pem from server and checks it against the
// fingerprint shown in the CECI UI, so the first connection is not blind trust.
func fetchPinnedCA(server, fingerprint string, insecure bool) (*x509.Certificate, []byte, error) {
	u, err := url.Parse(server)
	if err != nil || u.Host == "" {
		return nil, nil, fmt.Errorf("invalid --server %q", server)
	}
	hc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment,
		// Verification is done below, against the pinned fingerprint.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}} //nolint:gosec
	resp, err := hc.Get(strings.TrimRight(server, "/") + "/pki/ca.pem")
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return nil, nil, fmt.Errorf("GET /pki/ca.pem: %s", resp.Status)
	}
	ca, err := pki.ParseCert(string(body))
	if err != nil {
		return nil, nil, err
	}
	got := pki.Fingerprint(ca)
	switch {
	case fingerprint != "":
		if normFingerprint(fingerprint) != got {
			return nil, nil, fmt.Errorf("CA fingerprint mismatch: server sent sha256:%s, expected %s; do not continue", got, fingerprint)
		}
	case !insecure && u.Scheme == "https":
		return nil, nil, fmt.Errorf("pass --ca-fingerprint (shown next to the token in CECI); the server's CA is sha256:%s", got)
	}
	// The pinned CA must also be what the server's TLS certificate chains to.
	if u.Scheme == "https" {
		pool := x509.NewCertPool()
		pool.AddCert(ca)
		conn, err := tls.Dial("tcp", hostPort(u), &tls.Config{RootCAs: pool, ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
		if err != nil {
			return nil, nil, fmt.Errorf("server certificate is not issued by the pinned CA: %w", err)
		}
		conn.Close()
	}
	return ca, body, nil
}

func hostPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	if u.Scheme == "https" {
		return u.Host + ":443"
	}
	return u.Host + ":80"
}

type enrollResp struct {
	HostID      int64  `json:"host_id"`   // fleet tokens
	Reinstall   bool   `json:"reinstall"` // fleet tokens: the machine was enrolled before
	Name        string `json:"name"`
	Certificate string `json:"certificate"`
	Chain       string `json:"chain"`
	CA          string `json:"ca"`
	NotAfter    int64  `json:"not_after"`
	Serial      string `json:"serial"`
}

// writeTLSDir writes the key and certificate files atomically.
func writeTLSDir(dir string, keyPEM []byte, r enrollResp) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	files := []struct {
		name string
		body []byte
		mode os.FileMode
	}{
		{"key.pem", keyPEM, 0o600}, {"cert.pem", []byte(r.Certificate), 0o644}, {"chain.pem", []byte(r.Chain), 0o644},
		{"fullchain.pem", []byte(r.Certificate + r.Chain), 0o644}, {"ca.pem", []byte(r.CA), 0o644},
	}
	for _, f := range files {
		tmp := filepath.Join(dir, "."+f.name+".tmp")
		if err := os.WriteFile(tmp, f.body, f.mode); err != nil {
			return err
		}
		if err := os.Chmod(tmp, f.mode); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(dir, f.name)); err != nil {
			return err
		}
	}
	return nil
}

// ---- ceci enroll ----

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	server := fs.String("server", os.Getenv("CECI_SERVER"), "CECI URL (env CECI_SERVER)")
	token := fs.String("token", "", "enrollment token from the CECI UI")
	fp := fs.String("ca-fingerprint", "", "expected CA fingerprint (sha256:…), shown with the token")
	out := fs.String("out", "./tls", "directory for key.pem, cert.pem, chain.pem, fullchain.pem, ca.pem")
	keyType := fs.String("key-type", pki.KeyECDSAP256, "ecdsa-p256 | ecdsa-p384 | rsa-2048 | rsa-4096")
	insecure := fs.Bool("insecure-skip-fingerprint", false, "trust whatever CA the server sends (not recommended)")
	machineID := fs.String("machine-id", "", "fleet tokens: use this id instead of the system's machine id (cloned images, containers)")
	agentCfg := fs.String("agent-config", "", "fleet tokens: also write a starter agent.yaml here (kept if it exists)")
	parseFlags(fs, args)
	if *server == "" || *token == "" {
		return errors.New("usage: ceci enroll --server URL --token ceci_enr_…|ceci_flt_… --ca-fingerprint sha256:… [--out DIR]")
	}
	if _, err := os.Stat(filepath.Join(*out, "key.pem")); err == nil {
		return fmt.Errorf("%s already has a key.pem; use `ceci renew --dir %s` or choose another --out", *out, *out)
	}
	req := map[string]string{"token": *token}
	fleetTok := strings.HasPrefix(strings.TrimSpace(*token), "ceci_flt_")
	if fleetTok {
		mh, err := machineHash(*machineID)
		if err != nil {
			return err
		}
		host, err := os.Hostname()
		if err != nil || host == "" {
			return errors.New("cannot read this machine's hostname")
		}
		req["machine_hash"], req["hostname"], req["os"], req["arch"], req["agent_version"] = mh, host, runtime.GOOS, runtime.GOARCH, version
	} else if *machineID != "" || *agentCfg != "" {
		return errors.New("--machine-id and --agent-config are for fleet tokens (ceci_flt_…)")
	}
	ca, _, err := fetchPinnedCA(*server, *fp, *insecure)
	if err != nil {
		return err
	}
	key, err := pki.GenerateKey(*keyType)
	if err != nil {
		return err
	}
	csr, err := pki.NewCSR(key, "enroll")
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	c := &client{base: strings.TrimRight(*server, "/"), http: &http.Client{Timeout: 30 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}}
	req["csr"] = string(csr)
	body, err := c.do("POST", "/v1/enroll", req)
	if err != nil {
		return err
	}
	var r enrollResp
	if err := json.Unmarshal(body, &r); err != nil {
		return err
	}
	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		return err
	}
	if err := writeTLSDir(*out, keyPEM, r); err != nil {
		return err
	}
	abs, _ := filepath.Abs(*out)
	fmt.Printf("enrolled %q (serial %s), valid until %s\nfiles written to %s (the key never left this host)\n\n",
		r.Name, r.Serial, time.UnixMilli(r.NotAfter).UTC().Format("2006-01-02 15:04 UTC"), abs)
	if fleetTok {
		if r.Reinstall {
			fmt.Printf("this machine was already host %d: its previous certificate is revoked\n", r.HostID)
		} else {
			fmt.Printf("this machine is host %d\n", r.HostID)
		}
		if *agentCfg != "" {
			wrote, err := writeAgentConfig(*agentCfg, c.base, abs)
			if err != nil {
				return err
			}
			if wrote {
				fmt.Printf("agent configuration written to %s\nstart it with: ceci agent --config %s\n", *agentCfg, *agentCfg)
			} else {
				fmt.Printf("%s already exists and was kept\n", *agentCfg)
			}
		}
		return nil
	}
	fmt.Printf("test it:\n  curl --cert %[1]s/cert.pem --key %[1]s/key.pem --cacert %[1]s/ca.pem %[2]s/v1/auth/me\n\n", abs, c.base)
	fmt.Printf("renew it later (e.g. from cron):\n  ceci renew --server %s --dir %s --if-expiring 30d\n", c.base, abs)
	return nil
}

// ---- ceci renew ----

func cmdRenew(args []string) error {
	fs := flag.NewFlagSet("renew", flag.ExitOnError)
	server := fs.String("server", os.Getenv("CECI_SERVER"), "CECI URL (env CECI_SERVER)")
	dir := fs.String("dir", "./tls", "directory created by `ceci enroll`")
	ifExp := fs.String("if-expiring", "", "only renew when the certificate expires within this duration, e.g. 30d")
	parseFlags(fs, args)
	if *server == "" {
		return errors.New("set --server or CECI_SERVER")
	}
	certPEM, err := os.ReadFile(filepath.Join(*dir, "cert.pem"))
	if err != nil {
		return err
	}
	cur, err := pki.ParseCert(string(certPEM))
	if err != nil {
		return err
	}
	if *ifExp != "" {
		d, err := config.ParseDuration(*ifExp)
		if err != nil {
			return err
		}
		if time.Until(cur.NotAfter) > d {
			fmt.Printf("certificate valid until %s; nothing to do\n", cur.NotAfter.UTC().Format(time.DateOnly))
			return nil
		}
	}
	var token, certFile, keyFile, caFile string // distinct variables: client() fills them from --dir
	cf := clientFlags{server: server, token: &token, dir: dir, certFile: &certFile, keyFile: &keyFile, caFile: &caFile}
	c, err := cf.client()
	if err != nil {
		return err
	}
	c.token = "" // renew with the certificate only
	key, err := pki.GenerateKey(pki.KeyType(cur.PublicKey))
	if err != nil {
		key, _ = pki.GenerateKey(pki.KeyECDSAP256)
	}
	csr, err := pki.NewCSR(key, cur.Subject.CommonName)
	if err != nil {
		return err
	}
	body, err := c.do("POST", "/v1/pki/renew", map[string]string{"csr": string(csr)})
	if err != nil {
		return err
	}
	var r enrollResp
	if err := json.Unmarshal(body, &r); err != nil {
		return err
	}
	keyPEM, _ := pki.EncodeKey(key)
	if err := writeTLSDir(*dir, keyPEM, r); err != nil {
		return err
	}
	fmt.Printf("renewed %q (serial %s), valid until %s\n", r.Name, r.Serial, time.UnixMilli(r.NotAfter).UTC().Format("2006-01-02 15:04 UTC"))
	return nil
}

// ---- ceci run ----

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func cmdRun(args []string) error {
	// Everything after "--" is the command to run.
	var cmdArgs []string
	for i, a := range args {
		if a == "--" {
			args, cmdArgs = args[:i], args[i+1:]
			break
		}
	}
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cf := addClientFlags(fs)
	env := fs.String("env", os.Getenv("CECI_ENV"), "environment to read configs from (env CECI_ENV); empty: CECI picks it from this host's address (auto_map_cidrs)")
	proj := fs.String("project", envOr("CECI_PROJECT", "default"), "project the environment belongs to (env CECI_PROJECT)")
	var cfgNames, certNames multiFlag
	fs.Var(&cfgNames, "config", "config file to export as environment variables (repeatable)")
	fs.Var(&certNames, "cert", "certificate to write to a private temp dir (repeatable)")
	prefix := fs.String("prefix", "", "prefix for exported variable names")
	parseFlags(fs, args)
	if len(cmdArgs) == 0 {
		return errors.New("usage: ceci run [--env E] [--config NAME]... [--cert NAME]... -- COMMAND [ARGS]")
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	vars := map[string]string{}
	for _, name := range cfgNames {
		path := "/v1/projects/" + url.PathEscape(*proj) + "/envs/" + url.PathEscape(*env) + "/configs/" + url.PathEscape(name)
		if *env == "" { // CECI chooses the environment mapped to this host's address
			path = "/v1/projects/" + url.PathEscape(*proj) + "/config/" + url.PathEscape(name)
		}
		body, err := c.do("GET", path+"?format=dotenv", nil)
		if err != nil {
			return err
		}
		m, err := configs.ParseDotenv(body)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		for k, v := range m {
			vars[*prefix+k] = v
		}
	}
	var tmpDir string
	if len(certNames) > 0 {
		base := os.Getenv("XDG_RUNTIME_DIR") // tmpfs on most Linux systems
		if tmpDir, err = os.MkdirTemp(base, "ceci-run-"); err != nil {
			return err
		}
		defer os.RemoveAll(tmpDir)
		for i, name := range certNames {
			body, err := c.do("GET", "/v1/certs/"+url.PathEscape(name)+"/bundle?format=json", nil)
			if err != nil {
				return err
			}
			var b struct{ Certificate, Key, Chain, CA, Fullchain string }
			if err := json.Unmarshal(body, &b); err != nil {
				return err
			}
			dir := filepath.Join(tmpDir, name)
			if err := writeTLSDir(dir, []byte(b.Key), enrollResp{Certificate: b.Certificate, Chain: b.Chain, CA: b.CA}); err != nil {
				return err
			}
			envName := "CECI_TLS_" + strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(name)) + "_"
			set := func(suffix, file string) {
				vars[envName+suffix] = filepath.Join(dir, file)
				if i == 0 {
					vars["CECI_TLS_"+suffix] = filepath.Join(dir, file)
				}
			}
			set("CERT", "cert.pem")
			set("KEY", "key.pem")
			set("CA", "ca.pem")
			set("CHAIN", "chain.pem")
			set("FULLCHAIN", "fullchain.pem")
		}
	}
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintf(os.Stderr, "ceci run: %d variables (%s)\n", len(keys), strings.Join(keys, ", "))

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = os.Environ()
	for _, k := range keys {
		cmd.Env = append(cmd.Env, k+"="+vars[k])
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	// Forward signals so pm2/systemd stop the child cleanly; the temp dir is removed afterwards.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for s := range sigs {
			_ = cmd.Process.Signal(s)
		}
	}()
	err = cmd.Wait()
	signal.Stop(sigs)
	if tmpDir != "" {
		os.RemoveAll(tmpDir)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		os.Exit(ee.ExitCode())
	}
	return err
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// writeAgentConfig writes a starter agent.yaml for a fleet host, unless
// path exists. It reports whether it wrote one.
func writeAgentConfig(path, server, identity string) (bool, error) {
	if _, err := os.Stat(path); err == nil {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	body := fmt.Sprintf("# Written by `ceci enroll` for a fleet host (RFC-005 section 9).\n"+
		"server: %s\nidentity: %s\ncheck_every: 10m\n"+
		"# trust_stream: true   # needs read on \"trust\" for the service, e.g. a viewer binding\n",
		yamlQuote(server), yamlQuote(identity))
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return false, err
	}
	if _, err := f.WriteString(body); err != nil {
		f.Close()
		return false, err
	}
	return true, f.Close()
}

// yamlQuote writes s as a double-quoted YAML scalar (Windows paths have
// backslashes).
func yamlQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
