package pack

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Check is one result of `cecipack test`.
type Check struct {
	Name   string
	OK     bool
	Detail string
}

// Report receives checks as they finish.
type Report func(Check)

// TestResult summarises a test run.
type TestResult struct {
	Live    bool // the release was started (same OS/arch as this computer)
	Failed  int
	Info    *releaseInfo
	LogFile string // server output, kept when something failed
}

// Test checks a release archive. When it was made for this computer it is
// unpacked to a temporary folder, started on free ports and used like a
// person would; otherwise only its files are checked.
func Test(ctx context.Context, archive, secretsPath string, report Report) (*TestResult, error) {
	res := &TestResult{}
	check := func(name string, err error, okDetail string) bool {
		c := Check{Name: name, OK: err == nil, Detail: okDetail}
		if err != nil {
			c.Detail = err.Error()
			res.Failed++
		}
		report(c)
		return err == nil
	}

	info, err := ReadInfo(archive)
	if !check("Open the archive", err, filepath.Base(archive)) {
		return res, nil
	}
	res.Info = info
	work, err := os.MkdirTemp("", "cecipack-test-")
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(work)
		}
	}()
	if !check("Unpack it", Unpack(archive, work), "") {
		return res, nil
	}
	dir := filepath.Join(work, "CECI")
	check("Every file is intact", verifySums(dir), "SHA256SUMS matches")
	exe := "ceci"
	if info.OS == "windows" {
		exe = "ceci.exe"
	}
	check(fmt.Sprintf("ceci is a %s/%s program", info.OS, info.Arch), checkBinary(filepath.Join(dir, exe), info.OS), "")
	check("Start files are there", checkLayout(dir, info), info.Runner)

	if info.OS != runtime.GOOS || info.Arch != runtime.GOARCH {
		report(Check{Name: "Start it", OK: true, Detail: fmt.Sprintf("skipped: made for %s/%s; run `cecipack test` there to start it for real", info.OS, info.Arch)})
		return res, nil
	}
	res.Live = true

	// Run on free local ports so the test never clashes with a running CECI.
	port, err1 := freePort()
	mport, err2 := freePort()
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	if !check("Use free test ports", rewriteListen(filepath.Join(dir, "ceci.yaml"), port, mport, info.MTLSListen != "off"),
		fmt.Sprintf("%d and %d", port, mport)) {
		return res, nil
	}
	logPath := filepath.Join(work, "ceci.log")
	logf, err := os.Create(logPath)
	if err != nil {
		return nil, err
	}
	defer logf.Close()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, exe), "serve", "--config", "ceci.yaml")
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, logf, logf
	cmd.Env = os.Environ()
	if err := cmd.Start(); err != nil {
		check("Start CECI", err, "")
		return res, nil
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	stopped := false
	stop := func() error {
		if stopped {
			return nil
		}
		stopped = true
		if runtime.GOOS == "windows" {
			_ = cmd.Process.Kill()
		} else {
			_ = cmd.Process.Signal(os.Interrupt)
		}
		select {
		case <-exited:
			return nil
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			return errors.New("did not stop within 15 seconds")
		}
	}
	defer stop()
	fail := func() {
		keep = true
		res.LogFile = logPath
	}

	scheme := "http"
	if strings.HasPrefix(info.URL, "https") {
		scheme = "https"
	}
	base := fmt.Sprintf("%s://127.0.0.1:%d", scheme, port)
	c := &apiClient{base: base}
	c.hc.Jar, _ = cookiejar.New(nil)
	// The test talks to its own fresh instance; CECI's certificate is checked on the mTLS step below.
	c.hc.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	c.hc.Timeout = 10 * time.Second

	start := time.Now()
	err = waitReady(ctx, c, exited)
	if !check("Start CECI", err, fmt.Sprintf("ready in %.1fs", time.Since(start).Seconds())) {
		fail()
		return res, nil
	}
	page, err := c.raw("GET", "/")
	if err == nil && !bytes.Contains(page, []byte("<html")) {
		err = errors.New("the web app is missing from the binary (build the web app first)")
	}
	check("Web app loads", err, "")

	pw, err := adminPassword(dir, secretsPath, info.Prefilled)
	var me struct {
		CSRF string `json:"csrf"`
	}
	if err == nil {
		err = c.call("POST", "/v1/auth/login", map[string]string{"username": info.Admin, "password": pw}, &me)
	}
	if !check("Sign in as "+info.Admin, err, "") {
		fail()
		return res, nil
	}
	c.csrf = me.CSRF

	const content = "CECIPACK_CHECK=ok\n"
	path := "/v1/projects/default/envs/dev/configs/cecipack-check.env"
	err = c.call("PUT", path, map[string]string{"content": content, "message": "cecipack test"}, nil)
	if err == nil {
		var got []byte
		if got, err = c.raw("GET", path+"?format=raw"); err == nil && string(got) != content {
			err = fmt.Errorf("read back %q", got)
		}
		_ = c.call("DELETE", path, nil, nil)
	}
	check("Save and read a config", err, "")

	if info.Prefilled && secretsPath != "" {
		for _, a := range readAppSecrets(secretsPath) {
			tc := &apiClient{base: base, token: a.Token}
			tc.hc.Transport = c.hc.Transport
			appPath := fmt.Sprintf("/v1/projects/%s/envs/%s/configs", a.Project, a.Env)
			check(fmt.Sprintf("App %s signs in with its token", a.Name), tc.call("GET", appPath, nil, nil), "")
			if info.MTLSListen != "off" {
				check(fmt.Sprintf("App %s connects with its certificate (mTLS)", a.Name), mtlsGet(dir, a, mport, appPath), "")
			}
		}
	}

	doc := exec.CommandContext(ctx, filepath.Join(dir, exe), "doctor", "--config", "ceci.yaml", "--env-file", ".env")
	doc.Dir, doc.Env = dir, append(os.Environ(), "NO_COLOR=1")
	out, err := doc.CombinedOutput()
	if err == nil && !bytes.Contains(out, []byte("CECI is running at")) {
		err = errors.New("doctor did not see the running CECI")
	}
	if err != nil {
		err = fmt.Errorf("%v\n%s", err, out)
	}
	check("ceci doctor finds no problems", err, "")

	var ver struct {
		OK bool `json:"ok"`
	}
	err = c.call("GET", "/v1/audit/verify", nil, &ver)
	if err == nil && !ver.OK {
		err = errors.New("the audit log chain does not verify")
	}
	check("Audit log is intact", err, "")
	check("Stop CECI", stop(), "")
	if res.Failed > 0 {
		fail()
	}
	return res, nil
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func rewriteListen(path string, port, mport int, mtls bool) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("ceci.yaml: %w", err)
	}
	m["listen"] = "127.0.0.1:" + strconv.Itoa(port)
	m["mtls_listen"] = "off"
	if mtls {
		m["mtls_listen"] = "127.0.0.1:" + strconv.Itoa(mport)
	}
	out, err := yaml.Marshal(m)
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o644)
}

func waitReady(ctx context.Context, c *apiClient, exited <-chan error) error {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-exited:
			return fmt.Errorf("CECI exited: %v", err)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
		if _, err := c.raw("GET", "/readyz"); err == nil {
			return nil
		}
	}
	return errors.New("not ready after 30 seconds")
}

func adminPassword(dir, secretsPath string, prefilled bool) (string, error) {
	if prefilled {
		if secretsPath == "" {
			return "", errors.New("pre-filled release: pass the secrets file (--secrets CECI-secrets.txt)")
		}
		b, err := os.ReadFile(secretsPath)
		if err != nil {
			return "", err
		}
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "Password:"); ok {
				return strings.TrimSpace(v), nil
			}
		}
		return "", errors.New("no Password: line in the secrets file")
	}
	b, err := os.ReadFile(filepath.Join(dir, "data", "initial-admin-password"))
	if err != nil {
		return "", fmt.Errorf("first-start password file not created: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// readAppSecrets parses the "App ..." blocks of CECI-secrets.txt.
func readAppSecrets(path string) []AppSecret {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []AppSecret
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		var name, proj, env string
		if n, _ := fmt.Sscanf(l, "App %s (project %s environment %s", &name, &proj, &env); n == 3 {
			out = append(out, AppSecret{App: App{Name: name, Project: strings.TrimSuffix(proj, ","), Env: strings.TrimSuffix(env, ")")},
				CertDir: "certs/" + name})
			continue
		}
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "Token:"); ok && len(out) > 0 {
			out[len(out)-1].Token = strings.TrimSpace(v)
		}
	}
	return out
}

func mtlsGet(dir string, a AppSecret, port int, path string) error {
	cd := filepath.Join(dir, filepath.FromSlash(a.CertDir))
	kp, err := tls.LoadX509KeyPair(filepath.Join(cd, "cert.pem"), filepath.Join(cd, "key.pem"))
	if err != nil {
		return err
	}
	caPEM, err := os.ReadFile(filepath.Join(cd, "ca.pem"))
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{kp}, RootCAs: pool, ServerName: "localhost"}}}
	resp, err := hc.Get(fmt.Sprintf("https://127.0.0.1:%d%s", port, path))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func verifySums(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return err
	}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		sum, name, ok := strings.Cut(l, "  ")
		if !ok {
			return fmt.Errorf("bad line %q", l)
		}
		got, err := fileSHA256(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			return err
		}
		if got != sum {
			return fmt.Errorf("%s is damaged (checksum differs)", name)
		}
	}
	return nil
}

func checkBinary(path, goos string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, 4)
	if _, err := io.ReadFull(f, head); err != nil {
		return err
	}
	var ok bool
	switch goos {
	case "windows":
		ok = head[0] == 'M' && head[1] == 'Z'
	case "linux":
		ok = bytes.Equal(head, []byte("\x7fELF"))
	case "darwin":
		ok = bytes.Equal(head, []byte{0xcf, 0xfa, 0xed, 0xfe}) || bytes.Equal(head, []byte{0xfe, 0xed, 0xfa, 0xcf})
	}
	if !ok {
		return fmt.Errorf("%s is not a %s program", filepath.Base(path), goos)
	}
	if goos != "windows" && runtime.GOOS != "windows" {
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if st.Mode().Perm()&0o100 == 0 {
			return errors.New("ceci lost its 'executable' permission")
		}
	}
	return nil
}

func checkLayout(dir string, info *releaseInfo) error {
	need := []string{"ceci.yaml", ".env", "START-HERE.txt"}
	if info.OS == "windows" {
		need = append(need, "start.bat", "start.ps1", "check.bat")
	} else {
		need = append(need, "start.sh", "check.sh")
	}
	switch info.Runner {
	case RunPM2:
		need = append(need, "ecosystem.config.js")
	case RunSystemd:
		need = append(need, "ceci.service", "install-service.sh")
	case RunWinService:
		need = append(need, "install-service.bat", "remove-service.bat")
	}
	var missing []string
	for _, n := range need {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing %s", strings.Join(missing, ", "))
	}
	return nil
}
