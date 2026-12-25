// Package pack builds a plug-and-play CECI release: one archive with a CECI/
// folder holding the binary for the target OS, its config, start scripts and
// (optionally) pm2/systemd files and pre-created data.
package pack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"ceci/internal/config"
)

// Runners: how the release keeps CECI running.
const (
	RunScript  = "script"  // start.sh / start.bat
	RunPM2     = "pm2"     // ecosystem.config.js
	RunSystemd = "systemd" // ceci.service + install-service.sh (Linux)
	// RunWinService installs a Windows service with install-service.bat.
	RunWinService = "service"
)

// App is a service connected in advance (pre-filled releases only).
type App struct {
	Name    string `yaml:"name"`
	Project string `yaml:"project"`
	Env     string `yaml:"env"`
}

// Options describe one release. They are saved as release/cecipack.yaml so a
// build can be repeated; the admin password is never saved.
type Options struct {
	OS         string   `yaml:"os"`                    // linux | windows | darwin
	Arch       string   `yaml:"arch"`                  // amd64 | arm64
	Runner     string   `yaml:"runner"`                // script | pm2 | systemd | service
	Host       string   `yaml:"host"`                  // bind address: 127.0.0.1 or 0.0.0.0
	Port       int      `yaml:"port"`                  // web UI + API
	MTLSPort   int      `yaml:"mtls_port"`             // 0 = no mTLS listener
	PublicHost string   `yaml:"public_host"`           // name or IP others use to reach it
	OtherHosts []string `yaml:"other_hosts,omitempty"` // more names and IPs people use; they go into CECI's certificate
	HTTPS      bool     `yaml:"https"`                 // serve the web UI over HTTPS (internal CA)
	Seed       bool     `yaml:"prefilled"`             // create master key, CA, admin and data now
	Admin      string   `yaml:"admin"`
	Projects   []string `yaml:"projects,omitempty"`
	Apps       []App    `yaml:"apps,omitempty"`
	// FeaturesOff are optional features (config.Features) turned off in ceci.yaml.
	FeaturesOff []string `yaml:"features_off,omitempty"`
	Out         string   `yaml:"out"`              // release/CECI.zip, or .tar.gz
	Binary      string   `yaml:"binary,omitempty"` // use this binary instead of compiling
	Version     string   `yaml:"-"`
	Password    string   `yaml:"-"` // pre-filled admin password; generated when empty
}

// Defaults are sensible for "run it on this computer".
func Defaults() Options {
	return Options{
		OS: runtime.GOOS, Arch: runtime.GOARCH, Runner: RunScript, Host: "127.0.0.1", Port: 8080, MTLSPort: 8443,
		PublicHost: "localhost", Admin: "admin",
	}
}

// ArchiveName is the usual file name of a release: a tar.gz for Linux, where
// unzip is often missing, and a zip elsewhere.
func ArchiveName(goos string) string {
	if goos == "linux" {
		return "CECI.tar.gz"
	}
	return "CECI.zip"
}

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
	hostRe = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
)

// Targets lists the supported OS/arch pairs.
var Targets = []struct{ OS, Arch, Label string }{
	{"windows", "amd64", "Windows · Intel/AMD 64-bit (most PCs)"},
	{"windows", "arm64", "Windows · ARM (Surface Pro X, Snapdragon laptops)"},
	{"linux", "amd64", "Linux · Intel/AMD 64-bit (most servers)"},
	{"linux", "arm64", "Linux · ARM 64-bit (Raspberry Pi 4/5, ARM cloud servers)"},
	{"darwin", "arm64", "macOS · Apple Silicon (M1 and newer)"},
	{"darwin", "amd64", "macOS · Intel"},
}

// Validate checks the options and fills in what can be derived.
func (o *Options) Validate() error {
	known := false
	for _, t := range Targets {
		known = known || (t.OS == o.OS && t.Arch == o.Arch)
	}
	if !known {
		return fmt.Errorf("unsupported target %s/%s (choose windows, linux or darwin with amd64 or arm64)", o.OS, o.Arch)
	}
	switch o.Runner {
	case RunScript, RunPM2:
	case RunSystemd:
		if o.OS != "linux" {
			return fmt.Errorf("systemd only exists on Linux; use the start script or pm2 for %s", o.OS)
		}
	case RunWinService:
		if o.OS != "windows" {
			return fmt.Errorf("the Windows service only exists on Windows; use systemd, pm2 or the start script for %s", o.OS)
		}
	default:
		return fmt.Errorf("unknown runner %q (script, pm2, systemd or service)", o.Runner)
	}
	if net.ParseIP(o.Host) == nil {
		return fmt.Errorf("host must be an IP address such as 127.0.0.1 or 0.0.0.0")
	}
	if o.Port < 1 || o.Port > 65535 || o.MTLSPort < 0 || o.MTLSPort > 65535 {
		return fmt.Errorf("ports must be between 1 and 65535")
	}
	if o.MTLSPort == o.Port {
		return fmt.Errorf("the web port and the mTLS port must differ")
	}
	if o.PublicHost == "" {
		o.PublicHost = "localhost"
	}
	if !hostRe.MatchString(o.PublicHost) {
		return fmt.Errorf("address %q is not a valid host name or IP", o.PublicHost)
	}
	for _, h := range o.OtherHosts {
		if !hostRe.MatchString(h) && net.ParseIP(h) == nil {
			return fmt.Errorf("address %q is not a valid host name or IP", h)
		}
	}
	for _, f := range o.FeaturesOff {
		if _, ok := config.Features[f]; !ok {
			return fmt.Errorf("there is no feature %q; use %s", f, strings.Join(FeatureNames(), ", "))
		}
	}
	if o.Out == "" {
		o.Out = filepath.Join("release", ArchiveName(o.OS))
	}
	if o.Admin == "" {
		o.Admin = "admin"
	}
	if !o.Seed && (len(o.Projects) > 0 || len(o.Apps) > 0) {
		return fmt.Errorf("projects and apps can only be created in a pre-filled release")
	}
	for _, p := range o.Projects {
		if !nameRe.MatchString(p) {
			return fmt.Errorf("project name %q: use lowercase letters, digits and dashes", p)
		}
	}
	for i, a := range o.Apps {
		if !nameRe.MatchString(a.Name) {
			return fmt.Errorf("app name %q: use lowercase letters, digits and dashes", a.Name)
		}
		if a.Project == "" {
			o.Apps[i].Project = "default"
		}
		if a.Env == "" {
			o.Apps[i].Env = "dev"
		}
	}
	return nil
}

// FeatureNames lists the optional features a release can turn off.
func FeatureNames() []string { return slices.Sorted(maps.Keys(config.Features)) }

// CertHosts are the names and addresses in CECI's own certificate.
func (o *Options) CertHosts() []string {
	hosts := []string{o.PublicHost}
	for _, h := range o.OtherHosts {
		if !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

// Exe is the binary's file name on the target.
func (o *Options) Exe() string {
	if o.OS == "windows" {
		return "ceci.exe"
	}
	return "ceci"
}

func (o *Options) Listen() string { return net.JoinHostPort(o.Host, strconv.Itoa(o.Port)) }

func (o *Options) MTLSListen() string {
	if o.MTLSPort == 0 {
		return "off"
	}
	return net.JoinHostPort(o.Host, strconv.Itoa(o.MTLSPort))
}

// URL is where people open the web UI.
func (o *Options) URL() string {
	scheme, host := "http", o.PublicHost
	if o.HTTPS {
		scheme = "https"
	}
	if o.Host == "127.0.0.1" || o.Host == "::1" {
		host = "localhost"
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(o.Port))
}

// MTLSURL is where services connect with certificates ("" when off).
func (o *Options) MTLSURL() string {
	if o.MTLSPort == 0 {
		return ""
	}
	host := o.PublicHost
	if o.Host == "127.0.0.1" || o.Host == "::1" {
		host = "localhost"
	}
	return "https://" + net.JoinHostPort(host, strconv.Itoa(o.MTLSPort))
}

// SaveAnswers writes the options (without secrets) next to the archive.
func (o *Options) SaveAnswers(path string) error {
	b, err := yaml.Marshal(o)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append([]byte("# cecipack answers: cecipack build --from "+filepath.Base(path)+"\n"), b...), 0o644)
}

// LoadAnswers reads options saved by SaveAnswers.
func LoadAnswers(path string) (Options, error) {
	o := Defaults()
	b, err := os.ReadFile(path)
	if err != nil {
		return o, err
	}
	return o, yaml.Unmarshal(b, &o)
}

// Step is one stage of a build, reported to the UI.
type Step struct {
	Name   string
	Detail string // filled after the step ran ("skipped: already built")
}

// Progress receives step updates: start (done=false) and finish (done=true).
type Progress func(step Step, done bool, err error)

// Result describes a finished release.
type Result struct {
	Archive     string
	Size        int64
	SHA256      string
	Files       []string // paths inside the archive
	SecretsFile string   // pre-filled only: admin password and app tokens, outside the archive
	Answers     string
}

// Builder holds what a build needs from the environment.
type Builder struct {
	Root string // CECI source checkout (has go.mod); "" when Binary is given
	Log  io.Writer
}

// FindRoot looks for the CECI source folder from dir upwards.
func FindRoot(dir string) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	for d := dir; ; d = filepath.Dir(d) {
		if b, err := os.ReadFile(filepath.Join(d, "go.mod")); err == nil && strings.HasPrefix(string(b), "module ceci\n") {
			return d, nil
		}
		if filepath.Dir(d) == d {
			return "", errors.New("run cecipack inside the CECI source folder (the one with go.mod), or pass --binary")
		}
	}
}

// Build creates the release archive.
func (b *Builder) Build(ctx context.Context, o Options, progress Progress) (*Result, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	if progress == nil {
		progress = func(Step, bool, error) {}
	}
	stage, err := os.MkdirTemp("", "cecipack-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	dir := filepath.Join(stage, "CECI")
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o700); err != nil {
		return nil, err
	}
	res := &Result{Archive: o.Out}

	run := func(name string, fn func() (string, error)) error {
		st := Step{Name: name}
		progress(st, false, nil)
		detail, err := fn()
		st.Detail = detail
		progress(st, true, err)
		return err
	}

	if o.Binary == "" {
		if err := run("Build the web app", b.buildWeb(ctx)); err != nil {
			return nil, err
		}
	}
	if err := run(fmt.Sprintf("Make ceci for %s/%s", o.OS, o.Arch), b.buildBinary(ctx, o, filepath.Join(dir, o.Exe()))); err != nil {
		return nil, err
	}
	if err := run("Write config and start scripts", func() (string, error) {
		n, err := writeTemplates(dir, o)
		return fmt.Sprintf("%d files", n), err
	}); err != nil {
		return nil, err
	}
	var secrets *Secrets
	if o.Seed {
		if err := run("Create keys, certificates and data", func() (string, error) {
			var err error
			secrets, err = seed(ctx, dir, &o)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("admin %q, %d projects, %d apps", o.Admin, len(secrets.Projects), len(secrets.Apps)), nil
		}); err != nil {
			return nil, err
		}
	}
	if err := run("Pack "+filepath.Base(o.Out), func() (string, error) {
		if err := writeChecksums(dir); err != nil {
			return "", err
		}
		files, err := packDir(stage, "CECI", o.Out)
		if err != nil {
			return "", err
		}
		res.Files = files
		st, err := os.Stat(o.Out)
		if err != nil {
			return "", err
		}
		res.Size = st.Size()
		sum, err := fileSHA256(o.Out)
		if err != nil {
			return "", err
		}
		res.SHA256 = sum
		if err := os.WriteFile(o.Out+".sha256", []byte(sum+"  "+filepath.Base(o.Out)+"\n"), 0o644); err != nil {
			return "", err
		}
		return fmt.Sprintf("%d files, %s", len(files), HumanSize(res.Size)), nil
	}); err != nil {
		return nil, err
	}
	if secrets != nil {
		res.SecretsFile = ArchiveStem(o.Out) + "-secrets.txt"
		if err := os.WriteFile(res.SecretsFile, []byte(secrets.Text(&o)), 0o600); err != nil {
			return nil, err
		}
	}
	res.Answers = filepath.Join(filepath.Dir(o.Out), "cecipack.yaml")
	if err := o.SaveAnswers(res.Answers); err != nil {
		return nil, err
	}
	return res, nil
}

func (b *Builder) buildWeb(ctx context.Context) func() (string, error) {
	return func() (string, error) {
		if b.Root == "" {
			return "", errors.New("no source folder")
		}
		if WebBuilt(b.Root) {
			return "already built", nil
		}
		web := filepath.Join(b.Root, "web")
		npm := "npm"
		if runtime.GOOS == "windows" {
			npm = "npm.cmd"
		}
		if _, err := exec.LookPath(npm); err != nil {
			return "", errors.New("the web app is not built, or older than its source, and Node.js (npm) is not installed: install Node 20+ from nodejs.org")
		}
		// npm writes this file last: older than the lock file means other packages.
		if !newerThan(filepath.Join(web, "node_modules", ".package-lock.json"), filepath.Join(web, "package-lock.json")) {
			if err := b.run(ctx, web, nil, npm, "ci"); err != nil {
				return "", fmt.Errorf("npm ci: %w", err)
			}
		}
		if err := b.run(ctx, web, nil, npm, "run", "build"); err != nil {
			return "", fmt.Errorf("npm run build: %w", err)
		}
		return "built", nil
	}
}

func (b *Builder) buildBinary(ctx context.Context, o Options, dst string) func() (string, error) {
	return func() (string, error) {
		if o.Binary != "" {
			if err := copyFile(o.Binary, dst, 0o755); err != nil {
				return "", err
			}
			return "copied " + filepath.Base(o.Binary), nil
		}
		if _, err := exec.LookPath("go"); err != nil {
			return "", errors.New("Go is not installed: get it from go.dev/dl, or pass --binary with a ready-made ceci")
		}
		ver := o.Version
		if ver == "" {
			ver = "dev"
		}
		env := []string{"CGO_ENABLED=0", "GOOS=" + o.OS, "GOARCH=" + o.Arch}
		err := b.run(ctx, b.Root, env, "go", "build", "-trimpath", "-ldflags", "-s -w -X main.version="+ver, "-o", dst, "./cmd/ceci")
		if err != nil {
			return "", fmt.Errorf("go build: %w", err)
		}
		st, err := os.Stat(dst)
		if err != nil {
			return "", err
		}
		return HumanSize(st.Size()), nil
	}
}

// run runs a build command. Its output goes to Log; the end of it is part of
// the error, because without it nobody can tell what went wrong.
func (b *Builder) run(ctx context.Context, dir string, env []string, name string, args ...string) error {
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = dir
	c.Env = append(os.Environ(), env...)
	var out bytes.Buffer
	var w io.Writer = &out
	if b.Log != nil {
		w = io.MultiWriter(&out, b.Log)
	}
	c.Stdout, c.Stderr = w, w
	err := c.Run()
	if err == nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) > 15 {
		lines = lines[len(lines)-15:]
	}
	return fmt.Errorf("%w\n%s", err, strings.Join(lines, "\n"))
}

// WebBuilt reports whether the built web app is there and not older than its
// source, so that a release never carries last month's pages.
func WebBuilt(root string) bool {
	index := filepath.Join(root, "internal", "webui", "dist", "index.html")
	web := filepath.Join(root, "web")
	for _, name := range []string{"index.html", "package.json", "package-lock.json", "svelte.config.js", "vite.config.ts", "tsconfig.json"} {
		if !newerThan(index, filepath.Join(web, name)) {
			return false
		}
	}
	for _, dir := range []string{"src", "public"} {
		// Folders count too: deleting a file only changes its folder.
		err := filepath.WalkDir(filepath.Join(web, dir), func(p string, _ os.DirEntry, err error) error {
			if err == nil && !newerThan(index, p) {
				err = errors.New("older")
			}
			return err
		})
		if err != nil {
			return false
		}
	}
	return true
}

// newerThan reports whether p exists and is at least as new as src.
func newerThan(p, src string) bool {
	a, err1 := os.Stat(p)
	b, err2 := os.Stat(src)
	return err1 == nil && err2 == nil && !a.ModTime().Before(b.ModTime())
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// writeChecksums writes SHA256SUMS for every file in dir (data/ excluded: it changes at runtime).
func writeChecksums(dir string) error {
	var lines []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "data/") || rel == "SHA256SUMS" {
			return nil
		}
		sum, err := fileSHA256(p)
		if err != nil {
			return err
		}
		lines = append(lines, sum+"  "+rel)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(lines, func(i, j int) bool { return lines[i][66:] < lines[j][66:] })
	return os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

// HumanSize formats bytes as "12.3 MB".
func HumanSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
