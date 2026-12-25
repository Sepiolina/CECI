package pack

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"ceci/internal/config"
)

func TestValidate(t *testing.T) {
	o := Defaults()
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []func(*Options){
		func(o *Options) { o.OS = "plan9" },
		func(o *Options) { o.OS, o.Runner = "windows", RunSystemd },
		func(o *Options) { o.OS, o.Runner = "linux", RunWinService },
		func(o *Options) { o.Host = "my-pc" },
		func(o *Options) { o.MTLSPort = o.Port },
		func(o *Options) { o.Projects = []string{"shop"} }, // not pre-filled
		func(o *Options) { o.FeaturesOff = []string{"flet"} },
		func(o *Options) { o.OtherHosts = []string{`x"]`} },
		func(o *Options) { o.Seed, o.Projects = true, []string{"Bad Name"} },
	}
	for i, f := range bad {
		o := Defaults()
		f(&o)
		if err := o.Validate(); err == nil {
			t.Errorf("case %d: expected an error", i)
		}
	}
}

func TestRender(t *testing.T) {
	win := Defaults()
	win.OS, win.Arch, win.Runner, win.Host, win.PublicHost = "windows", "amd64", RunPM2, "0.0.0.0", "192.168.1.20"
	if err := win.Validate(); err != nil {
		t.Fatal(err)
	}
	f, err := Render(&win)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ceci.yaml", ".env", "START-HERE.txt", "start.bat", "start.ps1", "ecosystem.config.js"} {
		if _, ok := f[name]; !ok {
			t.Fatalf("windows/pm2 release lacks %s", name)
		}
	}
	if _, ok := f["start.sh"]; ok {
		t.Fatal("windows release should not have start.sh")
	}
	if !strings.Contains(string(f["start.bat"]), "\r\n") || strings.Contains(strings.ReplaceAll(string(f["start.bat"]), "\r\n", ""), "\n") {
		t.Fatal("start.bat must use CRLF line endings only")
	}
	y := string(f["ceci.yaml"])
	for _, want := range []string{"listen: 0.0.0.0:8080", "mtls_listen: 0.0.0.0:8443", "public_url: http://192.168.1.20:8080", `hosts: ["192.168.1.20"]`} {
		if !strings.Contains(y, want) {
			t.Errorf("ceci.yaml lacks %q:\n%s", want, y)
		}
	}
	if !strings.Contains(string(f["ecosystem.config.js"]), "'ceci.exe'") {
		t.Error("pm2 file should start ceci.exe")
	}
	if !strings.Contains(string(f["START-HERE.txt"]), "allow these ports in the firewall") {
		t.Error("network release should mention the firewall")
	}

	lin := Defaults()
	lin.OS, lin.Arch, lin.Runner, lin.Port, lin.HTTPS = "linux", "arm64", RunSystemd, 443, true
	if err := lin.Validate(); err != nil {
		t.Fatal(err)
	}
	f, err = Render(&lin)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(f["ceci.service"]), "CAP_NET_BIND_SERVICE") {
		t.Error("port 443 needs CAP_NET_BIND_SERVICE in the unit")
	}
	if !strings.Contains(string(f["ceci.yaml"]), "internal: true") || !strings.HasPrefix(lin.URL(), "https://localhost:443") {
		t.Errorf("https release: %s", lin.URL())
	}
	if strings.Contains(string(f["start.sh"]), "\r") {
		t.Error("start.sh must use LF line endings")
	}
	if !strings.Contains(string(f["check.sh"]), "runuser -u ceci") {
		t.Error("systemd check.sh should check as the ceci user")
	}

	svc := Defaults()
	svc.OS, svc.Arch, svc.Runner = "windows", "arm64", RunWinService
	if err := svc.Validate(); err != nil {
		t.Fatal(err)
	}
	f, err = Render(&svc)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"install-service.bat", "remove-service.bat", "check.bat", "start.bat"} {
		b, ok := f[name]
		if !ok {
			t.Fatalf("Windows service release lacks %s", name)
		}
		if strings.Count(string(b), "\n") != strings.Count(string(b), "\r\n") {
			t.Errorf("%s must use CRLF line endings", name)
		}
	}
	if inst := string(f["install-service.bat"]); !strings.Contains(inst, "service install --config") || !strings.Contains(inst, "initial-admin-password") {
		t.Errorf("install-service.bat:\n%s", inst)
	}
	if !strings.Contains(string(f["START-HERE.txt"]), "install-service.bat") {
		t.Error("START-HERE should explain install-service.bat")
	}
	if _, ok := f["check.sh"]; ok {
		t.Error("Windows release should not have check.sh")
	}
}

// TestArchiveModes: permissions in the archive do not depend on the computer that
// builds it (a private temp folder, or Windows without an executable bit).
func TestArchiveModes(t *testing.T) {
	base := t.TempDir()
	want := map[string]os.FileMode{
		"CECI/":                   os.ModeDir | 0o755,
		"CECI/ceci":               0o755,
		"CECI/install-service.sh": 0o755,
		"CECI/ceci.yaml":          0o644,
		"CECI/.env":               0o600,
		"CECI/data/":              os.ModeDir | 0o700,
		"CECI/data/master.key":    0o600,
		"CECI/certs/":             os.ModeDir | 0o755,
		"CECI/certs/ca.pem":       0o644,
		"CECI/certs/shop/":        os.ModeDir | 0o755,
		"CECI/certs/shop/key.pem": 0o600,
	}
	for name := range want {
		p := filepath.Join(base, filepath.FromSlash(name))
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tgz := filepath.Join(t.TempDir(), "CECI.tar.gz")
	if _, err := packDir(base, "CECI", tgz); err != nil {
		t.Fatal(err)
	}
	seen := 0
	if err := readArchive(tgz, func(name string, mode os.FileMode, r io.Reader) error {
		seen++
		if mode != want[name] {
			t.Errorf("tar.gz: %s: mode %v, want %v", name, mode, want[name])
		}
		if b, _ := io.ReadAll(r); !mode.IsDir() && string(b) != "x" {
			t.Errorf("tar.gz: %s holds %q", name, b)
		}
		return nil
	}); err != nil || seen != len(want) {
		t.Errorf("tar.gz: %d entries, want %d (%v)", seen, len(want), err)
	}

	out := filepath.Join(t.TempDir(), "CECI.zip")
	if _, err := packDir(base, "CECI", out); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(out)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	if len(zr.File) != len(want) {
		t.Errorf("%d entries, want %d", len(zr.File), len(want))
	}
	for _, f := range zr.File {
		if f.Mode() != want[f.Name] {
			t.Errorf("%s: mode %v, want %v", f.Name, f.Mode(), want[f.Name])
		}
	}
}

// TestChoices: features and extra names end up in a ceci.yaml that CECI accepts.
func TestChoices(t *testing.T) {
	o := Defaults()
	o.PublicHost, o.OtherHosts, o.FeaturesOff = "ceci.internal", []string{"192.168.1.20", "ceci.internal"}, []string{"acme", "fleet"}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	f, err := Render(&o)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ceci.yaml")
	if err := os.WriteFile(path, f["ceci.yaml"], 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.Load(path)
	if err != nil {
		t.Fatalf("%v\n%s", err, f["ceci.yaml"])
	}
	if !slices.Equal(cfg.TLS.Hosts, []string{"ceci.internal", "192.168.1.20"}) {
		t.Errorf("hosts: %v", cfg.TLS.Hosts)
	}
	if len(cfg.Features) != 2 || cfg.Features["acme"] || cfg.Features["fleet"] {
		t.Errorf("features: %v", cfg.Features)
	}
}

// TestUnpackRefuses: a release cannot write outside its folder or plant links.
func TestUnpackRefuses(t *testing.T) {
	for _, h := range []tar.Header{
		{Name: "../evil", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "CECI/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0o777},
	} {
		p := filepath.Join(t.TempDir(), "x.tar.gz")
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		if err := errors.Join(tw.WriteHeader(&h), tw.Close(), gz.Close(), f.Close()); err != nil {
			t.Fatal(err)
		}
		if err := Unpack(p, t.TempDir()); !errors.Is(err, os.ErrPermission) {
			t.Errorf("%s: %v", h.Name, err)
		}
	}
}

// TestWebBuilt: a web app older than its source is built again.
func TestWebBuilt(t *testing.T) {
	root := t.TempDir()
	old, now := time.Now().Add(-time.Hour), time.Now()
	put := func(name string, at time.Time) {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, nil, 0o644), os.Chtimes(p, at, at)); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"index.html", "package.json", "package-lock.json", "svelte.config.js", "vite.config.ts", "tsconfig.json", "src/lib/a.ts", "public/x"} {
		put("web/"+n, old)
	}
	for _, d := range []string{"src", "src/lib", "public"} {
		if err := os.Chtimes(filepath.Join(root, "web", filepath.FromSlash(d)), old, old); err != nil {
			t.Fatal(err)
		}
	}
	if WebBuilt(root) {
		t.Error("nothing is built yet")
	}
	put("internal/webui/dist/index.html", now)
	if !WebBuilt(root) {
		t.Error("the build is newer than its source")
	}
	put("web/src/lib/a.ts", now.Add(time.Minute))
	if WebBuilt(root) {
		t.Error("a source file changed after the build")
	}
}

// TestBuildAndTest compiles ceci for this computer, builds a pre-filled
// release with a project and an app, and runs the live self-test on it.
func TestBuildAndTest(t *testing.T) {
	if testing.Short() {
		t.Skip("compiles ceci")
	}
	root, err := FindRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "internal", "webui", "dist", "index.html")); err != nil {
		t.Skip("web app not built")
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "ceci")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, "./cmd/ceci")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	for _, seeded := range []bool{false, true} {
		o := Defaults()
		o.Binary, o.Runner, o.Out = bin, RunPM2, filepath.Join(tmp, "release", "CECI.zip")
		if seeded {
			o.Seed, o.Projects, o.Apps = true, []string{"shop"}, []App{{Name: "shop-api", Project: "shop", Env: "prod"}}
			o.Out = filepath.Join(tmp, "release2", "CECI.tar.gz")
			o.FeaturesOff, o.OtherHosts = []string{"fleet"}, []string{"ceci.internal"}
		}
		var steps []string
		res, err := (&Builder{}).Build(context.Background(), o, func(s Step, done bool, err error) {
			if done {
				steps = append(steps, s.Name)
			}
		})
		if err != nil {
			t.Fatalf("seeded=%v build: %v (steps %v)", seeded, err, steps)
		}
		modes := map[string]os.FileMode{}
		if err := readArchive(res.Archive, func(name string, mode os.FileMode, _ io.Reader) error {
			modes[name] = mode
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && modes["CECI/ceci"].Perm()&0o100 == 0 {
			t.Fatalf("ceci not executable in zip: %v", modes["CECI/ceci"])
		}
		if seeded {
			if _, ok := modes["CECI/data/master.key"]; !ok {
				t.Fatal("pre-filled release lacks data/master.key")
			}
			if _, ok := modes["CECI/certs/shop-api/key.pem"]; !ok {
				t.Fatal("pre-filled release lacks the app certificate")
			}
			if b, _ := os.ReadFile(res.SecretsFile); !strings.Contains(string(b), "Token:") {
				t.Fatalf("secrets file: %s", b)
			}
		} else if _, ok := modes["CECI/data/master.key"]; ok {
			t.Fatal("first-start release must not contain a master key")
		}

		var checks []Check
		tr, err := Test(context.Background(), res.Archive, res.SecretsFile, func(c Check) { checks = append(checks, c) })
		if err != nil {
			t.Fatal(err)
		}
		if tr.Failed > 0 || !tr.Live {
			log, _ := os.ReadFile(tr.LogFile)
			t.Fatalf("seeded=%v: %d failed, live=%v: %+v\n%s", seeded, tr.Failed, tr.Live, checks, log)
		}
		for _, c := range checks {
			t.Logf("seeded=%v  ✓ %s  %s", seeded, c.Name, c.Detail)
		}
		if seeded && len(checks) < 12 {
			t.Fatalf("expected app checks: %+v", checks)
		}
	}
}
