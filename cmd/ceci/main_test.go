package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadEnvFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".env")
	body := "\ufeff# comment\r\nCECI_T_A=one\r\nexport CECI_T_B=\"two words\"\n\nCECI_T_C='three'\nCECI_T_SET=file\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CECI_T_SET", "env")
	for _, k := range []string{"CECI_T_A", "CECI_T_B", "CECI_T_C"} {
		t.Setenv(k, "") // registers cleanup
		os.Unsetenv(k)
	}
	if err := loadEnvFile(p); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"CECI_T_A": "one", "CECI_T_B": "two words", "CECI_T_C": "three", "CECI_T_SET": "env"}
	for k, v := range want {
		if got := os.Getenv(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if err := os.WriteFile(p, []byte("NOT A LINE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := loadEnvFile(p); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("bad line: %v", err)
	}
}

func TestListenErrorBusyPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, err = net.Listen("tcp", ln.Addr().String())
	if err == nil {
		t.Skip("this system allows two listeners on one port")
	}
	msg := listenError(ln.Addr().String(), err).Error()
	if !strings.Contains(msg, "already used by another program") {
		t.Errorf("unfriendly message: %s", msg)
	}
}

// TestDoctorFreshFolder: a release that was never started is fine, and the
// check creates nothing.
func TestDoctorFreshFolder(t *testing.T) {
	dir := t.TempDir()
	port := freeTestPort(t)
	cfg := filepath.Join(dir, "ceci.yaml")
	yaml := "data_dir: " + filepath.ToSlash(filepath.Join(dir, "data")) + "\nlisten: 127.0.0.1:" + port + "\nmtls_listen: \"off\"\n"
	if err := os.WriteFile(cfg, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	d := newDoctor(&out)
	d.run(context.Background(), cfg)
	if d.problems != 0 || d.warnings != 0 {
		t.Fatalf("problems=%d warnings=%d\n%s", d.problems, d.warnings, out.String())
	}
	for _, want := range []string{"created on first start", "port " + port + " is free"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "data")); err == nil {
		t.Error("doctor must not create the data folder")
	}

	// A database without its master key is a problem worth saying out loud.
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data", "ceci.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	d = newDoctor(&out)
	d.run(context.Background(), cfg)
	if d.problems != 1 || !strings.Contains(out.String(), "put master.key back") {
		t.Fatalf("missing key: problems=%d\n%s", d.problems, out.String())
	}
}

func freeTestPort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}
