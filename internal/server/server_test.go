package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ceci/internal/app"
	"ceci/internal/audit"
	"ceci/internal/backup"
	"ceci/internal/certs"
	"ceci/internal/config"
	"ceci/internal/crypto"
	"ceci/internal/store"
)

type client struct {
	t     *testing.T
	base  string
	hc    *http.Client
	csrf  string
	token string
}

func (c *client) do(method, path string, body any, hdr map[string]string) (int, http.Header, []byte) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, b
}

func (c *client) must(want int, method, path string, body any) map[string]any {
	c.t.Helper()
	code, _, b := c.do(method, path, body, nil)
	if code != want {
		c.t.Fatalf("%s %s: got %d want %d: %s", method, path, code, want, b)
	}
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func setup(t *testing.T) (*client, *app.App) {
	t.Helper()
	c, a, _ := setupFull(t)
	return c, a
}

type testEnv struct {
	cfg     *config.Config
	certs   *certs.Manager
	handler http.Handler
	dir     string
	srv     *Server
}

func setupFull(t *testing.T) (*client, *app.App, *testEnv) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.MasterKey = "file:" + filepath.Join(dir, "master.key")
	cfg.Inject.AllowedDirs = []string{filepath.Join(dir, "out")}
	if err := crypto.GenerateKEKFile(filepath.Join(dir, "master.key")); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := app.Open(context.Background(), cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	if _, _, err := a.Bootstrap(context.Background(), "admin", "correct-horse-battery"); err != nil {
		t.Fatal(err)
	}
	cm, err := a.Certs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := cm.EnsureServerCert(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg.Backup = config.BackupConfig{Dir: filepath.Join(dir, "backups"), Keep: 3}
	bm, err := backup.New(a.Store, cfg.Backup, a.Audit, log)
	if err != nil {
		t.Fatal(err)
	}
	lic, err := a.License(context.Background(), cm)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Deps{Config: cfg, Store: a.Store, Keyring: a.Keyring, Audit: a.Audit, Certs: cm, Backups: bm, License: lic, Log: log, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, base: ts.URL, hc: &http.Client{Jar: jar}}
	me := c.must(200, "POST", "/v1/auth/login", map[string]string{"username": "admin", "password": "correct-horse-battery"})
	c.csrf = me["csrf"].(string)
	return c, a, &testEnv{cfg: cfg, certs: cm, handler: srv.Handler(), dir: dir, srv: srv}
}

func TestEndToEnd(t *testing.T) {
	c, a := setup(t)

	// CSRF is enforced for cookie sessions.
	saved := c.csrf
	c.csrf = ""
	if code, _, _ := c.do("POST", "/v1/envs", map[string]any{"name": "x"}, nil); code != 403 {
		t.Fatalf("expected CSRF rejection, got %d", code)
	}
	c.csrf = saved

	// Configs: create in dev and prod (prod is protected -> reason needed).
	c.must(201, "PUT", "/v1/envs/dev/configs/api.env", map[string]any{"content": "A=1\nAPI_KEY=dev-secret\nONLY_DEV=x\n"})
	c.must(400, "PUT", "/v1/envs/prod/configs/api.env", map[string]any{"content": "A=2\nAPI_KEY=prod-secret\n"})
	c.must(201, "PUT", "/v1/envs/prod/configs/api.env", map[string]any{"content": "A=2\nAPI_KEY=prod-secret\n", "reason": "initial"})
	c.must(200, "PUT", "/v1/envs/dev/configs/api.env", map[string]any{"content": "A=1\nAPI_KEY=dev-secret\nONLY_DEV=y\n"})
	c.must(409, "PUT", "/v1/envs/dev/configs/api.env", map[string]any{"content": "A=9\n", "base_version": 1})

	cmp := c.must(200, "GET", "/v1/compare?name=api.env&envs=dev,prod", nil)
	rows := cmp["rows"].([]any)
	status := map[string]string{}
	for _, r := range rows {
		m := r.(map[string]any)
		status[m["key"].(string)] = m["status"].(string)
		if m["key"] == "API_KEY" {
			v := m["values"].(map[string]any)["dev"].(map[string]any)
			if v["value"] != nil {
				t.Fatal("secret value leaked in compare")
			}
		}
	}
	if status["A"] != "differs" || status["ONLY_DEV"] != "missing" || status["API_KEY"] != "differs" {
		t.Fatalf("compare status: %v", status)
	}
	code, _, body := c.do("GET", "/v1/envs/dev/configs/api.env?format=json", nil, nil)
	if code != 200 || !strings.Contains(string(body), `"ONLY_DEV": "y"`) {
		t.Fatalf("render json: %d %s", code, body)
	}
	c.must(200, "POST", "/v1/envs/dev/configs/api.env/rollback", map[string]any{"version": 1})
	code, _, body = c.do("GET", "/v1/envs/dev/configs/api.env", nil, nil)
	if !strings.Contains(string(body), "ONLY_DEV=x") {
		t.Fatalf("rollback content: %d %s", code, body)
	}

	// Ciphertext at rest: the plaintext must not appear in the database.
	var raw []byte
	a.Store.R.QueryRow("SELECT content FROM config_versions LIMIT 1").Scan(&raw)
	if bytes.Contains(raw, []byte("dev-secret")) {
		t.Fatal("config stored in plaintext")
	}

	// KV: persistent and expiring collections.
	c.must(201, "POST", "/v1/envs/dev/collections", map[string]any{"name": "flags"})
	c.must(201, "POST", "/v1/envs/dev/collections", map[string]any{"name": "sessions", "mode": "expiring", "default_ttl": "1h", "max_ttl": "1d"})
	c.must(400, "PUT", "/v1/envs/dev/kv/flags/a", map[string]any{"value": 1, "ttl": "1h"})
	c.must(201, "PUT", "/v1/envs/dev/kv/flags/new_ui", map[string]any{"value": map[string]any{"on": true}, "labels": map[string]string{"team": "web"}})
	code, hdr, _ := c.do("GET", "/v1/envs/dev/kv/flags/new_ui", nil, nil)
	if code != 200 || hdr.Get("ETag") != `"1"` {
		t.Fatalf("get: %d %v", code, hdr)
	}
	if code, _, _ := c.do("PUT", "/v1/envs/dev/kv/flags/new_ui", map[string]any{"value": 2}, map[string]string{"If-Match": `"7"`}); code != 412 {
		t.Fatalf("If-Match mismatch should be 412, got %d", code)
	}
	if code, _, _ := c.do("PUT", "/v1/envs/dev/kv/flags/new_ui", map[string]any{"value": 2}, map[string]string{"If-None-Match": "*"}); code != 412 {
		t.Fatalf("If-None-Match * on existing should be 412, got %d", code)
	}
	c.must(200, "PUT", "/v1/envs/dev/kv/flags/new_ui", map[string]any{"value": false})
	c.must(400, "PUT", "/v1/envs/dev/kv/sessions/s1", map[string]any{"value": "x", "ttl": "2d"})
	it := c.must(201, "PUT", "/v1/envs/dev/kv/sessions/user%2F1", map[string]any{"value": "x", "ttl": 60})
	if it["key"] != "user/1" || it["expires_at"] == nil {
		t.Fatalf("expiring put: %v", it)
	}
	c.must(200, "POST", "/v1/envs/dev/kv/flags/hits/incr", map[string]any{"by": 5})
	inc := c.must(200, "POST", "/v1/envs/dev/kv/flags/hits/incr", nil)
	if inc["value"].(float64) != 6 {
		t.Fatalf("incr: %v", inc)
	}
	c.must(200, "POST", "/v1/envs/dev/kv/flags/_batch", map[string]any{"ops": []map[string]any{
		{"op": "put", "key": "b1", "value": 1}, {"op": "delete", "key": "hits"}}})
	list := c.must(200, "GET", "/v1/envs/dev/kv/flags?label=team=web", nil)
	if n := len(list["items"].([]any)); n != 1 {
		t.Fatalf("label filter returned %d", n)
	}
	// Expire a key and check it is gone immediately.
	a.Store.W.Exec("UPDATE kv SET expires_at = ? WHERE key = 'user/1'", store.Now()-1)
	c.must(404, "GET", "/v1/envs/dev/kv/sessions/user%2F1", nil)

	// Service + scoped token: read-only on dev KV.
	svc := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "billing",
		"bindings": []map[string]string{{"role": "service", "scope": "env/dev/**"}}})
	tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": svc["id"], "name": "t", "scopes": []string{"env/dev/kv/**:read"}})
	sc := &client{t: t, base: c.base, hc: &http.Client{}, token: tok["token"].(string)}
	sc.must(200, "GET", "/v1/envs/dev/kv/flags/new_ui", nil)
	sc.must(403, "PUT", "/v1/envs/dev/kv/flags/new_ui", map[string]any{"value": 1})
	sc.must(403, "GET", "/v1/envs/prod/configs/api.env", nil)
	sc.must(403, "GET", "/v1/envs/dev/configs/api.env", nil) // scope limits to kv read

	// Audit: chain valid, denials recorded, settings adjustable.
	time.Sleep(50 * time.Millisecond)
	ver := c.must(200, "GET", "/v1/audit/verify", nil)
	if ver["ok"] != true {
		t.Fatalf("audit verify: %v", ver)
	}
	denied := c.must(200, "GET", "/v1/audit?outcome=deny", nil)
	if len(denied["items"].([]any)) < 3 {
		t.Fatalf("expected denials in audit log: %v", denied)
	}
	c.must(400, "PUT", "/v1/settings/audit", map[string]any{"reads": "bogus", "read_sample_window": "10m", "retention_events": "1d", "retention_reads": "1d"})
	c.must(200, "PUT", "/v1/settings/audit", map[string]any{"reads": "all", "read_sample_window": "5m", "retention_events": "90d", "retention_reads": "7d", "max_rows": 0})
	if a.Audit.Settings().RetentionReads != "7d" {
		t.Fatal("settings not applied")
	}
	var reads int
	a.Store.R.QueryRow("SELECT COUNT(*) FROM audit WHERE class = ?", audit.ClassRead).Scan(&reads)
	if reads == 0 {
		t.Fatal("expected read rows")
	}
}
