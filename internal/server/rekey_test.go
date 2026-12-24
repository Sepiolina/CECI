package server

import (
	"context"
	"encoding/base64"

	"net/http/httptest"
	"testing"
	"time"

	"ceci/internal/auth"
	"ceci/internal/certs"
	"ceci/internal/crypto"
	"ceci/internal/rekey"
	"ceci/internal/store"
)

// TestRekeyEveryKindOfRecord: with one of everything CECI encrypts, written
// through the API, a server with the new master key reads all of it back and
// one with the old key reads none of it.
func TestRekeyEveryKindOfRecord(t *testing.T) {
	ctx := context.Background()
	c, a, env := setupFull(t)
	ceci := httptest.NewServer(env.handler)
	t.Cleanup(ceci.Close)
	f := newFakeACME(t, ceci.URL)
	env.certs.SetACMEHTTPClient(f.srv.Client())
	t.Cleanup(env.certs.WaitACME)

	c.must(201, "PUT", "/v1/envs/dev/configs/app.env", map[string]any{"content": "A=1\n"})
	c.must(201, "POST", "/v1/envs/dev/collections", map[string]any{"name": "sealed", "value_type": "string"})
	env.cfg.KV.AllowUnencrypted = true
	c.must(201, "POST", "/v1/envs/dev/collections", map[string]any{"name": "plain", "value_type": "string", "encrypted": false})
	for _, coll := range []string{"sealed", "plain"} {
		if code, _, b := c.do("PUT", "/v1/envs/dev/kv/"+coll+"/user:%C3%A9%2F1", map[string]any{"value": "v-" + coll}, nil); code/100 != 2 {
			t.Fatalf("kv: %d %s", code, b)
		}
	}
	c.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": "bea", "password": "bea-long-password",
		"bindings": []map[string]string{{"role": "editor", "scope": "*"}}})
	bea := loginAs(t, c.base, "bea", "bea-long-password")
	c.must(201, "PUT", "/v1/envs/prod/configs/app.env", map[string]any{"content": "P=1\n", "reason": "seed"})
	c.must(200, "PATCH", "/v1/envs/prod", map[string]any{"four_eyes": true})
	cr := c.must(202, "PUT", "/v1/envs/prod/configs/app.env", map[string]any{"content": "P=2\n", "reason": "bump"})["change_request"].(map[string]any)
	secret := bea.must(200, "POST", "/v1/auth/totp/setup", map[string]string{"password": "bea-long-password"})["secret"].(string)
	c.must(201, "POST", "/v1/acme/accounts", map[string]any{"name": "le", "directory": f.url("/dir"), "agree_terms": f.terms})
	c.must(201, "POST", "/v1/acme/solvers", map[string]any{"name": "ns", "kind": "dns-01-rfc2136", "server": "127.0.0.1:53",
		"zone": "example.com", "tsig_name": "k", "tsig_secret": base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"domains": []string{"example.com"}})
	c.must(200, "POST", "/v1/pki/release-keys/rotate", map[string]any{"reason": "first"})
	c.must(200, "PUT", "/v1/settings/notify", map[string]any{"expiry_days": []int{7}, "webhooks": []map[string]string{{"url": "https://hooks.example.com/x"}}})
	if err := env.srv.keys.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.srv.keys.Signer(ctx); err != nil {
		t.Fatal(err)
	}

	// A new table with data keys needs a record here (and a line in rekey).
	rows, err := a.Store.R.Query(`SELECT m.name, c.name FROM sqlite_master m, pragma_table_info(m.name) c WHERE m.type = 'table' AND c.name LIKE '%dek'`)
	if err != nil {
		t.Fatal(err)
	}
	var cols [][2]string
	for rows.Next() {
		var x [2]string
		rows.Scan(&x[0], &x[1])
		cols = append(cols, x)
	}
	rows.Close()
	want := 2 // the settings: master_key_check and notify_settings
	for _, x := range cols {
		n := countRows(t, env, "SELECT COUNT(*) FROM "+x[0]+" WHERE length("+x[1]+") > 0")
		if n == 0 {
			t.Errorf("no record in %s.%s: this test does not cover it", x[0], x[1])
		}
		want += n
	}
	if len(cols) < 8 {
		t.Fatalf("columns with data keys: %v", cols)
	}

	next, err := crypto.NewKeyring(crypto.RandomBytes(crypto.KEKSize))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Store.Tx(ctx, func(tx *store.Tx) error {
		n, err := rekey.Rewrap(ctx, tx, a.Keyring, next)
		if err == nil && n != want {
			t.Errorf("changed %d records, want %d", n, want)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	serve := func(kr *crypto.Keyring) (*client, *Server, *certs.Manager) {
		cm := certs.New(a.Store, kr, a.Audit, env.cfg, a.Log)
		if err := cm.EnsureCA(ctx); err != nil && kr == next {
			t.Fatal(err)
		}
		srv, err := New(Deps{Config: env.cfg, Store: a.Store, Keyring: kr, Audit: a.Audit, Certs: cm, Log: a.Log, Version: "test"})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)
		return loginAs(t, ts.URL, "admin", "correct-horse-battery"), srv, cm
	}
	kvPath := "/v1/envs/dev/kv/sealed/user:%C3%A9%2F1"
	c2, srv2, cm2 := serve(next)
	if _, _, b := c2.do("GET", "/v1/envs/dev/configs/app.env?format=raw", nil, nil); string(b) != "A=1\n" {
		t.Fatalf("config: %q", b)
	}
	if v := c2.must(200, "GET", kvPath, nil); v["value"] != "v-sealed" {
		t.Fatalf("kv: %v", v)
	}
	if v := c2.must(200, "GET", "/v1/envs/dev/kv/plain/user:%C3%A9%2F1", nil); v["value"] != "v-plain" {
		t.Fatalf("plain kv: %v", v)
	}
	if d := c2.must(200, "GET", "/v1/projects/default/changes/"+jsonNum(cr["id"]), nil); d["proposed"] != "P=2\n" {
		t.Fatalf("change request: %v", d)
	}
	bea2 := loginAs(t, c2.base, "bea", "bea-long-password")
	bea2.must(200, "POST", "/v1/auth/totp/enable", map[string]string{"code": codeFor(t, secret, auth.TOTPStep(time.Now()))})
	if _, _, err := srv2.keys.Signer(ctx); err != nil {
		t.Fatalf("token key: %v", err)
	}
	if _, err := srv2.release.Signers(ctx); err != nil {
		t.Fatalf("release key: %v", err)
	}
	if ns := cm2.NotifySettings(ctx); len(ns.Webhooks) != 1 || ns.Webhooks[0].URL != "https://hooks.example.com/x" {
		t.Fatalf("notify settings: %v", ns)
	}

	c3, srv3, _ := serve(a.Keyring)
	if code, _, b := c3.do("GET", kvPath, nil, nil); code == 200 {
		t.Fatalf("the old key still reads: %s", b)
	}
	srv3.keys.SetClock(time.Now)
	if _, _, err := srv3.keys.Signer(ctx); err == nil {
		t.Fatal("the old key still opens the token key")
	}
}
