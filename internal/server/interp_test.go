package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"ceci/internal/crypto"
)

// TestInterpolation covers RFC-005 section 10.1: opt-in rendering, the
// template/rendered split, value encodings, recursion, cycles and limits.
func TestInterpolation(t *testing.T) {
	c, _ := setup(t)
	base := "/v1/projects/default/envs/dev"
	cfg := base + "/configs/"
	c.must(201, "POST", base+"/collections", map[string]any{"name": "db", "mode": "persistent", "value_type": "string", "audit_reads": "all"})
	c.must(201, "POST", base+"/collections", map[string]any{"name": "flags", "mode": "persistent", "value_type": "json"})
	c.must(201, "POST", base+"/collections", map[string]any{"name": "blobs", "mode": "persistent", "value_type": "bytes"})
	put := func(coll, key string, v any) {
		c.must(201, "PUT", base+"/kv/"+coll+"/"+key, map[string]any{"value": v})
	}
	put("db", "host", "db.internal")
	put("db", "user", "app")
	put("db", "url", "postgres://${kv:db/user}@${kv:db/host}/app")
	put("db", "a", "${kv:db/b}")
	put("db", "b", "${kv:db/a}")
	put("db", "pct%25", "percent") // key "pct%"
	put("flags", "f", map[string]any{"b": true, "n": 2})
	put("blobs", "bin", "AAEC")

	get := func(path string) (int, http.Header, string) {
		t.Helper()
		code, h, b := c.do("GET", path, nil, nil)
		return code, h, string(b)
	}

	// Off (the default): references are plain text, even "$${".
	tmpl := "URL=${kv:db/url}\nFLAGS='${kv:flags/f}'\nLIT=$${kv:db/host}\nP=${kv:db/pct%25}\n"
	c.must(201, "PUT", cfg+"app.env", map[string]any{"content": tmpl})
	if code, h, body := get(cfg + "app.env"); code != 200 || body != tmpl || h.Get("X-Ceci-Rendered") != "" {
		t.Fatalf("off: %d %q", code, body)
	}

	// Turning it on checks the stored template.
	c.must(201, "PUT", cfg+"broken.env", map[string]any{"content": "A=${kv:db/host\n"})
	c.must(400, "PUT", cfg+"broken.env", map[string]any{"interpolate": true})
	c.must(400, "PUT", cfg+"other.env", map[string]any{"content": "A=${kv:no-slash}\n", "interpolate": true})

	got := c.must(200, "PUT", cfg+"app.env", map[string]any{"interpolate": true})
	conf := got["config"].(map[string]any)
	if conf["interpolate"] != true || conf["head_version"].(float64) != 1 {
		t.Fatalf("toggle: %v", got)
	}
	want := "URL=postgres://app@db.internal/app\nFLAGS='{\"b\":true,\"n\":2}'\nLIT=${kv:db/host}\nP=percent\n"
	code, h, body := get(cfg + "app.env")
	if code != 200 || body != want || h.Get("X-Ceci-Rendered") != "1" || h.Get("X-Ceci-Version") != "1" {
		t.Fatalf("rendered: %d %q %v", code, body, h)
	}
	if _, _, body := get(cfg + "app.env?render=0"); body != tmpl {
		t.Fatalf("render=0: %q", body)
	}
	c.must(400, "GET", cfg+"app.env?render=yes", nil)
	// Format conversion runs on the rendered content (ceci run uses dotenv).
	_, _, body = get(cfg + "app.env?format=json")
	var asJSON map[string]string
	if json.Unmarshal([]byte(body), &asJSON) != nil || asJSON["URL"] != "postgres://app@db.internal/app" {
		t.Fatalf("format=json: %s", body)
	}
	if _, _, body := get("/v1/projects/default/envs/dev/configs/app.env?format=dotenv"); !strings.Contains(body, "db.internal") {
		t.Fatalf("format=dotenv: %s", body)
	}

	// The editor (meta=1) gets the template; render=1 adds the output.
	m := c.must(200, "GET", cfg+"app.env?meta=1", nil)
	if m["content"] != tmpl || m["rendered"] != nil {
		t.Fatalf("meta: %v", m)
	}
	m = c.must(200, "GET", cfg+"app.env?meta=1&render=1", nil)
	if m["content"] != tmpl || m["rendered"] != want {
		t.Fatalf("meta render: %v", m)
	}

	// Each key read is audited with where it came from.
	au := c.must(200, "GET", "/v1/audit?action=kv.get", nil)
	vias := 0
	for _, it := range au["items"].([]any) {
		if d, _ := it.(map[string]any)["detail"].(map[string]any); d != nil && d["via"] == "config/app.env" {
			vias++
		}
	}
	if vias == 0 {
		t.Fatalf("no kv.get with via config/app.env: %v", au)
	}

	// Writes stay on templates: versions and sha256 are those of the template,
	// and a bare reference in JSON is accepted only when interpolating.
	c.must(400, "PUT", cfg+"app.json", map[string]any{"content": `{"port": ${kv:db/host}}`})
	r := c.must(201, "PUT", cfg+"app.json", map[string]any{"content": `{"host": "${kv:db/host}", "flags": ${kv:flags/f}}`, "interpolate": true})
	if r["config"].(map[string]any)["sha256"] != crypto.SHA256Hex([]byte(`{"host": "${kv:db/host}", "flags": ${kv:flags/f}}`)) {
		t.Fatalf("sha256 is not the template's: %v", r)
	}
	if _, _, body := get(cfg + "app.json?format=yaml"); !strings.Contains(body, "host: db.internal") || !strings.Contains(body, "b: true") {
		t.Fatalf("json → yaml: %s", body)
	}
	// Turning it off again keeps the template untouched.
	c.must(200, "PUT", cfg+"app.json", map[string]any{"interpolate": false})
	if _, _, body := get(cfg + "app.json?format=raw"); !strings.Contains(body, "${kv:flags/f}") {
		t.Fatalf("off again: %s", body)
	}

	// Failures: nothing is returned but the reason.
	fail := func(content string, status int, has string) map[string]any {
		t.Helper()
		c.must(200, "PUT", cfg+"bad.env", map[string]any{"content": content, "interpolate": true})
		code, _, b := c.do("GET", cfg+"bad.env", nil, nil)
		if code != status || !strings.Contains(string(b), has) {
			t.Fatalf("%q: %d %s (want %d %q)", content, code, b, status, has)
		}
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return out
	}
	c.must(201, "PUT", cfg+"bad.env", map[string]any{"content": "X=1\n"})
	cy := fail("A=${kv:db/a}\n", 422, "cycle")
	if p, _ := json.Marshal(cy["cycle"]); string(p) != `["kv:db/a","kv:db/b","kv:db/a"]` {
		t.Fatalf("cycle path: %s", p)
	}
	fail("A=${kv:blobs/bin}\n", 422, "bytes")
	fail("A=${kv:db/nope}\n", 422, "kv:db/nope: key not found")
	fail("A=${kv:nocoll/x}\n", 422, "collection nocoll not found")
	fail("A=ok\nB=${kv:db/nope}\n", 422, "key not found") // no partial output
	// Limits: 257 references are refused on save, and at render time when
	// values add references.
	c.must(400, "PUT", cfg+"bad.env", map[string]any{"content": "A=" + strings.Repeat("${kv:db/host}", 257) + "\n"})
	put("db", "many", strings.Repeat("${kv:db/host}", 256))
	fail("A=${kv:db/many}\n", 422, "more than 256")
	// The values can break the format even though the template parses.
	put("db", "quote", `"oops`)
	c.must(201, "PUT", cfg+"q.json", map[string]any{"content": `{"a": "${kv:db/quote}"}`, "interpolate": true})
	if code, _, _ := get(cfg + "q.json?format=yaml"); code != 422 {
		t.Fatalf("a value that breaks JSON: %d", code)
	}
}

// TestInterpolationAsCaller: references are resolved with the caller's
// permissions, private rows and RLS, and any refusal fails the whole render.
func TestInterpolationAsCaller(t *testing.T) {
	c, _ := setup(t)
	base := "/v1/projects/default/envs/dev"
	c.must(201, "POST", base+"/collections", map[string]any{"name": "pub", "mode": "persistent", "value_type": "string"})
	c.must(201, "POST", base+"/collections", map[string]any{"name": "sec", "mode": "persistent", "value_type": "string"})
	c.must(201, "POST", base+"/collections", map[string]any{"name": "ruled", "mode": "persistent", "value_type": "string",
		"rls": map[string]string{"read": `row.labels.team == "a"`}})
	c.must(201, "PUT", base+"/kv/pub/x", map[string]any{"value": "public"})
	c.must(201, "PUT", base+"/kv/sec/x", map[string]any{"value": "secret"})
	c.must(201, "PUT", base+"/kv/ruled/a", map[string]any{"value": "team-a", "labels": map[string]string{"team": "a"}})
	c.must(201, "PUT", base+"/kv/ruled/b", map[string]any{"value": "team-b", "labels": map[string]string{"team": "b"}})

	svc := func(name string, bindings ...map[string]string) *client {
		t.Helper()
		pr := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": name, "bindings": bindings})
		tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": pr["id"], "name": "t"})
		return &client{t: t, base: c.base, hc: &http.Client{}, token: tok["token"].(string)}
	}
	// app may reveal configs and read only the pub collection.
	app := svc("app",
		map[string]string{"role": "service", "scope": "proj/default/env/dev/config/**"},
		map[string]string{"role": "viewer", "scope": "proj/default/env/dev/kv/pub/**"},
		map[string]string{"role": "viewer", "scope": "proj/default/env/dev/kv/ruled/**"})
	other := svc("other", map[string]string{"role": "service", "scope": "proj/default/env/dev/**"})

	cfg := base + "/configs/"
	c.must(201, "PUT", cfg+"ok.env", map[string]any{"content": "P=${kv:pub/x}\n", "interpolate": true})
	c.must(201, "PUT", cfg+"mixed.env", map[string]any{"content": "P=${kv:pub/x}\nS=${kv:sec/x}\n", "interpolate": true})
	if _, _, b := app.do("GET", cfg+"ok.env", nil, nil); string(b) != "P=public\n" {
		t.Fatalf("ok: %s", b)
	}
	code, _, b := app.do("GET", cfg+"mixed.env", nil, nil)
	if code != 403 || !strings.Contains(string(b), "kv:sec/x") || strings.Contains(string(b), "public") {
		t.Fatalf("a refused reference fails the whole render: %d %s", code, b)
	}
	// The template is still available to someone allowed to reveal the file.
	if _, _, b := app.do("GET", cfg+"mixed.env?render=0", nil, nil); !strings.Contains(string(b), "${kv:sec/x}") {
		t.Fatalf("render=0: %s", b)
	}

	// RLS: a row the caller may not read looks missing, like KV GET.
	c.must(201, "PUT", cfg+"rls.env", map[string]any{"content": "A=${kv:ruled/a}\n", "interpolate": true})
	c.must(201, "PUT", cfg+"rls2.env", map[string]any{"content": "B=${kv:ruled/b}\n", "interpolate": true})
	if _, _, b := app.do("GET", cfg+"rls.env", nil, nil); string(b) != "A=team-a\n" {
		t.Fatalf("rls allowed: %s", b)
	}
	code, _, b = app.do("GET", cfg+"rls2.env", nil, nil)
	if code != 422 || !strings.Contains(string(b), "key not found") {
		t.Fatalf("rls refused: %d %s", code, b)
	}

	// Private rows of another principal look missing too.
	other.must(201, "PUT", base+"/kv/pub/mine", map[string]any{"value": "private", "access": "private"})
	c.must(201, "PUT", cfg+"priv.env", map[string]any{"content": "M=${kv:pub/mine}\n", "interpolate": true})
	if _, _, b := other.do("GET", cfg+"priv.env", nil, nil); string(b) != "M=private\n" {
		t.Fatalf("owner: %s", b)
	}
	code, _, b = app.do("GET", cfg+"priv.env", nil, nil)
	if code != 422 || strings.Contains(string(b), "private\n") {
		t.Fatalf("private row: %d %s", code, b)
	}

	// Refusals are audited, with where they came from.
	for _, action := range []string{"authz.read", "kv.get"} {
		au := c.must(200, "GET", "/v1/audit?outcome=deny&action="+action, nil)
		if len(au["items"].([]any)) == 0 {
			t.Errorf("refused %s during a render was not audited", action)
		}
	}
	au := c.must(200, "GET", "/v1/audit?outcome=deny&action=authz.read", nil)
	if d := au["items"].([]any)[0].(map[string]any)["detail"].(map[string]any); d["via"] != "config/mixed.env" {
		t.Errorf("deny without via: %v", d)
	}
}

// TestInterpolationFourEyes: toggling interpolation in a four-eyes
// environment is a change request, its summary says so, and approving it
// applies the flag.
func TestInterpolationFourEyes(t *testing.T) {
	admin, _ := setup(t)
	cfg := "/v1/envs/dev/configs/a.env"
	admin.must(201, "PUT", cfg, map[string]any{"content": "A=${kv:x/y}\n"})
	admin.must(201, "POST", "/v1/principals", map[string]any{"kind": "user", "name": "bea", "password": "bea-long-password",
		"bindings": []map[string]string{{"role": "editor", "scope": "*"}}})
	admin.must(200, "PATCH", "/v1/envs/dev", map[string]any{"four_eyes": true})
	res := admin.must(202, "PUT", cfg, map[string]any{"interpolate": true})
	cr := res["change_request"].(map[string]any)
	if mustJSON(cr["summary"]) != `{"interpolation":["on"]}` {
		t.Fatalf("summary: %v", cr["summary"])
	}
	if _, _, b := admin.do("GET", cfg, nil, nil); string(b) != "A=${kv:x/y}\n" {
		t.Fatalf("applied before approval: %s", b)
	}
	bea := loginAs(t, admin.base, "bea", "bea-long-password")
	bea.must(200, "POST", "/v1/projects/default/changes/"+mustJSON(cr["id"])+"/approve", nil)
	m := admin.must(200, "GET", cfg+"?meta=1", nil)
	if m["config"].(map[string]any)["interpolate"] != true {
		t.Fatalf("not applied: %v", m)
	}
	// It is on now: the missing collection fails the render.
	admin.must(422, "GET", cfg, nil)
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

// TestInterpolationEvents: a change to a KV key that an interpolating
// config names directly tells config watchers that the output changed.
func TestInterpolationEvents(t *testing.T) {
	c, _, env := setupFull(t)
	base := "/v1/projects/default/envs/dev"
	c.must(201, "POST", base+"/collections", map[string]any{"name": "db", "mode": "mixed", "value_type": "string"})
	c.must(201, "PUT", base+"/kv/db/host", map[string]any{"value": "a"})
	c.must(201, "PUT", base+"/kv/db/inner", map[string]any{"value": "x"})
	c.must(201, "PUT", base+"/kv/db/outer", map[string]any{"value": "${kv:db/inner}"})
	c.must(201, "PUT", base+"/configs/app.env", map[string]any{"content": "H=${kv:db/host}\nO=${kv:db/outer}\n", "interpolate": true})
	c.must(201, "PUT", base+"/configs/plain.env", map[string]any{"content": "H=${kv:db/host}\n"}) // not interpolating

	ev := stream(t, c, "/v1/projects/default/events")
	renders := func() []string {
		t.Helper()
		var got []string
		for {
			select {
			case e := <-ev:
				if e.name == "config" {
					got = append(got, e.data["name"].(string)+":"+e.data["op"].(string))
				}
			case <-time.After(400 * time.Millisecond):
				return got
			}
		}
	}
	want := func(what string, w ...string) {
		t.Helper()
		if got := renders(); strings.Join(got, ",") != strings.Join(w, ",") {
			t.Fatalf("%s: config events %v, want %v", what, got, w)
		}
	}

	c.must(200, "PUT", base+"/kv/db/host", map[string]any{"value": "b"})
	want("direct put", "app.env:render")
	c.must(200, "PUT", base+"/kv/db/inner", map[string]any{"value": "y"})
	want("nested (not tracked)")
	c.must(200, "PUT", base+"/kv/db/outer", map[string]any{"value": "z"})
	want("direct, value without refs", "app.env:render")
	c.must(204, "DELETE", base+"/kv/db/host", nil)
	want("delete", "app.env:render")
	c.must(201, "PUT", base+"/kv/db/host", map[string]any{"value": "c", "ttl": "1ms"})
	want("recreate", "app.env:render")
	time.Sleep(10 * time.Millisecond)
	if n := env.srv.sweepOnce(context.Background()); n == 0 {
		t.Fatal("nothing expired")
	}
	want("expiry", "app.env:render")

	// A new template version is indexed at once; toggling off stops events.
	c.must(200, "PUT", base+"/configs/app.env", map[string]any{"content": "O=${kv:db/outer}\n"})
	want("template change", "app.env:put")
	c.must(201, "PUT", base+"/kv/db/host", map[string]any{"value": "d"})
	want("no longer referenced")
	c.must(200, "PUT", base+"/configs/plain.env", map[string]any{"interpolate": true})
	want("toggle on", "plain.env:put")
	c.must(200, "PUT", base+"/kv/db/host", map[string]any{"value": "e"})
	want("toggled config", "plain.env:render")
	c.must(204, "DELETE", base+"/configs/plain.env", nil)
	want("delete config", "plain.env:delete")
	c.must(200, "PUT", base+"/kv/db/host", map[string]any{"value": "f"})
	want("deleted config")

	// The index is rebuilt from the database at start.
	env.srv.refs.reset()
	if err := env.srv.buildRefIndex(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.must(200, "PUT", base+"/kv/db/outer", map[string]any{"value": "w"})
	want("after rebuild", "app.env:render")

	// A stale entry (environment deleted behind the index's back) heals.
	c.must(201, "POST", "/v1/projects/default/envs", map[string]any{"name": "tmp"})
	tb := "/v1/projects/default/envs/tmp"
	c.must(201, "POST", tb+"/collections", map[string]any{"name": "db", "mode": "persistent", "value_type": "string"})
	c.must(201, "PUT", tb+"/kv/db/host", map[string]any{"value": "t"})
	c.must(201, "PUT", tb+"/configs/t.env", map[string]any{"content": "H=${kv:db/host}\n", "interpolate": true})
	renders()
	if _, err := env.srv.st.W.Exec("DELETE FROM config_files WHERE name = 't.env'"); err != nil {
		t.Fatal(err)
	}
	c.must(200, "PUT", tb+"/kv/db/host", map[string]any{"value": "u"})
	want("stale entry")
}
