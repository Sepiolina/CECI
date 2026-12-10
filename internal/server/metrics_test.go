package server

import (
	"net/http"
	"strings"
	"testing"
)

func TestMetrics(t *testing.T) {
	c, _, env := setupFull(t)
	c.must(201, "PUT", "/v1/envs/dev/configs/app.env", map[string]any{"content": "API_KEY=super-secret-value\n"})
	c.must(201, "POST", "/v1/envs/dev/collections", map[string]any{"name": "flags"})
	c.must(201, "PUT", "/v1/envs/dev/kv/flags/customer-4711", map[string]any{"value": "private-kv-value"})
	c.must(200, "GET", "/v1/envs/dev/kv/flags/customer-4711", nil)
	anon := &client{t: t, base: c.base, hc: &http.Client{}}
	anon.must(401, "POST", "/v1/auth/login", map[string]string{"username": "admin", "password": "wrong-password!"})

	get := func(cl *client, hdr map[string]string) (int, string) {
		code, _, b := cl.do("GET", "/metrics", nil, hdr)
		return code, string(b)
	}
	// From loopback (allowed by default) without a token.
	code, body := get(anon, nil)
	if code != 200 {
		t.Fatalf("metrics from loopback: %d %s", code, body)
	}
	for _, want := range []string{
		`ceci_http_requests_total{route="/v1/envs/{env}/kv/{coll}/{key}",method="PUT",code="2xx"} 1`,
		`ceci_http_request_duration_seconds_count{route="/v1/envs/{env}/kv/{coll}/{key}"}`,
		`ceci_denied_total{reason="login"} 1`,
		`ceci_kv_keys 1`, `ceci_config_files 1`, `ceci_cert_expiry_seconds{name=`, `ceci_db_size_bytes`,
		`ceci_backup_last_ok 0`, "# TYPE ceci_http_request_duration_seconds histogram",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	// Only counts and names: no values, keys, secrets or principals.
	for _, leak := range []string{"super-secret-value", "private-kv-value", "customer-4711", "API_KEY", "admin"} {
		if strings.Contains(body, leak) {
			t.Errorf("metrics leak %q", leak)
		}
	}

	// From elsewhere: refused without a token, allowed with read on "metrics".
	far := map[string]string{"X-Forwarded-For": "203.0.113.9"}
	if code, _ := get(anon, far); code != 403 {
		t.Errorf("metrics from outside: %d", code)
	}
	pr := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "prometheus",
		"bindings": []map[string]string{{"role": "viewer", "scope": "metrics"}}})
	tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": pr["id"], "name": "scrape"})
	prom := &client{t: t, base: c.base, hc: &http.Client{}, token: tok["token"].(string)}
	if code, _ := get(prom, far); code != 200 {
		t.Errorf("metrics with a token: %d", code)
	}
	// That token can read nothing else.
	prom.must(404, "GET", "/v1/envs/dev/configs/app.env", nil)

	env.cfg.Metrics.Enabled = false
	if code, _ := get(anon, nil); code != 404 {
		t.Errorf("disabled metrics: %d", code)
	}
}
