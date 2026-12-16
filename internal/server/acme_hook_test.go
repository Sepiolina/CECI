//go:build !windows

package server

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ceci/internal/dnsupd"
)

// TestACMEDNS01Hook: a hook command publishes and removes the TXT record;
// its secret environment reaches it but is masked in the audit log, and an
// unsafe command path is refused.
func TestACMEDNS01Hook(t *testing.T) {
	c, a, env := setupFull(t)
	env.cfg.Inject.AllowHooks = true
	ceci := httptest.NewServer(env.handler)
	t.Cleanup(ceci.Close)
	dir := t.TempDir()
	logf := filepath.Join(dir, "hook.log")
	hook := filepath.Join(dir, "dns-hook.sh")
	os.WriteFile(hook, []byte("#!/bin/sh\necho \"$CECI_ACME_ACTION $CECI_ACME_FQDN $CECI_ACME_VALUE\" >> "+logf+
		"\necho \"used token $DNS_TOKEN for $CECI_ACME_DOMAIN\"\n"), 0o700)

	// The "DNS provider": TXT values the hook presented and did not clean up.
	dns, err := dnsupd.NewTestServer("example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dns.Close)
	dns.Lookup = func(name string) []string {
		b, _ := os.ReadFile(logf)
		live := map[string]bool{}
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) == 3 && f[1] == name {
				live[f[2]] = f[0] == "present"
			}
		}
		var out []string
		for v, ok := range live {
			if ok {
				out = append(out, v)
			}
		}
		return out
	}
	f := newFakeACME(t, ceci.URL)
	f.dns = lookupTXT(dns.Addr)
	env.certs.SetACMEHTTPClient(f.srv.Client())
	t.Cleanup(env.certs.WaitACME)
	c.must(201, "POST", "/v1/acme/accounts", map[string]any{"name": "le", "directory": f.url("/dir"), "agree_terms": f.terms})

	os.WriteFile(filepath.Join(dir, "open.sh"), []byte("#!/bin/sh\n"), 0o777)
	os.Chmod(filepath.Join(dir, "open.sh"), 0o777)
	c.must(400, "POST", "/v1/acme/solvers", map[string]any{"name": "h", "kind": "dns-01-hook", "command": filepath.Join(dir, "open.sh")})
	c.must(400, "POST", "/v1/acme/solvers", map[string]any{"name": "h", "kind": "dns-01-hook", "command": "dns-hook.sh"})
	c.must(400, "POST", "/v1/acme/solvers", map[string]any{"name": "h", "kind": "dns-01-hook", "command": hook,
		"env": map[string]string{"CECI_ACME_VALUE": "x"}})
	sv := c.must(201, "POST", "/v1/acme/solvers", map[string]any{"name": "h", "kind": "dns-01-hook", "command": hook,
		"env": map[string]string{"DNS_TOKEN": "s3cret-token"}, "nameservers": []string{dns.Addr}})
	if keys := sv["env_keys"].([]any); len(keys) != 1 || keys[0] != "DNS_TOKEN" || sv["env"] != nil {
		t.Fatalf("solver: %v", sv)
	}

	c.must(201, "POST", "/v1/certs/acme?wait=20s", map[string]any{"name": "web", "account": "le", "solver": "h",
		"names": []string{"web.example.com"}})
	b, _ := os.ReadFile(logf)
	if !strings.Contains(string(b), "present _acme-challenge.web.example.com.") || !strings.Contains(string(b), "cleanup _acme-challenge.web.example.com.") {
		t.Fatalf("hook log:\n%s", b)
	}
	var detail string
	a.Store.R.QueryRow("SELECT detail FROM audit WHERE action = 'acme.hook.run' ORDER BY id LIMIT 1").Scan(&detail)
	if !strings.Contains(detail, "used token ***") || strings.Contains(detail, "s3cret-token") || !strings.Contains(detail, `"exit_code":0`) {
		t.Fatalf("hook audit: %s", detail)
	}

	// Hooks switched off: the solver can no longer run.
	env.certs.WaitACME()
	env.cfg.Inject.AllowHooks = false
	bad := c.must(502, "POST", "/v1/certs/acme?wait=20s", map[string]any{"name": "web2", "account": "le", "solver": "h",
		"names": []string{"web2.example.com"}})
	if !strings.Contains(bad["order"].(map[string]any)["problem"].(string), "allow_hooks") {
		t.Fatalf("hooks off: %v", bad)
	}
}
