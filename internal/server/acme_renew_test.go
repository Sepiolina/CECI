package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"ceci/internal/audit"
	"ceci/internal/certs"
	"ceci/internal/config"
)

// TestACMEAutoRenew: a certificate with auto-renew follows the CA's ARI
// window; a failed automatic renewal backs off and sends a notice; the
// schedule is visible next to the orders.
func TestACMEAutoRenew(t *testing.T) {
	c, _, env := setupFull(t)
	ceci := httptest.NewServer(env.handler)
	t.Cleanup(ceci.Close)
	f := newFakeACME(t, ceci.URL)
	env.certs.SetACMEHTTPClient(f.srv.Client())
	t.Cleanup(env.certs.WaitACME)
	var mu sync.Mutex
	var notices []certs.Notice
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n certs.Notice
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &n)
		mu.Lock()
		notices = append(notices, n)
		mu.Unlock()
	}))
	t.Cleanup(hook.Close)
	ctx := context.Background()
	if err := env.certs.SetNotifySettings(ctx, audit.Event{ActorName: "test"}, certs.NotifySettings{ExpiryDays: []int{1},
		Webhooks: []config.Webhook{{URL: hook.URL, Format: "json"}}}); err != nil {
		t.Fatal(err)
	}
	c.must(201, "POST", "/v1/acme/accounts", map[string]any{"name": "le", "directory": f.url("/dir"), "agree_terms": f.terms})
	cert := c.must(201, "POST", "/v1/certs/acme?wait=20s", map[string]any{"name": "www", "account": "le",
		"names": []string{"www.example.com"}, "auto_renew": true})["cert"].(map[string]any)
	serial := cert["serial"]

	// Not due yet: the CA's window is a month away.
	env.certs.AutoRenewACME(ctx)
	env.certs.WaitACME()
	sched := c.must(200, "GET", "/v1/certs/www/acme", nil)["renewal"].(map[string]any)
	if sched["ari_start"] == nil || sched["renew_at"] == nil || len(f.ariIDs) != 1 || !strings.Contains(f.ariIDs[0], ".") {
		t.Fatalf("schedule: %v (ari ids %v)", sched, f.ariIDs)
	}
	if got := c.must(200, "GET", "/v1/certs/www", nil)["serial"]; got != serial {
		t.Fatal("renewed before the window")
	}

	// The CA moves the window into the past (as after a mass revocation):
	// the next check renews. ARI is re-read only after Retry-After, so the
	// test clears the stored schedule as if that time had passed.
	f.mu.Lock()
	f.ariStart, f.ariEnd = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	f.mu.Unlock()
	env.srv.st.W.Exec("UPDATE acme_renewals SET ari_next_check = 0")
	env.certs.AutoRenewACME(ctx)
	env.certs.WaitACME()
	renewed := c.must(200, "GET", "/v1/certs/www", nil)
	if renewed["serial"] == serial {
		t.Fatal("not renewed inside the ARI window")
	}

	// A failing renewal backs off and notifies.
	f.mu.Lock()
	f.fail["www.example.com"] = true
	f.mu.Unlock()
	env.certs.AutoRenewACME(ctx)
	env.certs.WaitACME()
	sched = c.must(200, "GET", "/v1/certs/www/acme", nil)["renewal"].(map[string]any)
	if sched["failures"].(float64) != 1 || sched["next_try_at"] == nil || !strings.Contains(sched["last_error"].(string), "www.example.com") {
		t.Fatalf("after failure: %v", sched)
	}
	next := int64(sched["next_try_at"].(float64))
	if d := time.Until(time.UnixMilli(next)); d < 14*time.Minute || d > 16*time.Minute {
		t.Fatalf("backoff %v", d)
	}
	orders := len(c.must(200, "GET", "/v1/certs/www/acme", nil)["orders"].([]any))
	env.certs.AutoRenewACME(ctx) // inside the backoff: nothing new
	env.certs.WaitACME()
	if n := len(c.must(200, "GET", "/v1/certs/www/acme", nil)["orders"].([]any)); n != orders {
		t.Fatalf("retried during backoff: %d orders, was %d", n, orders)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(notices) != 1 || notices[0].Event != "cert.acme_failed" || notices[0].Cert != "www" || !strings.Contains(notices[0].Text, "1 in a row") {
		t.Fatalf("notices: %+v", notices)
	}
}
