package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

type sseEvent struct {
	name string
	data map[string]any
}

// stream opens an SSE stream and delivers its events on a channel.
func stream(t *testing.T, cl *client, path string) <-chan sseEvent {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, "GET", cl.base+path, nil)
	if cl.token != "" {
		req.Header.Set("Authorization", "Bearer "+cl.token)
	}
	resp, err := cl.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream %s: %d %s", path, resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	ch := make(chan sseEvent, 100)
	go func() {
		defer resp.Body.Close()
		sc := bufio.NewScanner(resp.Body)
		var ev sseEvent
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "event: "):
				ev.name = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				_ = json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev.data)
			case line == "" && ev.name != "":
				ch <- ev
				ev = sseEvent{}
			}
		}
	}()
	if e := next(t, ch); e.name != "ready" {
		t.Fatalf("first event %q", e.name)
	}
	return ch
}

func next(t *testing.T, ch <-chan sseEvent) sseEvent {
	t.Helper()
	select {
	case e := <-ch:
		return e
	case <-time.After(3 * time.Second):
		t.Fatal("no event within 3s")
	}
	return sseEvent{}
}

func none(t *testing.T, ch <-chan sseEvent) {
	t.Helper()
	select {
	case e := <-ch:
		t.Fatalf("unexpected event %s %v", e.name, e.data)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestLiveUpdates(t *testing.T) {
	c, _, env := setupFull(t)
	base := "/v1/envs/dev"
	c.must(201, "POST", base+"/collections", map[string]any{"name": "flags", "mode": "mixed"})
	kv := base + "/kv/flags/"
	newClient := func(name, role string) *client {
		pr := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": name,
			"bindings": []map[string]string{{"role": role, "scope": "proj/default/env/dev/**"}}})
		tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": pr["id"], "name": "t"})
		return &client{t: t, base: c.base, hc: &http.Client{}, token: tok["token"].(string)}
	}
	alice, bob := newClient("alice", "editor"), newClient("bob", "editor")

	aw := stream(t, alice, base+"/kv/flags?watch=1")
	bw := stream(t, bob, base+"/kv/flags?watch=1&values=1")

	// A put reaches both; only the values=1 stream carries the value.
	c.must(201, "PUT", kv+"dark-mode", map[string]any{"value": true, "labels": map[string]string{"team": "web"}})
	e := next(t, aw)
	if e.name != "put" || e.data["key"] != "dark-mode" || e.data["rev"].(float64) != 1 || e.data["value"] != nil {
		t.Fatalf("alice put: %v", e)
	}
	if e = next(t, bw); e.data["value"] != true {
		t.Fatalf("bob put with value: %v", e)
	}

	// A private key reaches its owner only.
	bob.must(201, "PUT", kv+"bob-only", map[string]any{"value": 1, "access": "private"})
	if e = next(t, bw); e.data["key"] != "bob-only" {
		t.Fatalf("owner did not get own private key: %v", e)
	}
	none(t, aw)

	// Delete and expiry.
	c.must(204, "DELETE", kv+"dark-mode", nil)
	for _, ch := range []<-chan sseEvent{aw, bw} {
		if e = next(t, ch); e.name != "delete" || e.data["key"] != "dark-mode" {
			t.Fatalf("delete: %v", e)
		}
	}
	c.must(201, "PUT", kv+"session", map[string]any{"value": 1, "ttl": 1})
	next(t, aw)
	next(t, bw)
	time.Sleep(1100 * time.Millisecond)
	if n := env.srv.sweepOnce(context.Background()); n != 1 {
		t.Fatalf("swept %d", n)
	}
	if e = next(t, aw); e.name != "expire" || e.data["key"] != "session" {
		t.Fatalf("expire: %v", e)
	}
	next(t, bw)

	// Row-level security applies to events at once when the policy changes.
	c.must(200, "PATCH", base+"/collections/flags", map[string]any{"rls": map[string]string{"read": `row.key.startsWith("public-")`}})
	c.must(201, "PUT", kv+"secret-x", map[string]any{"value": 1})
	c.must(201, "PUT", kv+"public-x", map[string]any{"value": 1})
	if e = next(t, aw); e.data["key"] != "public-x" {
		t.Fatalf("RLS let through: %v", e)
	}
	next(t, bw)

	// Other collections do not leak into this stream.
	c.must(201, "POST", base+"/collections", map[string]any{"name": "other"})
	c.must(201, "PUT", base+"/kv/other/x", map[string]any{"value": 1})
	none(t, aw)

	// The project stream: config changes without content, KV changes too.
	pe := stream(t, alice, "/v1/projects/default/events")
	c.must(201, "PUT", base+"/configs/app.env", map[string]any{"content": "TOKEN=top-secret\n"})
	if e = next(t, pe); e.name != "config" || e.data["name"] != "app.env" || e.data["version"].(float64) != 1 {
		t.Fatalf("config event: %v", e)
	}
	b, _ := json.Marshal(e.data)
	if strings.Contains(string(b), "top-secret") {
		t.Fatal("config event carries content")
	}
	// Prod configs are not visible to alice (bound to dev only).
	c.must(201, "PUT", "/v1/envs/prod/configs/app.env", map[string]any{"content": "X=1\n", "reason": "t"})
	none(t, pe)

	// Network policy: a stream from an address the env no longer allows gets nothing more.
	c.must(200, "PATCH", "/v1/envs/dev", map[string]any{"network_policy": map[string]any{"allow_cidrs": []string{"10.0.0.0/8"}}})
	if code, _, b := c.do("PUT", kv+"public-y", map[string]any{"value": 1}, map[string]string{"X-Forwarded-For": "10.1.1.1"}); code != 201 {
		t.Fatalf("write from an allowed address: %d %s", code, b)
	}
	none(t, aw)
}
