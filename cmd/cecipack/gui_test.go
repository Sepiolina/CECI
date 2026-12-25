package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ceci/internal/pack"
)

type guiClient struct {
	t     *testing.T
	base  string
	token string
}

func (c guiClient) do(method, path string, body, out any) int {
	c.t.Helper()
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(method, c.base+path, strings.NewReader(string(b)))
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("X-Token", c.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			c.t.Fatalf("%s %s: %v in %s", method, path, err, raw)
		}
	}
	return resp.StatusCode
}

func newTestGUI(t *testing.T) (*gui, guiClient) {
	g := &gui{ctx: t.Context(), root: t.TempDir(), token: "secret", quit: func() {}, open: func(string) error { return nil }}
	srv := httptest.NewUnstartedServer(nil)
	srv.Config.Handler = g.handler(srv.Listener.Addr().String())
	srv.Start()
	t.Cleanup(srv.Close)
	return g, guiClient{t, srv.URL, "secret"}
}

func waitJob(t *testing.T, c guiClient) job {
	t.Helper()
	for range 200 {
		var j job
		c.do("GET", "/api/job", nil, &j)
		if j.State != "running" {
			return j
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the build did not end")
	return job{}
}

// TestGUIIsPrivate: only the page that was opened with the token can use the
// builder, under its own address.
func TestGUIIsPrivate(t *testing.T) {
	_, c := newTestGUI(t)
	c.token = "guess"
	for _, p := range []string{"GET /api/start", "POST /api/build", "GET /api/job", "POST /api/show", "POST /api/quit"} {
		m, path, _ := strings.Cut(p, " ")
		if code := c.do(m, path, nil, nil); code != http.StatusForbidden {
			t.Errorf("%s with a wrong token: %d", p, code)
		}
	}
	req, _ := http.NewRequest("GET", c.base+"/", nil)
	req.Host = "evil.example"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("another host name: %d", resp.StatusCode)
	}
	if code := c.do("GET", "/app.js", nil, nil); code != 200 {
		t.Errorf("the page's own files: %d", code)
	}
}

// TestGUIBuild walks the easy path: a server, its address, build, what next.
func TestGUIBuild(t *testing.T) {
	g, c := newTestGUI(t)
	var got pack.Options
	g.build = func(_ context.Context, o pack.Options, p pack.Progress) (*pack.Result, error) {
		got = o
		p(pack.Step{Name: "Pack"}, false, nil)
		p(pack.Step{Name: "Pack"}, true, nil)
		return &pack.Result{Archive: o.Out, Size: 5}, nil
	}
	failed := 0
	g.test = func(_ context.Context, _, _ string, r pack.Report) (*pack.TestResult, error) {
		r(pack.Check{Name: "Start CECI", OK: failed == 0, Detail: "port is busy"})
		return &pack.TestResult{Failed: failed}, nil
	}
	var start struct {
		Places map[string]choices `json:"places"`
	}
	c.do("GET", "/api/start", nil, &start)
	ch := start.Places[pack.PlaceLinux]
	var e struct{ Error, URL string }
	for _, bad := range []string{"", "no spaces", "http://x"} {
		ch.Address = bad
		if code := c.do("POST", "/api/build", ch, &e); code != 400 || e.Error == "" {
			t.Errorf("address %q: %d %q", bad, code, e.Error)
		}
	}
	ch.Address, ch.FeaturesOff = "192.168.1.20", []string{"fleet"}
	if c.do("POST", "/api/check", ch, &e); e.URL != "https://192.168.1.20:8080" {
		t.Errorf("url %q", e.URL)
	}
	if code := c.do("POST", "/api/build", ch, nil); code != 200 {
		t.Fatalf("build: %d", code)
	}
	j := waitJob(t, c)
	if j.State != "done" || len(j.Steps) != 2 || !j.Steps[1].OK || filepath.Base(j.File) != "CECI.tar.gz" {
		t.Fatalf("%+v", j)
	}
	if got.OS != "linux" || got.Runner != pack.RunSystemd || got.Host != "0.0.0.0" || !got.HTTPS || got.Seed || len(got.FeaturesOff) != 1 {
		t.Errorf("options: %+v", got)
	}
	if len(j.Next) != 3 || !strings.HasPrefix(j.Next[0].Command, "scp ") || !strings.Contains(j.Next[1].Command, "YOU@192.168.1.20") {
		t.Errorf("next steps: %+v", j.Next)
	}

	failed = 1
	c.do("POST", "/api/build", ch, nil)
	if j := waitJob(t, c); j.State != "failed" || !strings.Contains(j.Error, "port is busy") {
		t.Errorf("a failed test must fail the build: %+v", j)
	}
}

// TestGUIStop: one build at a time, and Stop ends it.
func TestGUIStop(t *testing.T) {
	g, c := newTestGUI(t)
	g.build = func(ctx context.Context, _ pack.Options, _ pack.Progress) (*pack.Result, error) {
		<-ctx.Done()
		return nil, errors.New("signal: killed")
	}
	here := choicesOf(pack.Easy(pack.PlaceHere))
	if code := c.do("POST", "/api/build", here, nil); code != 200 {
		t.Fatalf("build: %d", code)
	}
	if code := c.do("POST", "/api/build", here, nil); code != 400 {
		t.Errorf("a second build at the same time: %d", code)
	}
	c.do("POST", "/api/cancel", nil, nil)
	if j := waitJob(t, c); j.State != "failed" || strings.Contains(j.Error, "killed") {
		t.Errorf("%+v", j)
	}
}
