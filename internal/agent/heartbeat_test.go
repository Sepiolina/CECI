package agent

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"ceci/internal/config"
	"ceci/internal/pki"
)

// TestHeartbeat: the agent reports itself on every check; an older CECI
// without the endpoint (404) is not asked again.
func TestHeartbeat(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	status := 200
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/v1/agent/heartbeat" || r.Method != "POST" {
			http.Error(w, "unexpected", 500)
			return
		}
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		got = append(got, b)
		w.WriteHeader(status)
		io.WriteString(w, `{"host_id":1}`)
	}))
	defer srv.Close()

	// An identity folder: any client certificate; ca.pem trusts the test server.
	dir := t.TempDir()
	inter := testCA(t)
	k, _ := pki.GenerateKey(pki.KeyECDSAP256)
	leaf, _ := pki.Sign(inter, k.Public(), pki.Request{CommonName: "x", Profile: pki.ProfileClient, TTL: time.Hour})
	keyPEM, _ := pki.EncodeKey(k)
	os.WriteFile(filepath.Join(dir, "cert.pem"), pki.EncodeCerts(leaf), 0o600)
	os.WriteFile(filepath.Join(dir, "key.pem"), keyPEM, 0o600)
	os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)

	a := New(&Config{Server: srv.URL, Identity: dir, CheckEvery: config.Duration(5 * time.Minute)}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	a.Version = "1.2.3"
	ctx := context.Background()
	a.heartbeat(ctx)
	host, _ := os.Hostname()
	mu.Lock()
	if len(got) != 1 || got[0]["agent_version"] != "1.2.3" || got[0]["os"] != runtime.GOOS || got[0]["arch"] != runtime.GOARCH ||
		got[0]["hostname"] != host || got[0]["check_every_s"].(float64) != 300 || got[0]["uptime_s"].(float64) < 0 {
		t.Fatalf("heartbeat: %v", got)
	}
	status = 500
	mu.Unlock()
	a.heartbeat(ctx) // an error is logged, heartbeats stay on
	mu.Lock()
	status = 404
	mu.Unlock()
	a.heartbeat(ctx)
	a.heartbeat(ctx)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 3 || !a.noHeartbeat {
		t.Fatalf("after 404: %d heartbeats", len(got))
	}
}
