package server

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
)

// TestPostQuantumTLS: CECI's HTTPS listeners negotiate a hybrid ML-KEM key
// exchange with clients that support it, and with post_quantum: require they
// refuse clients that cannot.
func TestPostQuantumTLS(t *testing.T) {
	c, _, env := setupFull(t)
	_, _, rootPEM := c.do("GET", "/pki/ca.pem", nil, nil)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(rootPEM) {
		t.Fatal("ca.pem")
	}
	dial := func(addr string, tc *tls.Config) (tls.ConnectionState, error) {
		tc.RootCAs, tc.ServerName = pool, "localhost"
		conn, err := tls.Dial("tcp", addr, tc)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		return conn.ConnectionState(), nil
	}

	addr := strings.TrimPrefix(mtlsServer(t, env, false), "https://")
	st, err := dial(addr, &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if st.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("default client negotiated %v, want X25519MLKEM768", st.CurveID)
	}
	// prefer: an old, classical-only client still connects.
	if st, err = dial(addr, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}); err != nil || st.CurveID != tls.X25519 {
		t.Fatalf("classical client with prefer: %v %v", st.CurveID, err)
	}

	env.cfg.TLS.PostQuantum = "require"
	addr = strings.TrimPrefix(mtlsServer(t, env, false), "https://")
	if st, err = dial(addr, &tls.Config{}); err != nil || st.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("require: %v %v", st.CurveID, err)
	}
	if _, err = dial(addr, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}); err == nil {
		t.Fatal("require accepted a classical-only key exchange")
	}
	if _, err = dial(addr, &tls.Config{MaxVersion: tls.VersionTLS12}); err == nil {
		t.Fatal("require accepted TLS 1.2, which has no post-quantum key exchange")
	}
}

// TestEncryptedAtRest: collections are encrypted unless the operator allows
// otherwise, and /v1/info reports the crypto in use.
func TestEncryptedAtRest(t *testing.T) {
	c, _, env := setupFull(t)
	c.must(400, "POST", "/v1/envs/dev/collections", map[string]any{"name": "plain", "encrypted": false})
	coll := c.must(201, "POST", "/v1/envs/dev/collections", map[string]any{"name": "sealed"})
	if coll["encrypted"] != true {
		t.Fatalf("default collection is not encrypted: %v", coll)
	}
	env.cfg.KV.AllowUnencrypted = true
	c.must(201, "POST", "/v1/envs/dev/collections", map[string]any{"name": "plain", "encrypted": false})

	info := c.must(200, "GET", "/v1/info", nil)
	cr, _ := info["crypto"].(map[string]any)
	if cr == nil || !strings.Contains(cr["at_rest"].(string), "AES-256-GCM") || cr["tls_post_quantum"] != "prefer" {
		t.Fatalf("info crypto: %v", info)
	}
	// Owners see where the key comes from, never its path.
	if info["master_key_source"] != "file" {
		t.Fatalf("master_key_source: %v", info["master_key_source"])
	}
}
