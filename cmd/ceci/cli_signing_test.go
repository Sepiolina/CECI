package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"ceci/internal/pki"
)

// A fake CECI that signs the CSR it gets (or, with swap, a key of its own).
func fakeSigningServer(t *testing.T, swap bool) (*httptest.Server, *map[string]string) {
	t.Helper()
	root, _ := pki.NewRoot("R", time.Hour)
	cs, _ := pki.NewCodesignIntermediate(root, "CS", time.Hour)
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got["path"], got["auth"] = r.URL.Path, r.Header.Get("Authorization")
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		got["ttl"] = in["ttl"]
		csr, err := pki.ParseCSR(in["csr"])
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		pub := csr.PublicKey
		if swap {
			k, _ := pki.GenerateKey(pki.KeyECDSAP256)
			pub = k.Public()
		}
		leaf, err := pki.SignCodesign(cs, pub, pki.SignerRequest{Subject: pki.ServiceURI("ci"), TTL: time.Hour})
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"serial": pki.SerialHex(leaf.SerialNumber), "subject": "ceci://svc/ci",
			"not_after": leaf.NotAfter.UnixMilli(), "certificate": string(pki.EncodeCerts(leaf)), "chain": string(pki.EncodeCerts(cs.Cert, root.Cert))})
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func TestSignCert(t *testing.T) {
	srv, got := fakeSigningServer(t, false)
	out := filepath.Join(t.TempDir(), "signer")
	t.Setenv("CECI_TOKEN", "ceci_test_token")
	if err := cmdSignCert([]string{"--server", srv.URL, "--project", "plant 2", "--ttl", "30m", "--out", out}); err != nil {
		t.Fatal(err)
	}
	if (*got)["path"] != "/v1/projects/plant 2/signing/certs" || (*got)["auth"] != "Bearer ceci_test_token" || (*got)["ttl"] != "30m" {
		t.Fatalf("request: %v", *got)
	}
	certPEM, _ := os.ReadFile(filepath.Join(out, "signer.pem"))
	keyPEM, _ := os.ReadFile(filepath.Join(out, "signer-key.pem"))
	leaf, err := pki.ParseCert(string(certPEM))
	if err != nil {
		t.Fatal(err)
	}
	key, err := pki.ParseKey(keyPEM)
	if err != nil || !pki.KeyMatches(leaf, key) {
		t.Fatal("key and certificate do not match")
	}
	if chain, _ := os.ReadFile(filepath.Join(out, "chain.pem")); strings.Count(string(chain), "BEGIN CERTIFICATE") != 2 {
		t.Fatal("chain.pem")
	}
	if st, _ := os.Stat(filepath.Join(out, "signer-key.pem")); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 { // Windows has no mode bits
		t.Errorf("key mode %v", st.Mode().Perm())
	}

	// A certificate for another key is refused and nothing is written.
	bad, _ := fakeSigningServer(t, true)
	out2 := filepath.Join(t.TempDir(), "signer")
	if err := cmdSignCert([]string{"--server", bad.URL, "--project", "p", "--out", out2}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched certificate: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out2, "signer-key.pem")); err == nil {
		t.Fatal("files written for a mismatched certificate")
	}
	if err := cmdSignCert([]string{"--server", srv.URL, "--out", out2}); err == nil {
		t.Fatal("no project")
	}
	if err := cmdSignCert([]string{"--server", srv.URL, "--project", "p", "--key-type", "rsa-2048", "--out", out2}); err == nil {
		t.Fatal("rsa key type")
	}
}
