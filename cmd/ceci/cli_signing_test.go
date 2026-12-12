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

// A fake CECI with four-eyes: POST answers 202, GET answers pending
// `pending` times, then issued (or the given final status).
func fakeFourEyesServer(t *testing.T, pending int, final string) (*httptest.Server, *int) {
	t.Helper()
	root, _ := pki.NewRoot("R", time.Hour)
	cs, _ := pki.NewCodesignIntermediate(root, "CS", time.Hour)
	var csrPEM string
	gets := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "POST" {
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			csrPEM = in["csr"]
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]any{"request": map[string]any{"id": 7, "status": "pending", "expires_at": time.Now().Add(time.Hour).UnixMilli()}})
			return
		}
		if r.URL.Path != "/v1/projects/p/signing/requests/7" {
			http.Error(w, "not found", 404)
			return
		}
		gets++
		req := map[string]any{"id": 7, "status": "pending"}
		if gets > pending {
			req["status"], req["decided_by"], req["decision_note"] = final, "bea", "looks wrong"
			if final == "issued" {
				csr, _ := pki.ParseCSR(csrPEM)
				leaf, _ := pki.SignCodesign(cs, csr.PublicKey, pki.SignerRequest{Subject: pki.ServiceURI("ci"), TTL: time.Hour})
				req["result"], req["certificate"], req["chain"] = pki.SerialHex(leaf.SerialNumber), string(pki.EncodeCerts(leaf)),
					string(pki.EncodeCerts(cs.Cert, root.Cert))
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"request": req})
	}))
	t.Cleanup(srv.Close)
	return srv, &gets
}

func TestSignCertFourEyes(t *testing.T) {
	t.Setenv("CECI_TOKEN", "ceci_test_token")
	defer func(d time.Duration) { pollEvery = d }(pollEvery)
	pollEvery = time.Millisecond

	// Without --wait: the key and the request id are kept, nothing else.
	srv, _ := fakeFourEyesServer(t, 1, "issued")
	out := filepath.Join(t.TempDir(), "signer")
	if err := cmdSignCert([]string{"--server", srv.URL, "--project", "p", "--out", out}); err != nil {
		t.Fatal(err)
	}
	if id, _ := os.ReadFile(filepath.Join(out, "request-id")); strings.TrimSpace(string(id)) != "7" {
		t.Fatalf("request-id %q", id)
	}
	if _, err := os.Stat(filepath.Join(out, "signer.pem")); err == nil {
		t.Fatal("a certificate before approval")
	}
	// --request: still pending, then issued for the kept key.
	if err := cmdSignCert([]string{"--server", srv.URL, "--project", "p", "--out", out, "--request", "7"}); err == nil ||
		!strings.Contains(err.Error(), "still waiting") {
		t.Fatalf("pending: %v", err)
	}
	if err := cmdSignCert([]string{"--server", srv.URL, "--project", "p", "--out", out, "--request", "7"}); err != nil {
		t.Fatal(err)
	}
	certPEM, _ := os.ReadFile(filepath.Join(out, "signer.pem"))
	keyPEM, _ := os.ReadFile(filepath.Join(out, "signer-key.pem"))
	leaf, _ := pki.ParseCert(string(certPEM))
	key, _ := pki.ParseKey(keyPEM)
	if leaf == nil || !pki.KeyMatches(leaf, key) {
		t.Fatal("the fetched certificate is not for the kept key")
	}

	// --wait polls until the decision.
	srv2, gets := fakeFourEyesServer(t, 3, "issued")
	out2 := filepath.Join(t.TempDir(), "signer")
	if err := cmdSignCert([]string{"--server", srv2.URL, "--project", "p", "--out", out2, "--wait"}); err != nil || *gets != 4 {
		t.Fatalf("wait: %v after %d polls", err, *gets)
	}
	if _, err := os.Stat(filepath.Join(out2, "signer.pem")); err != nil {
		t.Fatal(err)
	}
	// A rejection is an error that says who and why.
	srv3, _ := fakeFourEyesServer(t, 0, "rejected")
	err := cmdSignCert([]string{"--server", srv3.URL, "--project", "p", "--out", filepath.Join(t.TempDir(), "s"), "--wait"})
	if err == nil || !strings.Contains(err.Error(), "rejected by bea: looks wrong") {
		t.Fatalf("rejected: %v", err)
	}
	// --wait gives up after --wait-timeout.
	srv4, _ := fakeFourEyesServer(t, 1<<30, "issued")
	err = cmdSignCert([]string{"--server", srv4.URL, "--project", "p", "--out", filepath.Join(t.TempDir(), "s"), "--wait", "--wait-timeout", "5ms"})
	if err == nil || !strings.Contains(err.Error(), "not decided") {
		t.Fatalf("timeout: %v", err)
	}
	// --request without the key made earlier.
	if err := cmdSignCert([]string{"--server", srv.URL, "--project", "p", "--out", t.TempDir(), "--request", "7"}); err == nil {
		t.Fatal("fetched without a key")
	}
}
