package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ceci/internal/attest"
	"ceci/internal/pki"
	"ceci/internal/sigenv"
	"ceci/pkg/verify"
)

func writeTemp(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeReceipts answers receipt lookups; revoked marks them revoked.
func fakeReceipts(t *testing.T, alg, digest, serial string, revoked bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := map[string]any{"id": 41, "digest_alg": alg, "digest": digest, "cert_serial": serial, "revoked_at": nil}
		if revoked {
			rec["revoked_at"], rec["revoke_reason"] = 1, "bad build"
		}
		switch {
		case r.URL.Path == "/v1/projects/plant2/signing/artifacts/41":
			json.NewEncoder(w).Encode(rec)
		case r.URL.Path == "/v1/projects/plant2/signing/artifacts" && r.URL.Query().Get("digest") == alg+":"+digest:
			json.NewEncoder(w).Encode(map[string]any{"artifacts": []any{rec}})
		default:
			http.Error(w, `{"detail":"not found"}`, 404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestVerifyBundlePathB(t *testing.T) {
	t.Setenv("CECI_TOKEN", "ceci_test_token")
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := sigenv.NewEd25519Signer(priv)
	pqKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	pq, _ := sigenv.NewMLDSA65Signer(pqKey)
	digest := strings.Repeat("ab", 32)
	payload, _ := attest.Payload(verify.Attestation{Project: "plant2", Name: "payroll-sync.gigipkg", Version: "3.4.1",
		Digest: verify.AttestationDigest{Alg: "blake3-256", Value: digest}, Signer: "ceci://user/mai", ApprovedBy: "ceci://user/kenji",
		SignedAt: "2026-12-12T00:00:00Z", Receipt: 41, AuditHash: "00"})
	env, _ := attest.Seal(payload, s, pq)
	oneSig, _ := attest.Seal(payload, s)
	keys, _ := json.Marshal(verify.ReleaseKeys{Format: verify.ReleaseKeysFormat, Context: sigenv.ContextArtifact,
		Sets: []verify.ReleaseKeySet{{SetID: s.KeyID(), State: "active", Keys: []sigenv.TrustFileKey{{Alg: sigenv.AlgEd25519,
			KeyID: s.KeyID(), PublicKey: base64.RawURLEncoding.EncodeToString(s.Public()), Required: true},
			{Alg: pq.Alg(), KeyID: pq.KeyID(), PublicKey: base64.RawURLEncoding.EncodeToString(pq.Public()), Required: true}}}}})
	att := writeTemp(t, dir, "a.ceciatt", env)
	kf := writeTemp(t, dir, "release-keys.json", keys)
	run := func(extra ...string) error {
		return cmdVerifyBundle(append([]string{"--digest", "blake3-256:" + digest, "--attestation", att, "--release-keys", kf}, extra...))
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if err := cmdVerifyBundle([]string{"--digest", "blake3-256:" + digest, "--attestation", writeTemp(t, dir, "one.ceciatt", oneSig),
		"--release-keys", kf}); err == nil || !strings.Contains(err.Error(), "missing the required signature by mldsa65:") {
		t.Fatalf("without the ML-DSA-65 signature: %v", err)
	}
	// Upper-case hex on the command line is the same digest.
	if err := cmdVerifyBundle([]string{"--digest", "blake3-256:" + strings.ToUpper(digest), "--attestation", att, "--release-keys", kf}); err != nil {
		t.Fatal(err)
	}
	if err := cmdVerifyBundle([]string{"--digest", "blake3-256:" + strings.Repeat("ac", 32), "--attestation", att, "--release-keys", kf}); err == nil {
		t.Fatal("another digest verified")
	}
	other, _ := json.Marshal(verify.ReleaseKeys{Format: verify.ReleaseKeysFormat, Context: sigenv.ContextArtifact, Sets: []verify.ReleaseKeySet{}})
	if err := cmdVerifyBundle([]string{"--digest", "blake3-256:" + digest, "--attestation", att, "--release-keys",
		writeTemp(t, dir, "none.json", other)}); err == nil || !strings.Contains(err.Error(), "NOT VERIFIED") {
		t.Fatalf("withdrawn key: %v", err)
	}
	// Online: the receipt must exist, match and not be revoked.
	if err := run("--online", fakeReceipts(t, "blake3-256", digest, "", false).URL); err != nil {
		t.Fatal(err)
	}
	if err := run("--online", fakeReceipts(t, "blake3-256", digest, "", true).URL); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked receipt: %v", err)
	}
	if err := run("--online", fakeReceipts(t, "sha-256", digest, "", false).URL); err == nil {
		t.Fatal("a receipt for another digest counted")
	}
	// Usage errors.
	for _, args := range [][]string{
		{"--attestation", att, "--release-keys", kf},
		{"--digest", "blake3-256:" + digest},
		{"--digest", "blake3-256:" + digest, "--attestation", att},
		{"--digest", "blake3-256:" + digest, "--attestation", att, "--release-keys", kf, "--sig", att},
	} {
		if err := cmdVerifyBundle(args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestVerifyBundlePathA(t *testing.T) {
	t.Setenv("CECI_TOKEN", "ceci_test_token")
	dir := t.TempDir()
	root, _ := pki.NewRoot("R", time.Hour)
	cs, _ := pki.NewCodesignIntermediate(root, "CS", time.Hour)
	key, _ := pki.GenerateKey(pki.KeyECDSAP256)
	leaf, err := pki.SignCodesign(cs, key.Public(), pki.SignerRequest{Subject: pki.ServiceURI("ci"), TTL: time.Hour,
		Capabilities: &pki.Capabilities{Subject: "ceci://svc/ci", Project: "plant2"}})
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("5e", 32)
	sig, _ := verify.SignDigest(key, "sha-256", digest)
	serial := pki.SerialHex(leaf.SerialNumber)
	files := map[string]string{
		"sig":  writeTemp(t, dir, "sig.b64", []byte(base64.StdEncoding.EncodeToString(sig)+"\n")),
		"raw":  writeTemp(t, dir, "sig.der", sig),
		"cert": writeTemp(t, dir, "signer.pem", pki.EncodeCerts(leaf)),
		"ca":   writeTemp(t, dir, "codesign-ca.pem", pki.EncodeCerts(cs.Cert)),
		"root": writeTemp(t, dir, "ca.pem", pki.EncodeCerts(root.Cert)),
	}
	clean, _ := pki.CRL(cs, 1, nil, time.Hour)
	revoked, _ := pki.CRL(cs, 2, []pki.Revoked{{Serial: serial, RevokedAt: time.Now()}}, time.Hour)
	files["crl"] = writeTemp(t, dir, "crl.pem", clean)
	files["revoked"] = writeTemp(t, dir, "revoked.pem", revoked)
	args := func(sigKey, crl string, extra ...string) []string {
		a := []string{"--digest", "sha-256:" + digest, "--sig", files[sigKey], "--cert", files["cert"], "--ca", files["ca"], "--root", files["root"]}
		if crl != "" {
			a = append(a, "--crl", files[crl])
		}
		return append(a, extra...)
	}
	for _, a := range [][]string{args("sig", ""), args("raw", ""), args("sig", "crl")} {
		if err := cmdVerifyBundle(a); err != nil {
			t.Fatalf("%v: %v", a, err)
		}
	}
	if err := cmdVerifyBundle(args("sig", "revoked")); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked: %v", err)
	}
	wrong := append([]string{"--digest", "sha-256:" + strings.Repeat("5f", 32)}, args("sig", "")[2:]...)
	if err := cmdVerifyBundle(wrong); err == nil {
		t.Fatal("another digest verified")
	}
	if err := cmdVerifyBundle(args("sig", "", "--online", fakeReceipts(t, "sha-256", digest, serial, false).URL)); err != nil {
		t.Fatal(err)
	}
	if err := cmdVerifyBundle(args("sig", "", "--online", fakeReceipts(t, "sha-256", digest, serial, true).URL)); err == nil {
		t.Fatal("revoked receipt")
	}
	if err := cmdVerifyBundle(args("sig", "", "--online", fakeReceipts(t, "sha-256", digest, "00ff", false).URL)); err == nil ||
		!strings.Contains(err.Error(), "no receipt") {
		t.Fatalf("receipt of another signer: %v", err)
	}
	if err := cmdVerifyBundle([]string{"--digest", "sha-256:" + digest, "--sig", files["sig"], "--cert", files["cert"]}); err == nil {
		t.Fatal("path A without --ca and --root")
	}
}
