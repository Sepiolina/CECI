package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ceci/internal/sigenv"
)

func TestLicenseVerifyOffline(t *testing.T) {
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := sigenv.NewEd25519Signer(priv)
	tf, _ := json.Marshal(sigenv.TrustFile{Format: sigenv.TrustFormat, Context: sigenv.ContextLicense, Keys: []sigenv.TrustFileKey{{
		Alg: sigenv.AlgEd25519, KeyID: s.KeyID(), PublicKey: base64.RawURLEncoding.EncodeToString(s.Public()), Required: true}}})
	keys := filepath.Join(dir, "vendor-keys.json")
	os.WriteFile(keys, tf, 0o600)
	now := time.Now().UTC()
	p, _ := json.Marshal(map[string]any{"v": 1, "license_id": "LIC-CLI", "customer": map[string]any{"name": "X"},
		"issued_at": now.Format(time.RFC3339), "not_before": now.Format(time.RFC3339),
		"not_after": now.AddDate(1, 0, 0).Format(time.RFC3339), "grace_period_days": 7, "features": []string{"feature:fleet"}})
	env, _ := sigenv.Seal(sigenv.ContextLicense, sigenv.TypeLicense, p, s)
	file := filepath.Join(dir, "x.cecilic")
	os.WriteFile(file, env, 0o600)

	var out bytes.Buffer
	if err := runLicense([]string{"verify", file, "--keys", keys, "--config", filepath.Join(dir, "none.yaml")}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "VALID: signed by "+s.KeyID()) || !strings.Contains(out.String(), "state now:  active") {
		t.Fatalf("output: %s", out.String())
	}
	env[len(env)/3] ^= 1
	os.WriteFile(file, env, 0o600)
	if err := runLicense([]string{"verify", file, "--keys", keys}, &out); err == nil || !strings.Contains(err.Error(), "NOT VALID") {
		t.Fatalf("tampered: %v", err)
	}
	if err := runLicense([]string{"bogus"}, &out); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("usage: %v", err)
	}
}
