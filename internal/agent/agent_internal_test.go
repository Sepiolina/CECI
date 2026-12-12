package agent

import (
	"crypto/x509"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ceci/internal/pki"
)

func testLeaf(t *testing.T, inter *pki.CA, short bool, ttl time.Duration) []byte {
	t.Helper()
	k, err := pki.GenerateKey(pki.KeyECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pki.Sign(inter, k.Public(), pki.Request{CommonName: "x", Profile: pki.ProfileClient, TTL: ttl, ShortLived: short})
	if err != nil {
		t.Fatal(err)
	}
	return pki.EncodeCerts(leaf)
}

func testCA(t *testing.T) *pki.CA {
	t.Helper()
	root, err := pki.NewRoot("Test Root", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	inter, err := pki.NewIntermediate(root, "Test I", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return inter
}

// shortRenewAt is between 40% and 60% of the lifetime, the same for one
// serial every time, and spread across serials.
func TestShortRenewAt(t *testing.T) {
	nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	seen := map[time.Duration]bool{}
	for i := range 2000 {
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(i*7919 + 1)), NotBefore: nb, NotAfter: nb.Add(10 * time.Hour)}
		at := shortRenewAt(c)
		off := at.Sub(nb)
		if off < 4*time.Hour || off > 6*time.Hour {
			t.Fatalf("serial %d renews at %v", i, off)
		}
		if shortRenewAt(c) != at {
			t.Fatal("not deterministic")
		}
		seen[off] = true
	}
	if len(seen) != 21 { // every percent from 40 to 60
		t.Fatalf("offsets used: %d", len(seen))
	}
}

// identityDue: a short-lived identity follows the jittered half point and
// ignores renew_before; others keep renew_before.
func TestIdentityDue(t *testing.T) {
	inter := testCA(t)
	a := New(&Config{RenewBefore: "10%"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	short, _ := pki.ParseCert(string(testLeaf(t, inter, true, 8*time.Hour)))
	at := shortRenewAt(short)
	if a.identityDue(short, at.Add(-time.Second)) || !a.identityDue(short, at) {
		t.Error("short-lived identity: due at its jittered half point")
	}
	long, _ := pki.ParseCert(string(testLeaf(t, inter, false, 8*time.Hour)))
	if a.identityDue(long, long.NotBefore.Add(6*time.Hour)) || !a.identityDue(long, long.NotAfter.Add(-30*time.Minute)) {
		t.Error("M2 identity: renew_before 10% applies")
	}
}

func TestOnTrustEvent(t *testing.T) {
	inter := testCA(t)
	dir := t.TempDir()
	write := func(sub string, pem []byte) string {
		d := filepath.Join(dir, sub)
		os.MkdirAll(d, 0o700)
		if err := os.WriteFile(filepath.Join(d, "cert.pem"), pem, 0o600); err != nil {
			t.Fatal(err)
		}
		c, _ := pki.ParseCert(string(pem))
		return pki.SerialHex(c.SerialNumber)
	}
	idSerial := write("tls", testLeaf(t, inter, true, 4*time.Hour))
	syncSerial := write("nginx", testLeaf(t, inter, false, 24*time.Hour))
	a := New(&Config{Identity: filepath.Join(dir, "tls"), Certs: []CertSink{
		{Name: "web", Dir: filepath.Join(dir, "nginx")}, {Name: "missing", Dir: filepath.Join(dir, "none")}}},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, tc := range []struct {
		event, data string
		want        wake
	}{
		{"reload", `{}`, wakeSync},
		{"ca.rotated", `{"purpose":"mtls","old_kid":"a","new_kid":"b"}`, wakeRenewIdentity},
		{"ca.rotated", `{}`, wakeRenewIdentity},
		{"ca.rotated", `{"purpose":"codesign"}`, wakeNone},
		{"cert.revoked", `{"serial":"` + syncSerial + `"}`, wakeSync},
		{"cert.revoked", `{"serial":"` + upper(syncSerial) + `"}`, wakeSync},
		{"cert.revoked", `{"serial":"` + idSerial + `"}`, wakeNone}, // logged: renewing cannot help
		{"cert.revoked", `{"serial":"00ff"}`, wakeNone},
		{"cert.revoked", `{"serial":""}`, wakeNone},
		{"cert.revoked", `not json`, wakeNone},
		{"crl.updated", `{}`, wakeNone},
		{"principal.disabled", `{}`, wakeNone},
		{"license.state", `{}`, wakeNone},
	} {
		if got := a.onTrustEvent(tc.event, []byte(tc.data)); got != tc.want {
			t.Errorf("%s %s: %v, want %v", tc.event, tc.data, got, tc.want)
		}
	}
}

// dispatch tracks the resume point: ready sets it on a first connection,
// reload jumps to the newest event, ids move it forward only.
func TestDispatch(t *testing.T) {
	a := New(&Config{Identity: t.TempDir()}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	last := int64(-1)
	a.dispatch("ready", []byte(`{"seq":10}`), "", &last)
	if last != 10 || len(a.wake) != 0 {
		t.Fatalf("ready: last %d", last)
	}
	a.dispatch("crl.updated", []byte(`{}`), "12", &last)
	a.dispatch("crl.updated", []byte(`{}`), "11", &last)
	if last != 12 || len(a.wake) != 0 {
		t.Fatalf("ids: last %d, %d wakes", last, len(a.wake))
	}
	a.dispatch("ready", []byte(`{"seq":40}`), "", &last) // a reconnect keeps the resume point
	if last != 12 {
		t.Fatalf("reconnect: last %d", last)
	}
	a.dispatch("reload", []byte(`{}`), "", &last)
	if last != 40 || len(a.wake) != 1 || <-a.wake != wakeSync {
		t.Fatalf("reload: last %d", last)
	}
	for range 20 { // a full queue drops wakes instead of blocking the stream
		a.dispatch("ca.rotated", []byte(`{}`), "", &last)
	}
	if len(a.wake) != cap(a.wake) {
		t.Fatalf("queued %d", len(a.wake))
	}
}

func upper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'f' {
			b[i] = c - 32
		}
	}
	return string(b)
}
