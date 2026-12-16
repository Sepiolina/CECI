package dnsupd

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

var testKey = &Key{Name: "ceci-acme.", Algorithm: "hmac-sha256", Secret: []byte("0123456789abcdef0123456789abcdef")}

func TestSignVerify(t *testing.T) {
	msg, err := UpdateMessage(0x1234, "example.com", []RR{{Name: "_acme-challenge.example.com", Type: TypeTXT, Class: ClassIN,
		TTL: 60, Data: TXTData("abc")}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	signed, mac, err := Sign(msg, testKey, nil, now)
	if err != nil || len(mac) != 32 {
		t.Fatal(err)
	}
	stripped, mac2, err := Verify(signed, testKey, nil, now)
	if err != nil || string(stripped) != string(msg) || string(mac2) != string(mac) {
		t.Fatalf("verify: %v", err)
	}
	// Tampering, another key, and a skewed clock are refused.
	bad := append([]byte{}, signed...)
	bad[30] ^= 1
	if _, _, err := Verify(bad, testKey, nil, now); err == nil {
		t.Fatal("tampered message verified")
	}
	other := &Key{Name: "ceci-acme.", Secret: []byte("another secret")}
	if _, _, err := Verify(signed, other, nil, now); err == nil {
		t.Fatal("verified with another key")
	}
	if _, _, err := Verify(signed, testKey, nil, now.Add(10*time.Minute)); err == nil || !strings.Contains(err.Error(), "clocks") {
		t.Fatalf("clock skew: %v", err)
	}
	if _, _, err := Sign(msg, &Key{Name: "k", Algorithm: "hmac-md5"}, nil, now); err == nil {
		t.Fatal("md5 accepted")
	}
}

// TestKnownMAC pins the wire format: the MAC below was computed by an
// independent TSIG implementation (miekg/dns v1.1.62) for this exact message.
func TestKnownMAC(t *testing.T) {
	msg, _ := UpdateMessage(0x1234, "example.com.", []RR{{Name: "_acme-challenge.example.com.", Type: TypeTXT, Class: ClassIN,
		TTL: 60, Data: TXTData("abc")}})
	k := &Key{Name: "ceci-acme.", Secret: mustB64("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")}
	_, mac, err := Sign(msg, k, nil, time.Unix(1_800_000_000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(mac); got != knownMAC {
		t.Fatalf("MAC %s, want %s", got, knownMAC)
	}
}

func mustB64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestUpdateAgainstServer(t *testing.T) {
	s, err := NewTestServer("example.com", testKey)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	name := "_acme-challenge.www.example.com"
	if err := AddTXT(ctx, s.Addr, "example.com", testKey, name, "v1", 60); err != nil {
		t.Fatal(err)
	}
	if err := AddTXT(ctx, s.Addr, "example.com", testKey, name, "v2", 60); err != nil {
		t.Fatal(err)
	}
	if got := s.TXT(name); len(got) != 2 {
		t.Fatalf("txt: %v", got)
	}
	if err := DeleteTXT(ctx, s.Addr, "example.com", testKey, name, "v1"); err != nil {
		t.Fatal(err)
	}
	if got := s.TXT(name); len(got) != 1 || got[0] != "v2" {
		t.Fatalf("after delete: %v", got)
	}
	// Wrong zone, unsigned and wrongly signed updates are refused.
	if err := AddTXT(ctx, s.Addr, "example.org", testKey, name, "x", 60); err == nil || !strings.Contains(err.Error(), "NOTZONE") {
		t.Fatalf("wrong zone: %v", err)
	}
	if err := AddTXT(ctx, s.Addr, "example.com", nil, name, "x", 60); err == nil || !strings.Contains(err.Error(), "REFUSED") {
		t.Fatalf("unsigned: %v", err)
	}
	if err := AddTXT(ctx, s.Addr, "example.com", &Key{Name: "ceci-acme.", Secret: []byte("nope")}, name, "x", 60); err == nil ||
		!strings.Contains(err.Error(), "NOTAUTH") {
		t.Fatalf("bad key: %v", err)
	}
	// Long values span several character strings and come back whole.
	long := strings.Repeat("a", 300)
	if TXTStrings(TXTData(long)) != long {
		t.Fatal("long TXT")
	}
}

const knownMAC = "9619954322bfb888851f39a728d2d3edb8e97ec06a3d7d4045311a4e626c9e34"
