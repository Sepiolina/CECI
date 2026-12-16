package certs

import (
	"crypto/x509"
	"database/sql"
	"math/big"
	"testing"
	"time"
)

// TestARICertID uses the example of RFC 9773 section 4.1.
func TestARICertID(t *testing.T) {
	leaf := &x509.Certificate{
		AuthorityKeyId: []byte{0x69, 0x88, 0x5B, 0x6B, 0x87, 0x46, 0x40, 0x41, 0xE1, 0xB3, 0x7B, 0x84, 0x7B, 0xA0, 0xAE, 0x2C, 0xDE, 0x01, 0xC8, 0xD4},
		SerialNumber:   big.NewInt(0x87654321),
	}
	id, err := ARICertID(leaf)
	if err != nil || id != "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" {
		t.Fatalf("%q %v", id, err)
	}
	if _, err := ARICertID(&x509.Certificate{SerialNumber: big.NewInt(1)}); err == nil {
		t.Fatal("no AKI accepted")
	}
}

func TestRenewSchedule(t *testing.T) {
	for n, want := range map[int]time.Duration{0: 0, 1: 15 * time.Minute, 2: time.Hour, 3: 4 * time.Hour, 4: 12 * time.Hour, 9: 12 * time.Hour} {
		if got := renewBackoff(n); got != want {
			t.Errorf("backoff(%d) = %v", n, got)
		}
	}
	now := time.Now()
	c := &Cert{NotBefore: now.Add(-30 * 24 * time.Hour).UnixMilli(), NotAfter: now.Add(60 * 24 * time.Hour).UnixMilli()}
	life := 90 * 24 * time.Hour
	for i := 0; i < 50; i++ {
		at := pickRenewAt(c, renewalRow{}, now)
		lo := time.UnixMilli(c.NotBefore).Add(life * 2 / 3)
		if at.Before(lo) || at.After(lo.Add(life/50)) {
			t.Fatalf("no ARI: %v not in [%v, +2%%]", at, lo)
		}
		start, end := now.Add(time.Hour), now.Add(3*time.Hour)
		r := renewalRow{ariStart: sql.NullInt64{Int64: start.UnixMilli(), Valid: true}, ariEnd: sql.NullInt64{Int64: end.UnixMilli(), Valid: true}}
		if at := pickRenewAt(c, r, now); at.Before(start) || at.After(end) {
			t.Fatalf("ARI: %v outside the window", at)
		}
		r.ariStart.Int64, r.ariEnd.Int64 = now.Add(-2*time.Hour).UnixMilli(), now.Add(-time.Hour).UnixMilli()
		if at := pickRenewAt(c, r, now); !at.Equal(now) {
			t.Fatalf("past window: %v", at)
		}
	}
}
