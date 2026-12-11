package auth

import (
	"encoding/base32"
	"testing"
	"time"
)

func TestTOTP(t *testing.T) {
	// RFC 6238 appendix B, SHA-1 (8-digit codes there; their last 6 digits).
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"} {
		got, err := TOTPCode(secret, ts/30)
		if err != nil || got != want {
			t.Errorf("t=%d: got %s want %s (%v)", ts, got, want, err)
		}
	}
	now := time.Unix(1111111111, 0)
	code, _ := TOTPCode(secret, TOTPStep(now))
	st, ok := VerifyTOTP(secret, code, now, 0)
	if !ok {
		t.Fatal("current code refused")
	}
	if _, ok := VerifyTOTP(secret, code, now, st); ok {
		t.Fatal("a code was accepted twice")
	}
	prev, _ := TOTPCode(secret, TOTPStep(now)-1)
	if _, ok := VerifyTOTP(secret, prev, now, 0); !ok {
		t.Fatal("30 s of clock drift refused")
	}
	old, _ := TOTPCode(secret, TOTPStep(now)-3)
	if _, ok := VerifyTOTP(secret, old, now, 0); ok {
		t.Fatal("a 90 s old code was accepted")
	}
	if _, ok := VerifyTOTP(secret, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}
	codes, hashes := NewRecoveryCodes(10)
	if len(codes) != 10 || RecoveryHash(codes[3]) != hashes[3] || RecoveryHash(" "+codes[3][:4]+" "+codes[3][5:]) != hashes[3] {
		t.Fatalf("recovery codes: %v", codes)
	}
}
