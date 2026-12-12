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

	// Spaces are tolerated; anything else is not a code.
	if _, ok := VerifyTOTP(secret, code[:3]+" "+code[3:], now, 0); !ok {
		t.Fatal("code with a space refused")
	}
	for _, c := range []string{"", "abcdef", "1234567", "0000000000", code + "0", "+" + code[1:]} {
		if _, ok := VerifyTOTP(secret, c, now, 0); ok && c != code {
			t.Fatalf("junk %q accepted", c)
		}
	}
	// Drift window: one step either side, never two.
	for d, want := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		c, _ := TOTPCode(secret, TOTPStep(now)+d)
		if _, ok := VerifyTOTP(secret, c, now, 0); ok != want {
			t.Errorf("step %+d: got %v want %v", d, ok, want)
		}
	}
	// A used step blocks it and every earlier one.
	next, _ := TOTPCode(secret, TOTPStep(now)+1)
	if _, ok := VerifyTOTP(secret, prev, now, TOTPStep(now)+1); ok {
		t.Fatal("older code accepted after a newer one")
	}
	if _, ok := VerifyTOTP(secret, next, now, TOTPStep(now)+1); ok {
		t.Fatal("used code accepted")
	}
	// A broken secret never verifies.
	if _, ok := VerifyTOTP("not base32!", "000000", now, 0); ok {
		t.Fatal("bad secret verified")
	}
}
