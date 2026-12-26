package crypto

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"golang.org/x/crypto/argon2"
)

// argon2id parameters (OWASP recommendation: m=19 MiB, t=2, p=1).
const (
	argonMem  = 19 * 1024
	argonTime = 2
	argonPar  = 1
	argonLen  = 32
)

// turns limits how many passwords are checked at the same time: each check
// needs argonMem of memory and a CPU core, and anyone can ask for one.
var turns = make(chan struct{}, max(2, runtime.NumCPU()))

func takeTurn() (done func()) {
	turns <- struct{}{}
	return func() { <-turns }
}

// HashPassword returns an encoded argon2id hash.
func HashPassword(pw string) string {
	salt := RandomBytes(16)
	h := argon2.IDKey([]byte(pw), salt, argonTime, argonMem, argonPar, argonLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMem, argonTime, argonPar,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(h))
}

// VerifyPassword checks pw against an encoded argon2id hash.
func VerifyPassword(encoded, pw string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("unsupported hash")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, err
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	defer takeTurn()()
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// DummyVerify burns the same time as a real check, to avoid user enumeration by timing.
func DummyVerify(pw string) {
	defer takeTurn()()
	argon2.IDKey([]byte(pw), make([]byte, 16), argonTime, argonMem, argonPar, argonLen)
}
