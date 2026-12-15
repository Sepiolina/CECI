// Package crypto provides envelope encryption (a master key wraps per-record
// data keys) and password hashing.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const wrapVersion byte = 1

// Key sizes. Everything CECI stores is protected with symmetric 256-bit keys:
// AES-256 keeps about 128 bits of security even against Grover's algorithm,
// which is the post-quantum baseline (NIST PQC guidance, CNSA 2.0). Nothing at
// rest depends on RSA or elliptic curves, which a quantum computer could break.
const (
	KEKSize = 32 // master key (key-encryption key), AES-256
	DEKSize = 32 // per-record data key, AES-256
)

// AtRest describes the at-rest encryption, for /v1/info and `ceci doctor`.
const AtRest = "AES-256-GCM envelope encryption: a fresh 256-bit data key per record, wrapped by the 256-bit master key, bound to the record's path"

var ErrDecrypt = errors.New("decryption failed")

// Keyring holds the key-encryption key (KEK).
type Keyring struct {
	kek cipher.AEAD
	id  string // short fingerprint of the KEK, safe to show
}

// LoadKEK loads the master key from a spec: "file:/path", "env:VAR".
// The key material is 32 random bytes encoded as base64 (or hex).
func LoadKEK(spec string) (*Keyring, error) {
	key, err := LoadKEKBytes(spec)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return NewKeyring(key)
}

// LoadKEKBytes returns the raw master key of a spec. Only offline tools need
// the bytes themselves (ceci kek split); the server uses LoadKEK.
func LoadKEKBytes(spec string) ([]byte, error) {
	var raw string
	switch {
	case strings.HasPrefix(spec, "file:"):
		p := strings.TrimPrefix(spec, "file:")
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read master key: %w (run `ceci init` first?)", err)
		}
		raw = string(b)
	case strings.HasPrefix(spec, "env:"):
		raw = os.Getenv(strings.TrimPrefix(spec, "env:"))
		if raw == "" {
			return nil, fmt.Errorf("master key env var %s is empty", strings.TrimPrefix(spec, "env:"))
		}
	default:
		return nil, errors.New("master_key must be file:/path or env:VAR")
	}
	return decodeKey(strings.TrimSpace(raw))
}

// EncodeKEK is the text form of a master key file (as GenerateKEKFile writes it).
func EncodeKEK(key []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(key) + "\n")
}

func NewKeyring(key []byte) (*Keyring, error) {
	if len(key) != KEKSize {
		return nil, errors.New("master key must be 32 bytes (AES-256)")
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte("ceci-kek-id:"), key...))
	return &Keyring{kek: aead, id: hex.EncodeToString(sum[:4])}, nil
}

func decodeKey(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == KEKSize {
		return b, nil
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == KEKSize {
		return b, nil
	}
	return nil, errors.New("master key must be 32 bytes, base64 or hex encoded")
}

// GenerateKEKFile writes a new random master key to path (mode 0400). It refuses to overwrite.
func GenerateKEKFile(path string) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, EncodeKEK(RandomBytes(KEKSize)), 0o400)
}

// ID returns a short public fingerprint of the master key.
func (k *Keyring) ID() string { return k.id }

// Seal encrypts plaintext with a fresh data key bound to aad (e.g. the
// resource path). It returns the ciphertext and the wrapped data key.
func (k *Keyring) Seal(plaintext, aad []byte) (ct, wrapped []byte, err error) {
	dek := RandomBytes(DEKSize)
	aead, err := newGCM(dek)
	if err != nil {
		return nil, nil, err
	}
	ct = sealWith(aead, plaintext, aad)
	w := sealWith(k.kek, dek, append([]byte("dek:"), aad...))
	wrapped = append([]byte{wrapVersion}, w...)
	return ct, wrapped, nil
}

// Open reverses Seal. aad must match the value used to seal.
func (k *Keyring) Open(ct, wrapped, aad []byte) ([]byte, error) {
	if len(wrapped) < 1 || wrapped[0] != wrapVersion {
		return nil, ErrDecrypt
	}
	dek, err := openWith(k.kek, wrapped[1:], append([]byte("dek:"), aad...))
	if err != nil {
		return nil, err
	}
	if len(dek) != DEKSize { // never decrypt with a weaker key, whatever the database holds
		return nil, ErrDecrypt
	}
	aead, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	return openWith(aead, ct, aad)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealWith(a cipher.AEAD, pt, aad []byte) []byte {
	nonce := RandomBytes(a.NonceSize())
	return a.Seal(nonce, nonce, pt, aad)
}

func openWith(a cipher.AEAD, ct, aad []byte) ([]byte, error) {
	ns := a.NonceSize()
	if len(ct) < ns {
		return nil, ErrDecrypt
	}
	pt, err := a.Open(nil, ct[:ns], ct[ns:], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// RandomToken returns n random bytes encoded as URL-safe base64 without padding.
func RandomToken(n int) string { return base64.RawURLEncoding.EncodeToString(RandomBytes(n)) }

func SHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
