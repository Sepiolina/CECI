package backup

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"filippo.io/age"

	"ceci/internal/store"
)

// ProtectedExt is added to the name of a password-protected backup. The file
// is in the age format (age-encryption.org), so `age -d` opens it as well.
const ProtectedExt = ".age"

// MinPassword is the shortest password a backup can be protected with.
const MinPassword = 10

const (
	ageMagic = "age-encryption.org/"
	// scrypt cost, as a power of two: about 128 MB and half a second.
	scryptLogN    = 17
	maxScryptLogN = 20 // most a file may ask for when it is opened
)

// ErrPassword means a protected backup does not open with the password.
var ErrPassword = errors.New("wrong password for this backup")

// deriving lets one password be processed at a time, as each needs memory.
var deriving sync.Mutex

// Open opens a backup in the folder by the name List shows.
func (m *Manager) Open(name string) (*os.File, File, error) {
	list, err := m.List()
	if err != nil {
		return nil, File{}, err
	}
	for _, f := range list {
		if f.Name != name {
			continue
		}
		path := filepath.Join(m.cfg.Dir, f.Name)
		if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
			break
		}
		fh, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) { // removed by a newer backup meanwhile
			break
		}
		return fh, f, err
	}
	return nil, File{}, store.ErrNotFound
}

// Protect returns a writer that encrypts to w with the password. Close
// finishes the file; without it the file does not open.
func Protect(w io.Writer, password string) (io.WriteCloser, error) {
	if len(password) < MinPassword {
		return nil, fmt.Errorf("the password must be at least %d characters", MinPassword)
	}
	rcp, err := age.NewScryptRecipient(password)
	if err != nil {
		return nil, err
	}
	rcp.SetWorkFactor(scryptLogN)
	deriving.Lock()
	defer deriving.Unlock()
	return age.Encrypt(w, rcp)
}

// IsProtected reports whether the file at path is password-protected.
func IsProtected(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	head := make([]byte, len(ageMagic))
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false, err
	}
	return strings.HasPrefix(string(head[:n]), ageMagic), nil
}

// identity turns a password into what opens the file: a backup password made
// by CECI, or one that was chosen for a download.
func identity(password string) (age.Identity, error) {
	if p := strings.TrimSpace(password); strings.HasPrefix(p, agePasswordPrefix) {
		return age.ParseHybridIdentity(p)
	}
	id, err := age.NewScryptIdentity(password)
	if err != nil {
		return nil, err
	}
	id.SetMaxWorkFactor(maxScryptLogN)
	return id, nil
}

// Unprotect decrypts the protected backup src into the new file dst, which
// only its owner can read. It leaves no dst behind when it fails.
func Unprotect(src, dst, password string) (err error) {
	id, err := identity(password)
	if err != nil {
		return ErrPassword
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	r, err := age.Decrypt(in, id)
	var noMatch *age.NoIdentityMatchError
	if errors.As(err, &noMatch) {
		return ErrPassword
	}
	if err != nil {
		return fmt.Errorf("open the protected backup: %w", err)
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(dst)
		}
	}()
	if _, err := io.Copy(out, r); err != nil {
		return fmt.Errorf("the protected backup is damaged or incomplete: %w", err)
	}
	return nil
}
