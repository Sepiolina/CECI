package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"

	"ceci/internal/store"
)

// The backups in the folder can have a password too. Scheduled backups run
// with nobody there to type it, so it is an age key pair instead of a chosen
// word: CECI stores the public half, which only encrypts, and the owner keeps
// the private half, which is "the backup password". It is never stored.

const passwordKey = "backup.password"

const agePasswordPrefix = "AGE-SECRET-KEY-PQ-1"

// Password describes the password new backups are encrypted with.
type Password struct {
	// ID tells passwords apart without giving anything away.
	ID        string `json:"id"`
	Since     int64  `json:"since"`
	Recipient string `json:"recipient"`
}

// NewPassword makes a backup password. Nothing uses it until SetPassword.
func NewPassword() (password, id string, err error) {
	k, err := age.GenerateHybridIdentity()
	if err != nil {
		return "", "", err
	}
	return k.String(), passwordID(k.Recipient().String()), nil
}

func passwordID(recipient string) string {
	h := sha256.Sum256([]byte(recipient))
	return hex.EncodeToString(h[:4])
}

// SetPassword encrypts backups from now on so that only password opens them.
// Of the password itself nothing is kept.
func (m *Manager) SetPassword(ctx context.Context, password string) (Password, error) {
	k, err := age.ParseHybridIdentity(strings.TrimSpace(password))
	if err != nil {
		return Password{}, errors.New("this is not a backup password made by CECI")
	}
	p := Password{Since: store.Now(), Recipient: k.Recipient().String()}
	p.ID = passwordID(p.Recipient)
	b, err := json.Marshal(p)
	if err != nil {
		return Password{}, err
	}
	return p, store.SetSetting(ctx, m.st.W, passwordKey, string(b))
}

// ClearPassword makes new backups without a password again.
func (m *Manager) ClearPassword(ctx context.Context) error {
	return store.SetSetting(ctx, m.st.W, passwordKey, "")
}

// CurrentPassword returns what new backups are encrypted with, nil for nothing.
func (m *Manager) CurrentPassword(ctx context.Context) (*Password, error) {
	v, err := store.GetSetting(ctx, m.st.R, passwordKey)
	if errors.Is(err, store.ErrNotFound) || err == nil && v == "" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p Password
	if err := json.Unmarshal([]byte(v), &p); err != nil {
		return nil, fmt.Errorf("damaged backup password setting: %w", err)
	}
	return &p, nil
}

// encryptFile writes src encrypted for p to the new file dst.
func encryptFile(src, dst string, p *Password) (err error) {
	rcp, err := age.ParseHybridRecipient(p.Recipient)
	if err != nil {
		return fmt.Errorf("damaged backup password setting: %w", err)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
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
	w, err := age.Encrypt(out, rcp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, in); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return out.Sync()
}
