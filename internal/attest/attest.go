// Package attest keeps CECI's release keys and signs release attestations
// (RFC-005 section 7.3). Release keys live in signing_keys with purpose
// 'release'. They never rotate on a schedule: an attestation must verify
// for as long as the artifact is used, so a rotated key stays published
// ("retiring"); only a withdrawn key (compromise) leaves the published file.
package attest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"ceci/internal/audit"
	"ceci/internal/crypto"
	"ceci/internal/sigenv"
	"ceci/internal/store"
	"ceci/internal/trust"
	"ceci/pkg/verify"
)

// Key states (signing_keys.state) as release keys use them.
const (
	StateActive   = "active"   // signs new attestations
	StateRetiring = "retiring" // rotated out: published, no longer signs
	StateRetired  = "retired"  // withdrawn: unpublished, private key wiped
)

// Keys manages the release keys.
type Keys struct {
	st    *store.Store
	kr    *crypto.Keyring
	audit *audit.Logger
	sink  trust.Sink

	mu sync.Mutex // serialises creating, rotating and withdrawing
}

// New returns a release key manager.
func New(st *store.Store, kr *crypto.Keyring, al *audit.Logger) *Keys {
	return &Keys{st: st, kr: kr, audit: al}
}

// SetTrustSink sets where release_keys.rotated events go.
func (k *Keys) SetTrustSink(s trust.Sink) { k.sink = s }

func aad(kid string) []byte { return []byte("signing_keys/" + kid) }

// KeyInfo is the public view of a release key.
type KeyInfo struct {
	KID       string `json:"kid"`
	SetID     string `json:"set_id"`
	Alg       string `json:"alg"`
	State     string `json:"state"`
	PublicKey string `json:"public_key"` // base64url
	CreatedAt int64  `json:"created_at"`
	RetiredAt *int64 `json:"retired_at"`
}

// List returns every release key, newest first.
func (k *Keys) List(ctx context.Context) ([]KeyInfo, error) { return list(ctx, k.st.R) }

func list(ctx context.Context, q store.Querier, states ...string) ([]KeyInfo, error) {
	query := `SELECT kid, set_id, alg, state, public_key, created_at, retire_at FROM signing_keys WHERE purpose = 'release'`
	args := []any{}
	if len(states) > 0 {
		query += " AND state IN (?" + strings.Repeat(",?", len(states)-1) + ")"
		for _, s := range states {
			args = append(args, s)
		}
	}
	rows, err := q.QueryContext(ctx, query+" ORDER BY created_at DESC, kid", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KeyInfo{}
	for rows.Next() {
		var i KeyInfo
		var pub []byte
		if err := rows.Scan(&i.KID, &i.SetID, &i.Alg, &i.State, &pub, &i.CreatedAt, &i.RetiredAt); err != nil {
			return nil, err
		}
		i.PublicKey = base64.RawURLEncoding.EncodeToString(pub)
		out = append(out, i)
	}
	return out, rows.Err()
}

// File is /pki/release-keys.json: the active and retiring sets.
func (k *Keys) File(ctx context.Context) ([]byte, error) {
	keys, err := list(ctx, k.st.R, StateActive, StateRetiring)
	if err != nil {
		return nil, err
	}
	f := verify.ReleaseKeys{Format: verify.ReleaseKeysFormat, Context: sigenv.ContextArtifact, Sets: []verify.ReleaseKeySet{}}
	idx := map[string]int{}
	for _, i := range keys {
		n, ok := idx[i.SetID]
		if !ok {
			n = len(f.Sets)
			idx[i.SetID] = n
			f.Sets = append(f.Sets, verify.ReleaseKeySet{SetID: i.SetID, State: i.State,
				CreatedAt: time.UnixMilli(i.CreatedAt).UTC().Format(time.RFC3339)})
		}
		f.Sets[n].Keys = append(f.Sets[n].Keys, sigenv.TrustFileKey{Alg: i.Alg, KeyID: i.KID, PublicKey: i.PublicKey, Required: true})
	}
	return json.MarshalIndent(f, "", "  ")
}

// insert creates an active Ed25519 release key; its set is itself (a
// second algorithm later joins the set with the same set_id).
func (k *Keys) insert(ctx context.Context, tx *store.Tx) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	s, _ := sigenv.NewEd25519Signer(priv)
	kid := s.KeyID()
	ct, dek, err := k.kr.Seal(priv.Seed(), aad(kid))
	if err != nil {
		return "", err
	}
	now := store.Now()
	_, err = tx.ExecContext(ctx, `INSERT INTO signing_keys(kid, set_id, purpose, alg, public_key, private_enc, dek, state, created_at, activated_at)
		VALUES(?, ?, 'release', ?, ?, ?, ?, 'active', ?, ?)`, kid, kid, sigenv.AlgEd25519, []byte(pub), ct, dek, now, now)
	return kid, err
}

// Signer returns the active release key, creating it on first use.
func (k *Keys) Signer(ctx context.Context) (sigenv.Signer, error) {
	if s, err := k.signer(ctx); err == nil {
		return s, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if s, err := k.signer(ctx); err == nil {
		return s, nil
	}
	err := k.st.Tx(ctx, func(tx *store.Tx) error {
		kid, err := k.insert(ctx, tx)
		if err != nil {
			return err
		}
		if err := k.announce(ctx, tx, "created", nil); err != nil {
			return err
		}
		return k.audit.LogTx(ctx, tx, audit.Event{Action: "release_key.create", Resource: "release-keys", ActorName: "system",
			ActorKind: "system", Detail: map[string]any{"kid": kid}})
	})
	if err != nil {
		return nil, err
	}
	return k.signer(ctx)
}

func (k *Keys) signer(ctx context.Context) (sigenv.Signer, error) {
	var kid string
	var ct, dek []byte
	if err := k.st.R.QueryRowContext(ctx, `SELECT kid, private_enc, dek FROM signing_keys
		WHERE purpose = 'release' AND alg = ? AND state = 'active'`, sigenv.AlgEd25519).Scan(&kid, &ct, &dek); err != nil {
		return nil, err
	}
	seed, err := k.kr.Open(ct, dek, aad(kid))
	if err != nil {
		return nil, fmt.Errorf("release key %s: %w", kid, err)
	}
	return sigenv.NewEd25519Signer(ed25519.NewKeyFromSeed(seed))
}

// announce emits release_keys.rotated with the published key ids.
func (k *Keys) announce(ctx context.Context, tx *store.Tx, why string, withdrawn []string) error {
	keys, err := list(ctx, tx, StateActive, StateRetiring)
	if err != nil {
		return err
	}
	kids, active := []string{}, ""
	for _, i := range keys {
		kids = append(kids, i.KID)
		if i.State == StateActive {
			active = i.KID
		}
	}
	if withdrawn == nil {
		withdrawn = []string{}
	}
	return trust.Emit(ctx, k.sink, tx, trust.ReleaseKeysRotated, map[string]any{"kids": kids, "active": active,
		"withdrawn": withdrawn, "reason": why})
}

// Rotate makes a new active key; the old one stays published (retiring),
// so attestations it signed keep verifying.
func (k *Keys) Rotate(ctx context.Context, ev audit.Event, reason string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var kid string
	err := k.st.Tx(ctx, func(tx *store.Tx) error {
		var old string
		err := tx.QueryRowContext(ctx, "SELECT kid FROM signing_keys WHERE purpose = 'release' AND state = 'active'").Scan(&old)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if old != "" {
			// The private half is kept sealed but never used again.
			if _, err := tx.ExecContext(ctx, "UPDATE signing_keys SET state = 'retiring', retire_at = ? WHERE kid = ?", store.Now(), old); err != nil {
				return err
			}
		}
		if kid, err = k.insert(ctx, tx); err != nil {
			return err
		}
		if err := k.announce(ctx, tx, "rotated", nil); err != nil {
			return err
		}
		ev.Action, ev.Resource, ev.Reason = "release_key.rotate", "release-keys", reason
		ev.Detail = map[string]any{"old": old, "new": kid}
		return k.audit.LogTx(ctx, tx, ev)
	})
	return kid, err
}

// ErrUnknownKey is returned for a kid that is not a published release key.
var ErrUnknownKey = errors.New("no published release key with that id")

// Withdraw unpublishes a release key (for example after a compromise) and
// wipes its private half. Attestations it signed stop verifying. When it
// was the active key, a new one takes over.
func (k *Keys) Withdraw(ctx context.Context, ev audit.Event, kid, reason string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.st.Tx(ctx, func(tx *store.Tx) error {
		var state string
		err := tx.QueryRowContext(ctx, "SELECT state FROM signing_keys WHERE purpose = 'release' AND kid = ?", kid).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) || state == StateRetired {
			return ErrUnknownKey
		} else if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE signing_keys SET state = 'retired', private_enc = x'', dek = x'',
			retire_at = COALESCE(retire_at, ?), expires_at = ? WHERE kid = ?`, store.Now(), store.Now(), kid); err != nil {
			return err
		}
		next := ""
		if state == StateActive {
			if next, err = k.insert(ctx, tx); err != nil {
				return err
			}
		}
		if err := k.announce(ctx, tx, "withdrawn", []string{kid}); err != nil {
			return err
		}
		ev.Action, ev.Resource, ev.Reason = "release_key.withdraw", "release-keys", reason
		ev.Detail = map[string]any{"kid": kid, "new": next}
		return k.audit.LogTx(ctx, tx, ev)
	})
}

// Payload builds the attestation payload bytes (signed exactly as they are,
// decision C5).
func Payload(a verify.Attestation) ([]byte, error) {
	a.V = 1
	return json.Marshal(a)
}

// Seal signs an attestation payload with s.
func Seal(payload []byte, s sigenv.Signer) ([]byte, error) {
	return sigenv.Seal(sigenv.ContextArtifact, sigenv.TypeAttestation, payload, s)
}
