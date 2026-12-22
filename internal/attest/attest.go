// Package attest keeps CECI's release keys and signs release attestations
// (RFC-005 section 7.3). Release keys live in signing_keys with purpose
// 'release', in sets of one Ed25519 and one ML-DSA-65 key that sign
// together. They never rotate on a schedule: an attestation must verify
// for as long as the artifact is used, so a rotated set stays published
// ("retiring"); only a withdrawn set (compromise) leaves the published file.
package attest

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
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

	ed25519Only bool // new sets get no ML-DSA-65 key

	mu sync.Mutex // serialises creating, rotating and withdrawing
}

// New returns a release key manager.
func New(st *store.Store, kr *crypto.Keyring, al *audit.Logger) *Keys {
	return &Keys{st: st, kr: kr, audit: al}
}

// SetTrustSink sets where release_keys.rotated events go.
func (k *Keys) SetTrustSink(s trust.Sink) { k.sink = s }

// UseEd25519Only makes new sets without an ML-DSA-65 key, for verifiers that
// cannot check one yet (pki.release_keys: ed25519). Existing sets stay.
func (k *Keys) UseEd25519Only(on bool) { k.ed25519Only = on }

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

// insert creates the next active set and returns its id, the key id of its
// Ed25519 key. A set gets all its keys here and never another one later:
// every attestation must carry a signature by each key of its set.
func (k *Keys) insert(ctx context.Context, tx *store.Tx) (string, error) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	eds, err := sigenv.NewEd25519Signer(edKey)
	if err != nil {
		return "", err
	}
	set, now := eds.KeyID(), store.Now()
	add := func(s sigenv.Signer, pub, seed []byte) error {
		ct, dek, err := k.kr.Seal(seed, aad(s.KeyID()))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO signing_keys(kid, set_id, purpose, alg, public_key, private_enc, dek, state, created_at, activated_at)
			VALUES(?, ?, 'release', ?, ?, ?, ?, 'active', ?, ?)`, s.KeyID(), set, s.Alg(), pub, ct, dek, now, now)
		return err
	}
	if err := add(eds, eds.Public(), edKey.Seed()); err != nil {
		return "", err
	}
	if k.ed25519Only {
		return set, nil
	}
	pqKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return "", err
	}
	pqs, err := sigenv.NewMLDSA65Signer(pqKey)
	if err != nil {
		return "", err
	}
	return set, add(pqs, pqs.Public(), pqKey.Bytes())
}

// Signers returns the active release key set, creating it on first use. An
// attestation needs a signature by each of them.
func (k *Keys) Signers(ctx context.Context) ([]sigenv.Signer, error) {
	if s, err := k.signers(ctx); err == nil {
		return s, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if s, err := k.signers(ctx); err == nil {
		return s, nil
	}
	err := k.st.Tx(ctx, func(tx *store.Tx) error {
		set, err := k.insert(ctx, tx)
		if err != nil {
			return err
		}
		if err := k.announce(ctx, tx, "created", nil); err != nil {
			return err
		}
		return k.audit.LogTx(ctx, tx, audit.Event{Action: "release_key.create", Resource: "release-keys", ActorName: "system",
			ActorKind: "system", Detail: map[string]any{"kid": set}})
	})
	if err != nil {
		return nil, err
	}
	return k.signers(ctx)
}

func (k *Keys) signers(ctx context.Context) ([]sigenv.Signer, error) {
	rows, err := k.st.R.QueryContext(ctx, `SELECT kid, set_id, alg, private_enc, dek FROM signing_keys
		WHERE purpose = 'release' AND state = 'active' ORDER BY alg`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sigenv.Signer
	first := ""
	for rows.Next() {
		var kid, set, alg string
		var ct, dek []byte
		if err := rows.Scan(&kid, &set, &alg, &ct, &dek); err != nil {
			return nil, err
		}
		if first == "" {
			first = set
		} else if set != first {
			// An older CECI rotated only the key it knew.
			return nil, errors.New("the active release keys belong to different sets: rotate the release keys")
		}
		seed, err := k.kr.Open(ct, dek, aad(kid))
		if err != nil {
			return nil, fmt.Errorf("release key %s: %w", kid, err)
		}
		s, err := signerOf(alg, seed)
		if err != nil {
			return nil, fmt.Errorf("release key %s: %w", kid, err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, sql.ErrNoRows
	}
	return out, nil
}

func signerOf(alg string, seed []byte) (sigenv.Signer, error) {
	switch alg {
	case sigenv.AlgEd25519:
		if len(seed) != ed25519.SeedSize {
			return nil, errors.New("wrong seed length")
		}
		return sigenv.NewEd25519Signer(ed25519.NewKeyFromSeed(seed))
	case sigenv.AlgMLDSA65:
		key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
		if err != nil {
			return nil, err
		}
		return sigenv.NewMLDSA65Signer(key)
	}
	return nil, fmt.Errorf("this CECI cannot sign with %s", alg)
}

// announce emits release_keys.rotated with the published key ids and the
// active set's id.
func (k *Keys) announce(ctx context.Context, tx *store.Tx, why string, withdrawn []string) error {
	keys, err := list(ctx, tx, StateActive, StateRetiring)
	if err != nil {
		return err
	}
	kids, active := []string{}, ""
	for _, i := range keys {
		kids = append(kids, i.KID)
		if i.State == StateActive {
			active = i.SetID
		}
	}
	if withdrawn == nil {
		withdrawn = []string{}
	}
	return trust.Emit(ctx, k.sink, tx, trust.ReleaseKeysRotated, map[string]any{"kids": kids, "active": active,
		"withdrawn": withdrawn, "reason": why})
}

// Rotate makes a new active set and returns its id; the old one stays
// published (retiring), so attestations it signed keep verifying.
func (k *Keys) Rotate(ctx context.Context, ev audit.Event, reason string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var set string
	err := k.st.Tx(ctx, func(tx *store.Tx) error {
		old, err := list(ctx, tx, StateActive)
		if err != nil {
			return err
		}
		// The private halves are kept sealed but never used again.
		if _, err := tx.ExecContext(ctx, `UPDATE signing_keys SET state = 'retiring', retire_at = ?
			WHERE purpose = 'release' AND state = 'active'`, store.Now()); err != nil {
			return err
		}
		if set, err = k.insert(ctx, tx); err != nil {
			return err
		}
		if err := k.announce(ctx, tx, "rotated", nil); err != nil {
			return err
		}
		oldSet := ""
		if len(old) > 0 {
			oldSet = old[0].SetID
		}
		ev.Action, ev.Resource, ev.Reason = "release_key.rotate", "release-keys", reason
		ev.Detail = map[string]any{"old": oldSet, "new": set}
		return k.audit.LogTx(ctx, tx, ev)
	})
	return set, err
}

// ErrUnknownKey is returned for a kid that is not a published release key.
var ErrUnknownKey = errors.New("no published release key with that id")

// Withdraw unpublishes the set that kid belongs to (for example after a
// compromise) and wipes its private halves: keys of one set are kept in the
// same place, so they are only trusted together. Attestations it signed
// stop verifying. When it was the active set, a new one takes over.
func (k *Keys) Withdraw(ctx context.Context, ev audit.Event, kid, reason string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.st.Tx(ctx, func(tx *store.Tx) error {
		published, err := list(ctx, tx, StateActive, StateRetiring)
		if err != nil {
			return err
		}
		set := ""
		for _, i := range published {
			if i.KID == kid {
				set = i.SetID
			}
		}
		if set == "" {
			return ErrUnknownKey
		}
		kids, active := []string{}, false
		for _, i := range published {
			if i.SetID == set {
				kids = append(kids, i.KID)
				active = active || i.State == StateActive
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE signing_keys SET state = 'retired', private_enc = x'', dek = x'',
			retire_at = COALESCE(retire_at, ?), expires_at = ? WHERE purpose = 'release' AND set_id = ?`, store.Now(), store.Now(), set); err != nil {
			return err
		}
		next := ""
		if active {
			if next, err = k.insert(ctx, tx); err != nil {
				return err
			}
		}
		if err := k.announce(ctx, tx, "withdrawn", kids); err != nil {
			return err
		}
		ev.Action, ev.Resource, ev.Reason = "release_key.withdraw", "release-keys", reason
		ev.Detail = map[string]any{"set": set, "kids": kids, "new": next}
		return k.audit.LogTx(ctx, tx, ev)
	})
}

// Payload builds the attestation payload bytes (signed exactly as they are,
// decision C5).
func Payload(a verify.Attestation) ([]byte, error) {
	a.V = 1
	return json.Marshal(a)
}

// Seal signs an attestation payload with every signer of a set.
func Seal(payload []byte, signers ...sigenv.Signer) ([]byte, error) {
	return sigenv.Seal(sigenv.ContextArtifact, sigenv.TypeAttestation, payload, signers...)
}
