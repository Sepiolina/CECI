// Package tokens signs the short-lived JWTs that services mint for
// downstream services (POST /v1/auth/token) and manages the keys that sign
// them (RFC-005 sections 6.2, 6.4 and 6.6).
package tokens

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"ceci/internal/audit"
	"ceci/internal/crypto"
	"ceci/internal/store"
	"ceci/internal/trust"
)

const (
	// AlgEd25519 is the only algorithm so far (JWT alg EdDSA, RFC 8037).
	AlgEd25519 = "Ed25519"
	// PublishAhead: a new key is in the JWKS this long before it signs, so a
	// verifier that refreshes daily never meets an unknown kid.
	PublishAhead = 24 * time.Hour
	// MaxTTL caps every token, whatever an audience allows.
	MaxTTL = time.Hour
	// RetireGrace: a key that stopped signing stays in the JWKS this long,
	// so every token it signed can still be verified.
	RetireGrace = MaxTTL + time.Hour
	// DefaultRotateEvery is used when the configuration has no value.
	DefaultRotateEvery = 7 * 24 * time.Hour
)

// Key states.
const (
	StateNext     = "next"
	StateActive   = "active"
	StateRetiring = "retiring"
	StateRetired  = "retired"
)

// JWKSRotated is the trust event sent when the published key set or the
// signing key changes (RFC-005 section 8.2).
const JWKSRotated = "jwks.rotated"

// ErrNoKey means there is no active key (Tick has not run).
var ErrNoKey = errors.New("no active JWT signing key")

// Keys manages the instance's JWT signing keys in signing_keys.
type Keys struct {
	st          *store.Store
	kr          *crypto.Keyring
	audit       *audit.Logger
	sink        trust.Sink
	rotateEvery time.Duration
	now         func() time.Time

	mu     sync.Mutex
	cached struct {
		kid  string
		priv ed25519.PrivateKey
	}
}

// NewKeys returns a key manager. rotateEvery 0 means DefaultRotateEvery.
func NewKeys(st *store.Store, kr *crypto.Keyring, al *audit.Logger, rotateEvery time.Duration) *Keys {
	if rotateEvery <= 0 {
		rotateEvery = DefaultRotateEvery
	}
	return &Keys{st: st, kr: kr, audit: al, rotateEvery: rotateEvery, now: time.Now}
}

// SetTrustSink sets where jwks.rotated events go.
func (k *Keys) SetTrustSink(s trust.Sink) { k.sink = s }

// SetClock replaces the clock (tests).
func (k *Keys) SetClock(now func() time.Time) { k.now = now }

// KID is base64url(SHA-256(public key)) cut to 22 characters (132 bits).
func KID(pub []byte) string {
	h := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(h[:])[:22]
}

// KeyInfo is the public view of a signing key.
type KeyInfo struct {
	KID         string `json:"kid"`
	Alg         string `json:"alg"`
	State       string `json:"state"`
	CreatedAt   int64  `json:"created_at"`
	ActivatedAt *int64 `json:"activated_at"`
	RetireAt    *int64 `json:"retire_at"`
	ExpiresAt   *int64 `json:"expires_at"`
	publicKey   []byte
}

func (k *Keys) list(ctx context.Context, q store.Querier, states ...string) ([]KeyInfo, error) {
	sqlq := `SELECT kid, alg, state, created_at, activated_at, retire_at, expires_at, public_key
		FROM signing_keys WHERE purpose = 'jwt'`
	args := []any{}
	if len(states) > 0 {
		sqlq += " AND state IN (?" + repeat(",?", len(states)-1) + ")"
		for _, s := range states {
			args = append(args, s)
		}
	}
	rows, err := q.QueryContext(ctx, sqlq+" ORDER BY created_at, kid", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KeyInfo{}
	for rows.Next() {
		var i KeyInfo
		if err := rows.Scan(&i.KID, &i.Alg, &i.State, &i.CreatedAt, &i.ActivatedAt, &i.RetireAt, &i.ExpiresAt, &i.publicKey); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func repeat(s string, n int) string {
	out := ""
	for range n {
		out += s
	}
	return out
}

// List returns every JWT key, oldest first, without key material.
func (k *Keys) List(ctx context.Context) ([]KeyInfo, error) { return k.list(ctx, k.st.R) }

// JWKS returns the published keys: next, active and retiring.
func (k *Keys) JWKS(ctx context.Context) (jose.JSONWebKeySet, error) {
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
	keys, err := k.list(ctx, k.st.R, StateNext, StateActive, StateRetiring)
	if err != nil {
		return set, err
	}
	for _, i := range keys {
		if i.Alg != AlgEd25519 || len(i.publicKey) != ed25519.PublicKeySize {
			continue
		}
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: ed25519.PublicKey(i.publicKey), KeyID: i.KID,
			Algorithm: string(jose.EdDSA), Use: "sig"})
	}
	return set, nil
}

func aad(kid string) []byte { return []byte("signing_keys/" + kid) }

// insert creates a key in state.
func (k *Keys) insert(ctx context.Context, tx *store.Tx, state string, now int64) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	kid := KID(pub)
	ct, dek, err := k.kr.Seal(priv.Seed(), aad(kid))
	if err != nil {
		return "", err
	}
	var activated any
	if state == StateActive {
		activated = now
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO signing_keys(kid, set_id, purpose, alg, public_key, private_enc, dek, state, created_at, activated_at)
		VALUES(?, ?, 'jwt', ?, ?, ?, ?, ?, ?, ?)`, kid, kid, AlgEd25519, []byte(pub), ct, dek, state, now, activated)
	return kid, err
}

// retire wipes a key's private half: it never signs again.
func retire(ctx context.Context, tx *store.Tx, kid string, now int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE signing_keys SET state = 'retired', private_enc = x'', dek = x'',
		retire_at = COALESCE(retire_at, ?), expires_at = MIN(COALESCE(expires_at, ?), ?) WHERE kid = ?`, now, now, now, kid)
	return err
}

// Tick moves keys along their schedule (RFC-005 section 6.6). Server.Run
// calls it at start and hourly; minting calls it when there is no active key.
//
//   - no active key: create one (or promote a published next key).
//   - the active key is due within PublishAhead and there is no next key:
//     create one; it is published now and signs PublishAhead later.
//   - the next key has been published for PublishAhead: it becomes active and
//     the old active key becomes retiring until RetireGrace has passed.
//   - a retiring key past its expiry is retired and its private key wiped.
func (k *Keys) Tick(ctx context.Context) error {
	var changed bool
	err := k.st.Tx(ctx, func(tx *store.Tx) error {
		ch, err := k.tick(ctx, tx)
		changed = ch
		return err
	})
	if err == nil && changed {
		k.dropCache()
	}
	return err
}

func (k *Keys) tick(ctx context.Context, tx *store.Tx) (bool, error) {
	now := k.now().UnixMilli()
	keys, err := k.list(ctx, tx, StateNext, StateActive, StateRetiring)
	if err != nil {
		return false, err
	}
	var active, next *KeyInfo
	for i := range keys {
		switch keys[i].State {
		case StateActive:
			active = &keys[i]
		case StateNext:
			next = &keys[i]
		}
	}
	var what []string
	retiredKids := []string{}
	promote := func() error {
		if active != nil {
			if _, err := tx.ExecContext(ctx, `UPDATE signing_keys SET state = 'retiring', retire_at = ?, expires_at = ? WHERE kid = ?`,
				now, now+RetireGrace.Milliseconds(), active.KID); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE signing_keys SET state = 'active', activated_at = ? WHERE kid = ?`, now, next.KID)
		return err
	}
	switch {
	case active == nil && next != nil:
		if err := promote(); err != nil {
			return false, err
		}
		what = append(what, "promoted "+next.KID)
	case active == nil:
		kid, err := k.insert(ctx, tx, StateActive, now)
		if err != nil {
			return false, err
		}
		what = append(what, "created "+kid)
	case next != nil && now-next.CreatedAt >= PublishAhead.Milliseconds():
		if err := promote(); err != nil {
			return false, err
		}
		what = append(what, "promoted "+next.KID)
	case next == nil && active.ActivatedAt != nil &&
		now >= *active.ActivatedAt+k.rotateEvery.Milliseconds()-PublishAhead.Milliseconds():
		kid, err := k.insert(ctx, tx, StateNext, now)
		if err != nil {
			return false, err
		}
		what = append(what, "published "+kid)
	}
	for _, i := range keys {
		if i.State == StateRetiring && i.ExpiresAt != nil && *i.ExpiresAt <= now {
			if err := retire(ctx, tx, i.KID, now); err != nil {
				return false, err
			}
			retiredKids = append(retiredKids, i.KID)
		}
	}
	if len(what) == 0 && len(retiredKids) == 0 {
		return false, nil
	}
	return true, k.announce(ctx, tx, "scheduled", retiredKids, audit.Event{ActorName: "system", ActorKind: "system",
		Action: "jwt.key.rotate", Resource: "jwt-keys", Detail: map[string]any{"changes": what, "retired": retiredKids}})
}

// announce records the new published set: a trust event and an audit entry,
// both in tx.
func (k *Keys) announce(ctx context.Context, tx *store.Tx, why string, retired []string, ev audit.Event) error {
	pub, err := k.list(ctx, tx, StateNext, StateActive, StateRetiring)
	if err != nil {
		return err
	}
	kids, active := []string{}, ""
	for _, i := range pub {
		kids = append(kids, i.KID)
		if i.State == StateActive {
			active = i.KID
		}
	}
	if err := trust.Emit(ctx, k.sink, tx, JWKSRotated, map[string]any{"kids": kids, "active": active,
		"retired": retired, "reason": why}); err != nil {
		return err
	}
	if k.audit == nil {
		return nil
	}
	if ev.Detail == nil {
		ev.Detail = map[string]any{}
	}
	ev.Detail["kids"], ev.Detail["active"] = kids, active
	return k.audit.LogTx(ctx, tx, ev)
}

// Rotate is the emergency rotation (POST /v1/auth/jwt-keys/rotate): every
// key that could still sign or verify is retired at once (its private key
// wiped, out of the JWKS), and a new key signs from now on. Tokens signed
// before stop verifying as soon as verifiers refetch the JWKS, which the
// jwks.rotated event tells them to do.
func (k *Keys) Rotate(ctx context.Context, ev audit.Event, reason string) (newKID string, retired []string, err error) {
	if reason == "" {
		return "", nil, errors.New("a reason is required")
	}
	err = k.st.Tx(ctx, func(tx *store.Tx) error {
		now := k.now().UnixMilli()
		keys, err := k.list(ctx, tx, StateNext, StateActive, StateRetiring)
		if err != nil {
			return err
		}
		retired = []string{}
		for _, i := range keys {
			if err := retire(ctx, tx, i.KID, now); err != nil {
				return err
			}
			retired = append(retired, i.KID)
		}
		if newKID, err = k.insert(ctx, tx, StateActive, now); err != nil {
			return err
		}
		ev.Action, ev.Resource, ev.Reason = "jwt.key.rotate", "jwt-keys", reason
		ev.Detail = map[string]any{"emergency": true, "retired": retired, "new": newKID}
		return k.announce(ctx, tx, "emergency", retired, ev)
	})
	k.dropCache()
	return newKID, retired, err
}

func (k *Keys) dropCache() {
	k.mu.Lock()
	k.cached.kid, k.cached.priv = "", nil
	k.mu.Unlock()
}

// Signer returns the active key. It runs Tick once when there is none.
func (k *Keys) Signer(ctx context.Context) (string, ed25519.PrivateKey, error) {
	kid, priv, err := k.signer(ctx)
	if errors.Is(err, ErrNoKey) {
		if err := k.Tick(ctx); err != nil {
			return "", nil, err
		}
		kid, priv, err = k.signer(ctx)
	}
	return kid, priv, err
}

func (k *Keys) signer(ctx context.Context) (string, ed25519.PrivateKey, error) {
	var kid string
	var ct, dek []byte
	err := k.st.R.QueryRowContext(ctx, `SELECT kid, private_enc, dek FROM signing_keys
		WHERE purpose = 'jwt' AND alg = ? AND state = 'active'`, AlgEd25519).Scan(&kid, &ct, &dek)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrNoKey
	} else if err != nil {
		return "", nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cached.kid == kid {
		return kid, k.cached.priv, nil
	}
	seed, err := k.kr.Open(ct, dek, aad(kid))
	if err != nil {
		return "", nil, fmt.Errorf("JWT key %s: %w", kid, err)
	}
	if len(seed) != ed25519.SeedSize {
		return "", nil, fmt.Errorf("JWT key %s: bad seed", kid)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if KID(priv.Public().(ed25519.PublicKey)) != kid {
		return "", nil, fmt.Errorf("JWT key %s: does not match its kid", kid)
	}
	k.cached.kid, k.cached.priv = kid, priv
	return kid, priv, nil
}
