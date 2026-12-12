// Package trust defines how packages report trust events (revocations, CA
// rotation, license state, ...) without importing the server that streams
// them (RFC-005 section 8).
package trust

import (
	"context"
	"encoding/json"

	"ceci/internal/store"
)

// Event types (RFC-005 section 8.2).
const (
	CertRevoked       = "cert.revoked"
	CRLUpdated        = "crl.updated"
	CARotated         = "ca.rotated"
	PrincipalDisabled = "principal.disabled"
	LicenseState      = "license.state"
	ArtifactRevoked   = "artifact.revoked"
	// ReleaseKeysRotated: the published release key set changed (RFC-005 7.3).
	ReleaseKeysRotated = "release_keys.rotated"
	// HostRevoked: a fleet host was revoked (RFC-005 section 9.3).
	HostRevoked = "host.revoked"
)

// Sink records an event in tx. It is delivered to live streams only if tx
// commits. Data must never contain secrets: anyone with read on "trust" sees
// every event.
type Sink interface {
	Emit(ctx context.Context, tx *store.Tx, typ string, data map[string]any) error
}

// Emit sends to s, or does nothing when s is nil.
func Emit(ctx context.Context, s Sink, tx *store.Tx, typ string, data map[string]any) error {
	if s == nil {
		return nil
	}
	return s.Emit(ctx, tx, typ, data)
}

// Record writes an event to trust_events in tx and returns its sequence
// number. Every Sink stores events this way.
func Record(ctx context.Context, tx *store.Tx, typ string, data map[string]any) (int64, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO trust_events(ts, type, data) VALUES(?,?,?)", store.Now(), typ, string(b))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// TableSink only records events. Commands that change trust state without
// a running server (`ceci license apply`, `ceci ca rotate-intermediate`)
// use it, so streams replay those events on their next reconnect.
type TableSink struct{}

func (TableSink) Emit(ctx context.Context, tx *store.Tx, typ string, data map[string]any) error {
	_, err := Record(ctx, tx, typ, data)
	return err
}
