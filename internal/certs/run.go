package certs

import (
	"context"
	"fmt"
	"time"

	"ceci/internal/audit"
)

// Run performs periodic certificate work until ctx ends: renewing CECI's own
// server certificate, auto-renewals, keeping injected files up to date,
// expiry notifications and dropping keys nobody needs any more.
func (m *Manager) Run(ctx context.Context) {
	tick := func() {
		if err := m.EnsureServerCert(ctx); err != nil && ctx.Err() == nil {
			m.log.Error("server certificate", "err", err)
		}
		m.autoRenew(ctx)
		m.reconcile(ctx)
		m.CheckExpiry(ctx)
		m.sweepKeys(ctx)
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(5 * time.Second):
	}
	tick()
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
}

// autoRenew renews issued certificates with auto-renew on, once 2/3 of their
// lifetime has passed.
func (m *Manager) autoRenew(ctx context.Context) {
	rows, err := m.st.R.QueryContext(ctx, `SELECT id FROM certificates WHERE source = 'issued' AND auto_renew = 1
		AND revoked_at IS NULL AND name != ? AND not_before + (not_after - not_before) * 2 / 3 <= ?`, ServerName, time.Now().UnixMilli())
	if err != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		ev := audit.Event{ActorName: "system", ActorKind: "system", Reason: "auto-renew"}
		if _, err := m.Renew(ctx, ev, fmt.Sprint(id)); err != nil {
			m.log.Warn("auto-renew failed", "cert_id", id, "err", err)
		}
	}
}
