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
	m.FailInterruptedACMEOrders(ctx)
	tick := func() {
		if err := m.EnsureServerCert(ctx); err != nil && ctx.Err() == nil {
			m.log.Error("server certificate", "err", err)
		}
		if err := m.EnsureACMEServerCert(ctx); err != nil && ctx.Err() == nil {
			m.log.Warn("tls.acme", "err", err)
		}
		m.AutoRenew(ctx)
		m.AutoRenewACME(ctx)
		m.reconcile(ctx)
		m.CheckExpiry(ctx)
		m.sweepKeys(ctx)
		m.PruneSerials(ctx)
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

// AutoRenew renews issued certificates with auto-renew on, once 2/3 of their
// lifetime has passed, or their profile's renew_at (1/2 for short-lived).
func (m *Manager) AutoRenew(ctx context.Context) {
	now := time.Now().UnixMilli()
	// Every candidate is at least half-way; the profile decides.
	rows, err := m.st.R.QueryContext(ctx, `SELECT id FROM certificates WHERE source = 'issued' AND auto_renew = 1
		AND revoked_at IS NULL AND name != ? AND not_before + (not_after - not_before) / 2 <= ?`, ServerName, now)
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
		c, err := m.Get(ctx, fmt.Sprint(id))
		if err != nil {
			continue
		}
		frac := 2.0 / 3
		if p, ok := m.profile(c.Params.Profile); ok {
			frac = p.renewFraction()
		}
		if float64(c.NotBefore)+float64(c.NotAfter-c.NotBefore)*frac > float64(now) {
			continue
		}
		ev := audit.Event{ActorName: "system", ActorKind: "system", Reason: "auto-renew"}
		if _, err := m.Renew(ctx, ev, fmt.Sprint(id)); err != nil {
			m.log.Warn("auto-renew failed", "cert_id", id, "err", err)
		}
	}
}

// PruneSerials forgets serials of certificates that expired more than a
// week ago and were never revoked: nothing can present them any more.
// Short-lived certificates would otherwise add a row per renewal forever.
// Revoked serials stay for the CRLs, and signer serials named by an
// artifact receipt stay with it.
func (m *Manager) PruneSerials(ctx context.Context) {
	cut := time.Now().Add(-7 * 24 * time.Hour).UnixMilli()
	if _, err := m.st.W.ExecContext(ctx, `DELETE FROM cert_serials WHERE revoked_at IS NULL AND not_after < ?
		AND serial NOT IN (SELECT serial FROM certificates)
		AND serial NOT IN (SELECT cert_serial FROM signed_artifacts WHERE cert_serial != '')`, cut); err != nil && ctx.Err() == nil {
		m.log.Warn("prune certificate serials", "err", err)
	}
}
