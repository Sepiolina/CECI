package fleet

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"

	"ceci/internal/audit"
	"ceci/internal/store"
)

// MaxRevoke is the most hosts one bulk revoke may change (RFC-005 9.3).
const MaxRevoke = 5000

// Filter selects hosts for a bulk revoke: the inventory filters without
// paging. Only active hosts are ever selected.
type Filter struct {
	Q             string `json:"q"`
	IP            string `json:"ip"`
	Serial        string `json:"serial"`
	ExpiresBefore string `json:"expires_before"`
	SeenBefore    string `json:"seen_before"`
	State         string `json:"state"` // "", active, stale or expired
}

// RevokeInput is POST /v1/projects/{p}/hosts/revoke.
type RevokeInput struct {
	IDs         []int64 `json:"ids"`
	Filter      *Filter `json:"filter"`
	Reason      string  `json:"reason"`
	DryRun      bool    `json:"dry_run"`
	ExpectCount *int    `json:"expect_count"` // refuse (409) when the selection has another size
}

// RevokeResult says what a bulk revoke did, or would do with dry_run.
type RevokeResult struct {
	Count  int     `json:"count"`
	DryRun bool    `json:"dry_run"`
	IDs    []int64 `json:"ids"`
}

// selectHosts returns the ids of the active hosts in.IDs or in.Filter
// select, sorted, after the size checks.
func selectHosts(ctx context.Context, q store.Querier, project string, in RevokeInput) ([]int64, error) {
	var ids []int64
	switch {
	case len(in.IDs) > 0 && in.Filter != nil:
		return nil, errf(400, "give ids or filter, not both")
	case len(in.IDs) > 0:
		if len(in.IDs) > MaxRevoke {
			return nil, errf(400, "at most %d hosts per call", MaxRevoke)
		}
		want := slices.Clone(in.IDs)
		slices.Sort(want)
		want = slices.Compact(want)
		for _, id := range want {
			var pj string
			var revoked sql.NullInt64
			err := q.QueryRowContext(ctx, "SELECT p.name, h.revoked_at FROM hosts h JOIN projects p ON p.id = h.project_id WHERE h.id = ?", id).
				Scan(&pj, &revoked)
			if errors.Is(err, sql.ErrNoRows) || (err == nil && pj != project) {
				return nil, errf(404, "project %s has no host %d", project, id)
			}
			if err != nil {
				return nil, err
			}
			if !revoked.Valid {
				ids = append(ids, id)
			}
		}
	case in.Filter != nil:
		f := in.Filter
		switch f.State {
		case "", "active", "stale", "expired":
		default:
			return nil, errf(400, "filter.state must be active, stale or expired (revoked hosts cannot be revoked again)")
		}
		where, args, err := filterSQL(Query{Project: project, Q: f.Q, IP: f.IP, Serial: f.Serial, ExpiresBefore: f.ExpiresBefore,
			SeenBefore: f.SeenBefore, State: f.State}, store.Now())
		if err != nil {
			return nil, err
		}
		where = append(where, "h.revoked_at IS NULL")
		rows, err := q.QueryContext(ctx, `SELECT h.id`+hostFrom+` WHERE `+strings.Join(where, " AND ")+` ORDER BY h.id LIMIT ?`,
			append(args, MaxRevoke+1)...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if len(ids) > MaxRevoke {
			return nil, errf(400, "the filter matches more than %d hosts; narrow it and revoke in parts", MaxRevoke)
		}
	default:
		return nil, errf(400, "give the host ids or a filter")
	}
	if in.ExpectCount != nil && *in.ExpectCount != len(ids) {
		return nil, errf(409, "the selection now has %d active hosts, not %d; check it again", len(ids), *in.ExpectCount)
	}
	return ids, nil
}

// idsHash is the SHA-256 of the sorted ids, comma-separated: the audit
// event records it instead of thousands of ids.
func idsHash(ids []int64) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.FormatInt(id, 10)
	}
	s := sha256.Sum256([]byte(strings.Join(parts, ",")))
	return hex.EncodeToString(s[:])
}

// Revoke revokes hosts of project in one transaction (RFC-005 9.3): every
// host and its certificate, with host.revoked and cert.revoked per host and
// one crl.updated per CRL; one fleet.revoke event with the count and the
// hash of the ids, and one host.revoke row per host in the read chain.
func (h *Hosts) Revoke(ctx context.Context, ev audit.Event, project string, in RevokeInput) (*RevokeResult, error) {
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || len(in.Reason) > 500 {
		return nil, errf(400, "give a reason (up to 500 characters)")
	}
	if _, err := projectID(ctx, h.st.R, project); err != nil {
		return nil, err
	}
	if in.DryRun {
		ids, err := selectHosts(ctx, h.st.R, project, in)
		if err != nil {
			return nil, err
		}
		return &RevokeResult{Count: len(ids), DryRun: true, IDs: nonNil(ids)}, nil
	}
	var res *RevokeResult
	err := h.st.Tx(ctx, func(tx *store.Tx) error {
		ids, err := selectHosts(ctx, tx, project, in)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			return errf(409, "no active host matches; nothing was revoked")
		}
		n, err := h.certs.RevokeHostsTx(ctx, tx, ids, in.Reason)
		if err != nil {
			return err
		}
		mode := "ids"
		if in.Filter != nil {
			mode = "filter"
		}
		e := ev
		e.Action, e.Resource, e.Reason = "fleet.revoke", "proj/"+project+"/hosts", in.Reason
		e.Detail = mergeDetail(e.Detail, map[string]any{"count": n, "ids_sha256": idsHash(ids), "by": mode})
		if in.Filter != nil {
			e.Detail["filter"] = in.Filter
		}
		if err := h.audit.LogTx(ctx, tx, e); err != nil {
			return err
		}
		for _, id := range ids {
			r := ev
			r.Class, r.Action, r.Resource, r.Reason = audit.ClassRead, "host.revoke", hostResource(id), in.Reason
			r.Detail = map[string]any{"project": project, "bulk": true}
			if err := h.audit.LogTx(ctx, tx, r); err != nil {
				return err
			}
		}
		res = &RevokeResult{Count: n, IDs: ids}
		return nil
	})
	if err != nil {
		return nil, err
	}
	h.InvalidateSeats()
	return res, nil
}

func nonNil(ids []int64) []int64 {
	if ids == nil {
		return []int64{}
	}
	return ids
}

// Delete removes the record of a revoked host, so the machine may enroll
// again. Active hosts must be revoked first.
func (h *Hosts) Delete(ctx context.Context, ev audit.Event, project string, id int64) error {
	return h.st.Tx(ctx, func(tx *store.Tx) error {
		var pj, hostname, serial string
		var revoked sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT p.name, h.hostname, h.serial, h.revoked_at FROM hosts h JOIN projects p ON p.id = h.project_id
			WHERE h.id = ?`, id).Scan(&pj, &hostname, &serial, &revoked)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && pj != project) {
			return errf(404, "project %s has no host %d", project, id)
		}
		if err != nil {
			return err
		}
		if !revoked.Valid {
			return errf(409, "host %d is active; revoke it first", id)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM hosts WHERE id = ?", id); err != nil {
			return err
		}
		ev.Action, ev.Resource = "host.delete", hostResource(id)
		ev.Detail = mergeDetail(ev.Detail, map[string]any{"project": project, "hostname": hostname, "serial": serial})
		return h.audit.LogTx(ctx, tx, ev)
	})
}
