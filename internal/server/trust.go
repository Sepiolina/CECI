package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"ceci/internal/auth"
	"ceci/internal/store"
	"ceci/internal/trust"
)

// Trust events (RFC-005 section 8): written to trust_events in the
// transaction that caused them, published on the bus after commit, streamed
// at /v1/trust/events with their sequence number as the SSE id so a client
// can resume with Last-Event-ID.

const (
	trustReplayMax  = 10000
	trustRetention  = 7 * 24 * time.Hour
	trustEventsKind = "trust"
)

var _ trust.Sink = (*Server)(nil)

// Emit implements trust.Sink.
func (s *Server) Emit(ctx context.Context, tx *store.Tx, typ string, data map[string]any) error {
	seq, err := trust.Record(ctx, tx, typ, data)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(data)
	s.publishAfter(tx, change{Kind: trustEventsKind, Op: typ, Rev: seq, trust: b})
	return nil
}

// pruneTrustEvents drops events older than 7 days.
func (s *Server) pruneTrustEvents(ctx context.Context) {
	if _, err := s.st.W.ExecContext(ctx, "DELETE FROM trust_events WHERE ts < ?", store.Now()-trustRetention.Milliseconds()); err != nil {
		s.log.Warn("prune trust events", "err", err)
	}
}

type trustRow struct {
	seq  int64
	typ  string
	data json.RawMessage
}

// handleTrustEvents: GET /v1/trust/events (read on "trust").
//
// Without Last-Event-ID the stream starts with what happens next. With it,
// the events after that id are replayed first. A client that is too far
// behind (more than 10,000 events, an id that was pruned, or one this
// server never issued) gets "reload": it should fetch CRLs, JWKS and the
// license again, then follow the stream. Delivery is at least once; a
// client keeps the highest id it has seen.
func (s *Server) handleTrustEvents(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermRead, "trust", "") {
		return
	}
	ctx := r.Context()
	last, resume, bad := lastEventID(r)

	// Subscribe before reading the table, so nothing committed in between is lost.
	ch := s.bus.subscribe()
	defer s.bus.unsubscribe(ch)

	var minSeq, maxSeq int64
	if err := s.st.R.QueryRowContext(ctx, "SELECT IFNULL(MIN(seq), 0), IFNULL(MAX(seq), 0) FROM trust_events").Scan(&minSeq, &maxSeq); err != nil {
		s.fail(w, r, err)
		return
	}
	var replay []trustRow
	reload := bad
	if resume && !reload {
		var seqMax int64
		_ = s.st.R.QueryRowContext(ctx, "SELECT seq FROM sqlite_sequence WHERE name = 'trust_events'").Scan(&seqMax)
		switch {
		case last > seqMax: // never issued here (another server, or a restored database)
			reload = true
		case minSeq > 0 && last < minSeq-1: // the events after last were pruned
			reload = true
		case minSeq == 0 && last < seqMax: // all pruned, some after last
			reload = true
		default:
			rows, err := s.st.R.QueryContext(ctx, "SELECT seq, type, data FROM trust_events WHERE seq > ? ORDER BY seq LIMIT ?", last, trustReplayMax+1)
			if err != nil {
				s.fail(w, r, err)
				return
			}
			for rows.Next() {
				var t trustRow
				var d string
				if err := rows.Scan(&t.seq, &t.typ, &d); err != nil {
					rows.Close()
					s.fail(w, r, err)
					return
				}
				t.data = json.RawMessage(d)
				replay = append(replay, t)
			}
			rows.Close()
			if len(replay) > trustReplayMax {
				replay, reload = nil, true
			}
		}
	}

	e := s.ev(r, "trust.watch", "trust", "")
	e.Detail = mergeDetail(e.Detail, map[string]any{"last_event_id": last, "replayed": len(replay), "reload": reload})
	s.audit.Read(ctx, e, "")

	out := startSSE(w)
	_ = out.send("ready", map[string]any{"seq": maxSeq})
	sent := last
	if reload {
		_ = out.send("reload", map[string]string{"reason": "missed events: fetch CRLs, JWKS and the license again"})
		sent = maxSeq
	}
	for _, t := range replay {
		if out.sendID(strconv.FormatInt(t.seq, 10), t.typ, t.data) != nil {
			return
		}
		sent = t.seq
	}
	replayedUpTo := sent

	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	end := time.NewTimer(streamLifetime)
	defer end.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-end.C:
			_ = out.send("reconnect", map[string]string{"reason": "stream lifetime reached"})
			return
		case <-ping.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil || out.flush() != nil {
				return
			}
		case ev := <-ch:
			if ev.Kind == "overflow" {
				_ = out.send("reload", map[string]string{"reason": "this stream fell behind"})
				continue
			}
			// Commits can publish slightly out of order; only what the
			// replay already sent is skipped.
			if ev.Kind != trustEventsKind || ev.Rev <= replayedUpTo {
				continue
			}
			if out.sendID(strconv.FormatInt(ev.Rev, 10), ev.Op, json.RawMessage(ev.trust)) != nil {
				return
			}
		}
	}
}

// lastEventID reads Last-Event-ID (or ?last_event_id= for clients that
// cannot set headers). bad: present but not a sequence number.
func lastEventID(r *http.Request) (id int64, present, bad bool) {
	v := strings.TrimSpace(r.Header.Get("Last-Event-ID"))
	if v == "" {
		v = strings.TrimSpace(r.URL.Query().Get("last_event_id"))
	}
	if v == "" {
		return 0, false, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, true, true
	}
	return n, true, false
}

// handleIssuerCRL: GET /pki/crl/{kid}.pem (public, like /pki/crl.pem).
func (s *Server) handleIssuerCRL(w http.ResponseWriter, r *http.Request) {
	kid, ok := strings.CutSuffix(chi.URLParam(r, "file"), ".pem")
	if !ok || len(kid) != 16 || strings.Trim(kid, "0123456789abcdef") != "" {
		problem(w, 404, "not found")
		return
	}
	body, err := s.certs.IssuerCRL(r.Context(), kid)
	if err != nil {
		var he interface{ HTTPStatus() int }
		if errors.As(err, &he) && he.HTTPStatus() == 404 {
			problem(w, 404, "no such CA")
			return
		}
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(body)
}
