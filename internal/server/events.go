package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"ceci/internal/auth"
	"ceci/internal/store"
)

// change is one saved change, published after its transaction commits.
type change struct {
	Kind    string // kv | config
	Op      string // put | delete | expire (kv); put | delete | rollback (config)
	Project string
	Env     string
	Coll    string // kv
	CollID  int64  // kv
	Name    string // config name, or kv key
	Rev     int64  // kv rev / config version
	row     *itemRow
	At      int64
	trust   []byte // trust events: the JSON data (Op is the type, Rev the sequence number)
}

// bus fans changes out to live streams. A stream that falls behind is told
// to reload instead of blocking writers.
type bus struct {
	mu   sync.Mutex
	subs map[chan change]struct{}
	// derive returns the changes a published change implies (configs that
	// render a changed KV key); it runs outside mu, after the change.
	derive func(change) []change
}

func newBus() *bus { return &bus{subs: map[chan change]struct{}{}} }

func (b *bus) subscribe() chan change {
	ch := make(chan change, 256)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch
}

func (b *bus) unsubscribe(ch chan change) {
	b.mu.Lock()
	delete(b.subs, ch)
	b.mu.Unlock()
}

func (b *bus) publish(c change) {
	if c.At == 0 {
		c.At = store.Now()
	}
	b.deliver(c)
	if b.derive != nil {
		for _, d := range b.derive(c) {
			b.deliver(d)
		}
	}
}

func (b *bus) deliver(c change) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		select {
		case ch <- c:
		default: // full: the stream notices the gap and asks its client to reload
			select {
			case ch <- change{Kind: "overflow"}:
			default:
			}
		}
	}
}

// publishAfter queues a change to go out once tx commits.
func (s *Server) publishAfter(tx *store.Tx, c change) {
	tx.AfterCommit(func() { s.bus.publish(c) })
}

func kvChange(c *Collection, op string, it *itemRow) change {
	cp := *it
	cp.raw, cp.dek = nil, nil
	return change{Kind: "kv", Op: op, Project: c.Project, Env: c.Env, Coll: c.Name, CollID: c.ID, Name: it.Key, Rev: it.Rev, row: &cp}
}

// streamLifetime ends every stream after a while; clients reconnect, which
// re-checks their sign-in, token and permissions.
const streamLifetime = 15 * time.Minute

type sse struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func startSSE(w http.ResponseWriter) *sse {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no") // nginx: do not buffer
	w.WriteHeader(200)
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{}) // the server's write timeout would end the stream
	s := &sse{w: w, rc: rc}
	s.flush()
	return s
}

func (s *sse) send(event string, data any) error {
	b, _ := json.Marshal(data)
	if _, err := fmt.Fprintf(s.w, "event: %s\ndata: %s\n\n", event, b); err != nil {
		return err
	}
	return s.flush()
}

// sendID sends an event with an SSE id, so the client's EventSource reports
// it as Last-Event-ID when it reconnects.
func (s *sse) sendID(id, event string, data any) error {
	b, _ := json.Marshal(data)
	if _, err := fmt.Fprintf(s.w, "id: %s\nevent: %s\ndata: %s\n\n", id, event, b); err != nil {
		return err
	}
	return s.flush()
}

func (s *sse) flush() error { return s.rc.Flush() }

// watchKV streams one collection's changes: GET .../kv/{coll}?watch=1.
// Each event is checked like a read of that key by this caller: roles,
// private keys, row-level security and the environment's network policy.
// With values=1 the event carries the new value (audited as a read).
func (s *Server) watchKV(w http.ResponseWriter, r *http.Request, c *Collection) {
	withValues := r.URL.Query().Get("values") == "1"
	prefix := r.URL.Query().Get("prefix")
	ch := s.bus.subscribe()
	defer s.bus.unsubscribe(ch)
	out := startSSE(w)
	_ = out.send("ready", map[string]any{"collection": c.Name, "env": c.Env, "project": c.Project})
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	end := time.NewTimer(streamLifetime)
	defer end.Stop()
	for {
		select {
		case <-r.Context().Done():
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
				_ = out.send("reload", map[string]string{"reason": "too many changes at once: list again"})
				continue
			}
			if ev.Kind != "kv" || ev.CollID != c.ID || (prefix != "" && !hasPrefix(ev.Name, prefix)) {
				continue
			}
			data, ok := s.kvEventFor(r, ev, withValues)
			if !ok {
				continue
			}
			if out.send(ev.Op, data) != nil {
				return
			}
		}
	}
}

func hasPrefix(s, p string) bool { return len(s) >= len(p) && s[:len(p)] == p }

// kvEventFor returns what this caller may see of a KV change, or false.
func (s *Server) kvEventFor(r *http.Request, ev change, withValues bool) (map[string]any, bool) {
	p := principal(r)
	if !p.Can(auth.PermRead, keyResource(ev.Project, ev.Env, ev.Coll, ev.Name)) {
		return nil, false
	}
	pols, err := s.netPolicies(r.Context())
	if err != nil || !envReachable(r, pols, ev.Project, ev.Env) {
		return nil, false
	}
	// The collection is read again so a changed policy applies at once.
	c, err := getColl(r.Context(), s.st.R, ev.Project, ev.Env, ev.Coll)
	if err != nil || s.rowCheck(r, c, "read", ev.row, ev.Name, nil) != "" {
		return nil, false
	}
	data := map[string]any{"key": ev.Name, "rev": ev.Rev, "at": ev.At}
	if ev.row != nil {
		data["labels"], data["expires_at"], data["access"] = ev.row.Labels, ev.row.ExpiresAt, ev.row.Access
	}
	if withValues && ev.Op == "put" {
		it, err := getItem(r.Context(), s.st.R, c.ID, ev.Name)
		if err == nil && it != nil && it.Rev == ev.Rev {
			if v, err := s.decodeValue(c, it); err == nil {
				data["value"] = v
				s.readEvent(r, c, "kv.watch", keyResource(c.Project, c.Env, c.Name, ev.Name), nil)
			}
		}
	}
	return data, true
}

// handleEvents streams the changes the caller may see in one project
// (configs and KV), for the web app to refresh what is on screen.
// Config events say what changed, never the content.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	pj := project(r)
	ch := s.bus.subscribe()
	defer s.bus.unsubscribe(ch)
	out := startSSE(w)
	_ = out.send("ready", map[string]any{"project": pj})
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	end := time.NewTimer(streamLifetime)
	defer end.Stop()
	p := principal(r)
	for {
		select {
		case <-r.Context().Done():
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
				_ = out.send("reload", map[string]string{})
				continue
			}
			if ev.Project != pj {
				continue
			}
			var data map[string]any
			switch ev.Kind {
			case "kv":
				d, ok := s.kvEventFor(r, ev, false)
				if !ok {
					continue
				}
				d["env"], d["collection"], d["op"] = ev.Env, ev.Coll, ev.Op
				data = d
			case "config":
				pols, err := s.netPolicies(r.Context())
				if err != nil || !p.Can(auth.PermRead, configResource(ev.Project, ev.Env, ev.Name)) || !envReachable(r, pols, ev.Project, ev.Env) {
					continue
				}
				data = map[string]any{"env": ev.Env, "name": ev.Name, "version": ev.Rev, "op": ev.Op, "at": ev.At}
			default:
				continue
			}
			if out.send(ev.Kind, data) != nil {
				return
			}
		}
	}
}
