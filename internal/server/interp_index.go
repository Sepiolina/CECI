package server

import (
	"context"
	"database/sql"
	"errors"
	"sync"

	"ceci/internal/interp"
)

// refIndex maps KV keys to the interpolating configs whose template names
// them directly, so a KV change can tell config watchers that the rendered
// output changed (a "config" event with op "render"). References reached
// only through another key's value are not tracked (RFC-005 section 10.1).
//
// The index lives in memory: it is built at start, and every config event
// (put, rollback, delete, toggle) refreshes that file's entry after the
// commit. An entry that went stale some other way (a deleted environment)
// is checked against the database before it produces an event.
type refIndex struct {
	mu    sync.Mutex
	files map[int64]refEntry
	byKey map[refKey]map[int64]struct{}
}

type refKey struct{ project, env, coll, key string }

type refEntry struct {
	project, env, name string
	version            int
	keys               []refKey
}

func newRefIndex() *refIndex {
	return &refIndex{files: map[int64]refEntry{}, byKey: map[refKey]map[int64]struct{}{}}
}

// reset empties the index (before a rebuild).
func (x *refIndex) reset() {
	x.mu.Lock()
	x.files, x.byKey = map[int64]refEntry{}, map[refKey]map[int64]struct{}{}
	x.mu.Unlock()
}

func (x *refIndex) set(id int64, e *refEntry) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if old, ok := x.files[id]; ok {
		for _, k := range old.keys {
			if m := x.byKey[k]; m != nil {
				delete(m, id)
				if len(m) == 0 {
					delete(x.byKey, k)
				}
			}
		}
		delete(x.files, id)
	}
	if e == nil || len(e.keys) == 0 {
		return
	}
	x.files[id] = *e
	for _, k := range e.keys {
		if x.byKey[k] == nil {
			x.byKey[k] = map[int64]struct{}{}
		}
		x.byKey[k][id] = struct{}{}
	}
}

func (x *refIndex) dependents(k refKey) map[int64]refEntry {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := map[int64]refEntry{}
	for id := range x.byKey[k] {
		out[id] = x.files[id]
	}
	return out
}

// entryFor reads one config's current state into an index entry (nil when
// it is gone, not interpolating, or its template does not parse).
func (s *Server) entryFor(ctx context.Context, id int64) (*refEntry, error) {
	c, err := scanConfig(s.st.R.QueryRowContext(ctx, configSelect+" WHERE f.id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !c.Interpolate || c.HeadVersion == 0 {
		return nil, nil
	}
	tmpl, _, err := s.loadVersion(ctx, s.st.R, c.ID, c.HeadVersion)
	if err != nil {
		return nil, err
	}
	refs, err := interp.Refs(tmpl)
	if err != nil {
		return nil, nil // refused on save; nothing to follow
	}
	e := &refEntry{project: c.Project, env: c.Env, name: c.Name, version: c.HeadVersion}
	for _, r := range refs {
		e.keys = append(e.keys, refKey{c.Project, c.Env, r.Collection, r.Key})
	}
	return e, nil
}

// buildRefIndex indexes every interpolating config.
func (s *Server) buildRefIndex(ctx context.Context) error {
	rows, err := s.st.R.QueryContext(ctx, "SELECT id FROM config_files WHERE interpolate = 1")
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		e, err := s.entryFor(ctx, id)
		if err != nil {
			return err
		}
		s.refs.set(id, e)
	}
	return nil
}

// refreshConfigRefs re-reads one config's entry after a config event.
func (s *Server) refreshConfigRefs(project, env, name string) {
	ctx := context.Background()
	var id int64
	err := s.st.R.QueryRowContext(ctx, `SELECT f.id FROM config_files f JOIN environments e ON e.id = f.env_id
		JOIN projects p ON p.id = e.project_id WHERE p.name = ? AND e.name = ? AND f.name = ?`, project, env, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) { // deleted: drop whatever entry had that name
		s.refs.mu.Lock()
		var gone []int64
		for fid, e := range s.refs.files {
			if e.project == project && e.env == env && e.name == name {
				gone = append(gone, fid)
			}
		}
		s.refs.mu.Unlock()
		for _, fid := range gone {
			s.refs.set(fid, nil)
		}
		return
	}
	if err != nil {
		s.log.Error("config reference index", "err", err)
		return
	}
	e, err := s.entryFor(ctx, id)
	if err != nil {
		s.log.Error("config reference index", "err", err)
		return
	}
	s.refs.set(id, e)
}

// derive returns the extra events a published change implies: for a KV
// change, a "render" event per config that names the key. A config event
// refreshes the index first and implies nothing.
func (s *Server) derive(c change) []change {
	switch {
	case c.Kind == "config" && c.Op != "render":
		s.refreshConfigRefs(c.Project, c.Env, c.Name)
		return nil
	case c.Kind != "kv":
		return nil
	}
	deps := s.refs.dependents(refKey{c.Project, c.Env, c.Coll, c.Name})
	var out []change
	for id, e := range deps {
		// Stale entries heal here, with one light query per dependent.
		var interpolate bool
		var version int
		var pj, env, name string
		err := s.st.R.QueryRow(`SELECT f.interpolate, f.head_version, p.name, e.name, f.name FROM config_files f
			JOIN environments e ON e.id = f.env_id JOIN projects p ON p.id = e.project_id WHERE f.id = ?`, id).
			Scan(&interpolate, &version, &pj, &env, &name)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			s.log.Error("config reference index", "err", err)
			continue
		}
		if err != nil || !interpolate || version != e.version || pj != e.project || env != e.env || name != e.name {
			cur, err := s.entryFor(context.Background(), id)
			if err != nil {
				s.log.Error("config reference index", "err", err)
				continue
			}
			s.refs.set(id, cur)
			if cur == nil || !cur.names(refKey{c.Project, c.Env, c.Coll, c.Name}) {
				continue
			}
			e = *cur
		}
		out = append(out, change{Kind: "config", Op: "render", Project: e.project, Env: e.env, Name: e.name,
			Rev: int64(e.version), At: c.At})
	}
	return out
}

func (e *refEntry) names(k refKey) bool {
	for _, x := range e.keys {
		if x == k {
			return true
		}
	}
	return false
}
