package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/config"
	"ceci/internal/store"
)

var collNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
var labelKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func collResource(pj, env, coll string) string { return envResource(pj, env) + "/kv/" + coll }
func keyResource(pj, env, coll, k string) string {
	return collResource(pj, env, coll) + "/" + k
}

type Collection struct {
	ID          int64  `json:"id"`
	EnvID       int64  `json:"-"`
	Project     string `json:"project"`
	Env         string `json:"env"`
	Name        string `json:"name"`
	Mode        string `json:"mode"`
	DefaultTTL  string `json:"default_ttl"`
	MaxTTL      string `json:"max_ttl"`
	ValueType   string `json:"value_type"`
	Encrypted   bool   `json:"encrypted"`
	AuditReads  string `json:"audit_reads"`
	Description string `json:"description"`
	CreatedAt   int64  `json:"created_at"`
	Keys        int64  `json:"keys"`

	defaultTTL, maxTTL time.Duration
}

const collSelect = `SELECT c.id, c.env_id, p.name, e.name, c.name, c.mode, c.default_ttl, c.max_ttl, c.value_type, c.encrypted,
	c.audit_reads, c.description, c.created_at,
	(SELECT COUNT(*) FROM kv k WHERE k.coll_id = c.id AND (k.expires_at IS NULL OR k.expires_at > ?))
	FROM collections c JOIN environments e ON e.id = c.env_id JOIN projects p ON p.id = e.project_id`

func scanColl(sc interface{ Scan(...any) error }) (*Collection, error) {
	c := &Collection{}
	var dt, mt int64
	if err := sc.Scan(&c.ID, &c.EnvID, &c.Project, &c.Env, &c.Name, &c.Mode, &dt, &mt, &c.ValueType, &c.Encrypted, &c.AuditReads,
		&c.Description, &c.CreatedAt, &c.Keys); err != nil {
		return nil, err
	}
	c.defaultTTL, c.maxTTL = time.Duration(dt)*time.Millisecond, time.Duration(mt)*time.Millisecond
	c.DefaultTTL, c.MaxTTL = config.FormatDuration(c.defaultTTL), config.FormatDuration(c.maxTTL)
	return c, nil
}

func getColl(ctx context.Context, q store.Querier, pj, env, name string) (*Collection, error) {
	c, err := scanColl(q.QueryRowContext(ctx, collSelect+" WHERE p.name = ? AND e.name = ? AND c.name = ?", store.Now(), pj, env, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errStatus(404, "collection %s not found in %s", name, env)
	}
	return c, err
}

func (s *Server) listColls(r *http.Request, where string, args ...any) ([]*Collection, error) {
	rows, err := s.st.R.QueryContext(r.Context(), collSelect+where+" ORDER BY p.position, p.id, e.position, e.id, c.name",
		append([]any{store.Now()}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	p := principal(r)
	out := []*Collection{}
	for rows.Next() {
		c, err := scanColl(rows)
		if err != nil {
			return nil, err
		}
		if p.Can(auth.PermRead, collResource(c.Project, c.Env, c.Name)) {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

func (s *Server) handleListAllCollections(w http.ResponseWriter, r *http.Request) {
	where, args := projectFilter(r)
	list, err := s.listColls(r, where, args...)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) handleListCollections(w http.ResponseWriter, r *http.Request) {
	pj, env := project(r), chi.URLParam(r, "env")
	if _, err := getEnv(r.Context(), s.st.R, pj, env); err != nil {
		s.fail(w, r, err)
		return
	}
	list, err := s.listColls(r, " WHERE p.name = ? AND e.name = ?", pj, env)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) handleGetCollection(w http.ResponseWriter, r *http.Request) {
	pj, env, name := project(r), chi.URLParam(r, "env"), chi.URLParam(r, "coll")
	if !s.authorize(w, r, auth.PermRead, collResource(pj, env, name), env) {
		return
	}
	c, err := getColl(r.Context(), s.st.R, pj, env, name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, c)
}

type collInput struct {
	Name        string  `json:"name"`
	Mode        string  `json:"mode"`
	DefaultTTL  *string `json:"default_ttl"`
	MaxTTL      *string `json:"max_ttl"`
	ValueType   string  `json:"value_type"`
	Encrypted   *bool   `json:"encrypted"`
	AuditReads  *string `json:"audit_reads"`
	Description *string `json:"description"`
}

func validateTTLs(mode string, def, max time.Duration) error {
	switch mode {
	case "persistent":
		if def != 0 || max != 0 {
			return errStatus(400, "persistent collections cannot have TTLs")
		}
	case "expiring":
		if def <= 0 {
			return errStatus(400, "expiring collections need a default_ttl")
		}
	case "mixed":
	default:
		return errStatus(400, "mode must be persistent, expiring or mixed")
	}
	if def < 0 || max < 0 {
		return errStatus(400, "TTLs must be positive")
	}
	if max > 0 && def > max {
		return errStatus(400, "default_ttl cannot exceed max_ttl")
	}
	return nil
}

func validAuditReads(v string) bool { return v == "" || v == "sampled" || v == "all" || v == "none" }

func (s *Server) handleCreateCollection(w http.ResponseWriter, r *http.Request) {
	pj, envName := project(r), chi.URLParam(r, "env")
	var in collInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if !collNameRe.MatchString(in.Name) {
		problem(w, 400, "collection name: letters, digits, '.', '_', '-' (max 64)")
		return
	}
	res := collResource(pj, envName, in.Name)
	if !s.authorize(w, r, auth.PermAdmin, res, envName) {
		return
	}
	if in.Mode == "" {
		in.Mode = "persistent"
	}
	if in.ValueType == "" {
		in.ValueType = "json"
	}
	if in.ValueType != "json" && in.ValueType != "string" && in.ValueType != "bytes" {
		problem(w, 400, "value_type must be json, string or bytes")
		return
	}
	var def, max time.Duration
	var err error
	if in.DefaultTTL != nil {
		if def, err = config.ParseDuration(*in.DefaultTTL); err != nil {
			problem(w, 400, "default_ttl: "+err.Error())
			return
		}
	}
	if in.MaxTTL != nil {
		if max, err = config.ParseDuration(*in.MaxTTL); err != nil {
			problem(w, 400, "max_ttl: "+err.Error())
			return
		}
	}
	if err := validateTTLs(in.Mode, def, max); err != nil {
		s.fail(w, r, err)
		return
	}
	enc := true
	if in.Encrypted != nil {
		enc = *in.Encrypted
	}
	if !enc && !s.cfg.KV.AllowUnencrypted {
		problem(w, 400, "collections are always encrypted; set kv.allow_unencrypted: true in ceci.yaml to allow unencrypted ones")
		return
	}
	ar, desc := "", ""
	if in.AuditReads != nil {
		ar = *in.AuditReads
	}
	if !validAuditReads(ar) {
		problem(w, 400, "audit_reads must be '', sampled, all or none")
		return
	}
	if in.Description != nil {
		desc = *in.Description
	}
	var out *Collection
	err = s.st.Tx(r.Context(), func(tx *store.Tx) error {
		env, err := getEnv(r.Context(), tx, pj, envName)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(r.Context(), `INSERT INTO collections(env_id, name, mode, default_ttl, max_ttl, value_type,
			encrypted, audit_reads, description, created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			env.ID, in.Name, in.Mode, def.Milliseconds(), max.Milliseconds(), in.ValueType, enc, ar, desc, store.Now())
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return errStatus(409, "collection %s already exists in %s", in.Name, envName)
			}
			return err
		}
		if out, err = getColl(r.Context(), tx, pj, envName, in.Name); err != nil {
			return err
		}
		e := s.ev(r, "collection.create", res, envName)
		e.Detail = map[string]any{"mode": in.Mode, "default_ttl": out.DefaultTTL, "max_ttl": out.MaxTTL,
			"value_type": in.ValueType, "encrypted": enc}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, out)
}

func (s *Server) handleUpdateCollection(w http.ResponseWriter, r *http.Request) {
	pj, envName, name := project(r), chi.URLParam(r, "env"), chi.URLParam(r, "coll")
	res := collResource(pj, envName, name)
	if !s.authorize(w, r, auth.PermAdmin, res, envName) {
		return
	}
	var in collInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if (in.Name != "" && in.Name != name) || in.Mode != "" || in.ValueType != "" || in.Encrypted != nil {
		problem(w, 400, "name, mode, value_type and encrypted cannot be changed after creation")
		return
	}
	var out *Collection
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		c, err := getColl(r.Context(), tx, pj, envName, name)
		if err != nil {
			return err
		}
		def, max := c.defaultTTL, c.maxTTL
		changes := map[string]any{}
		if in.DefaultTTL != nil {
			if def, err = config.ParseDuration(*in.DefaultTTL); err != nil {
				return errStatus(400, "default_ttl: %v", err)
			}
			changes["default_ttl"] = *in.DefaultTTL
		}
		if in.MaxTTL != nil {
			if max, err = config.ParseDuration(*in.MaxTTL); err != nil {
				return errStatus(400, "max_ttl: %v", err)
			}
			changes["max_ttl"] = *in.MaxTTL
		}
		if err := validateTTLs(c.Mode, def, max); err != nil {
			return err
		}
		ar, desc := c.AuditReads, c.Description
		if in.AuditReads != nil {
			if !validAuditReads(*in.AuditReads) {
				return errStatus(400, "audit_reads must be '', sampled, all or none")
			}
			ar = *in.AuditReads
			changes["audit_reads"] = ar
		}
		if in.Description != nil {
			desc = *in.Description
			changes["description"] = desc
		}
		if _, err := tx.ExecContext(r.Context(), `UPDATE collections SET default_ttl = ?, max_ttl = ?, audit_reads = ?,
			description = ? WHERE id = ?`, def.Milliseconds(), max.Milliseconds(), ar, desc, c.ID); err != nil {
			return err
		}
		if out, err = getColl(r.Context(), tx, pj, envName, name); err != nil {
			return err
		}
		e := s.ev(r, "collection.update", res, envName)
		e.Detail = map[string]any{"changes": changes}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleDeleteCollection(w http.ResponseWriter, r *http.Request) {
	pj, envName, name := project(r), chi.URLParam(r, "env"), chi.URLParam(r, "coll")
	res := collResource(pj, envName, name)
	if !s.authorize(w, r, auth.PermAdmin, res, envName) {
		return
	}
	if r.URL.Query().Get("confirm") != name {
		problem(w, 400, "deleting a collection removes all its keys; pass ?confirm=<name>")
		return
	}
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		c, err := getColl(r.Context(), tx, pj, envName, name)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(r.Context(), "DELETE FROM collections WHERE id = ?", c.ID); err != nil {
			return err
		}
		e := s.ev(r, "collection.delete", res, envName)
		e.Detail = map[string]any{"keys": c.Keys}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

// ---------------- KV items ----------------

type Item struct {
	Key       string            `json:"key"`
	Value     any               `json:"value,omitempty"`
	Rev       int64             `json:"rev"`
	Labels    map[string]string `json:"labels"`
	Owner     string            `json:"owner"`
	Access    string            `json:"access"` // shared | private (owner and admins only)
	ExpiresAt *int64            `json:"expires_at"`
	CreatedAt int64             `json:"created_at"`
	UpdatedAt int64             `json:"updated_at"`
}

type itemRow struct {
	Item
	raw, dek []byte
	ownerID  sql.NullInt64
}

func keyParam(r *http.Request) (string, error) {
	k := chi.URLParam(r, "key")
	if r.URL.RawPath != "" {
		var err error
		if k, err = url.PathUnescape(k); err != nil {
			return "", errStatus(400, "invalid key encoding")
		}
	}
	if k == "" || len(k) > 512 || !utf8.ValidString(k) || strings.ContainsFunc(k, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		return "", errStatus(400, "key must be 1-512 bytes of printable UTF-8")
	}
	return k, nil
}

func kvAAD(collID int64, key string) []byte { return []byte(fmt.Sprintf("kv/%d/%s", collID, key)) }

const (
	accessShared  = "shared"
	accessPrivate = "private"
)

// kvAdmin reports whether p administers the collection: admins see and
// change every row, private ones included.
func kvAdmin(p *auth.Principal, c *Collection) bool {
	return p.Can(auth.PermAdmin, collResource(c.Project, c.Env, c.Name))
}

// rowAllowed reports whether p may read or write the row: every row of the
// collection for shared rows, only the owner and admins for private rows.
func rowAllowed(p *auth.Principal, c *Collection, it *itemRow) bool {
	if it.Access != accessPrivate {
		return true
	}
	return (p != nil && it.ownerID.Valid && it.ownerID.Int64 == p.ID) || kvAdmin(p, c)
}

// denyRow records a refused access to a private row. Reads and deletes answer
// 404, so a private key is invisible to everyone but its owner and admins.
func (s *Server) denyRow(r *http.Request, c *Collection, action, key string) {
	e := s.ev(r, action, keyResource(c.Project, c.Env, c.Name, key), c.Env)
	e.Outcome, e.Reason = audit.OutcomeDeny, "private key: only its owner and admins"
	s.audit.Log(r.Context(), e)
}

func errPrivate(key string) error {
	return &httpError{status: 403, msg: fmt.Sprintf("key %q is private: only its owner and admins can change it", key), privateKey: key}
}

// auditPrivate logs a write refused inside a transaction (the transaction
// rolled back, and SQLite has one writer, so it is logged afterwards).
func (s *Server) auditPrivate(r *http.Request, c *Collection, action string, err error) {
	var he *httpError
	if errors.As(err, &he) && he.privateKey != "" {
		s.denyRow(r, c, action, he.privateKey)
	}
}

const itemSelect = `SELECT k.key, k.value, k.dek, k.rev, k.labels, k.owner_id, COALESCE(p.name, ''), k.access, k.expires_at,
	k.created_at, k.updated_at FROM kv k LEFT JOIN principals p ON p.id = k.owner_id`

func scanItem(sc interface{ Scan(...any) error }) (*itemRow, error) {
	it := &itemRow{}
	var labels string
	var exp sql.NullInt64
	if err := sc.Scan(&it.Key, &it.raw, &it.dek, &it.Rev, &labels, &it.ownerID, &it.Owner, &it.Access, &exp, &it.CreatedAt, &it.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(labels), &it.Labels)
	if it.Labels == nil {
		it.Labels = map[string]string{}
	}
	if exp.Valid {
		it.ExpiresAt = &exp.Int64
	}
	return it, nil
}

// getItem returns the live (non-expired) item or nil.
func getItem(ctx context.Context, q store.Querier, collID int64, key string) (*itemRow, error) {
	it, err := scanItem(q.QueryRowContext(ctx, itemSelect+` WHERE k.coll_id = ? AND k.key = ?
		AND (k.expires_at IS NULL OR k.expires_at > ?)`, collID, key, store.Now()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return it, err
}

// decodeValue turns the stored bytes into the API representation.
func (s *Server) decodeValue(c *Collection, it *itemRow) (any, error) {
	b := it.raw
	if c.Encrypted {
		var err error
		if b, err = s.kr.Open(it.raw, it.dek, kvAAD(c.ID, it.Key)); err != nil {
			return nil, fmt.Errorf("decrypt %s: %w", it.Key, err)
		}
	}
	switch c.ValueType {
	case "json":
		return json.RawMessage(b), nil
	case "string":
		return string(b), nil
	default:
		return base64.StdEncoding.EncodeToString(b), nil
	}
}

// encodeValue validates an API value and returns the bytes to store.
func encodeValue(c *Collection, v json.RawMessage, maxSize int) ([]byte, error) {
	if len(v) == 0 {
		return nil, errStatus(400, "value is required")
	}
	var out []byte
	switch c.ValueType {
	case "json":
		var buf bytes.Buffer
		if err := json.Compact(&buf, v); err != nil {
			return nil, errStatus(400, "value must be valid JSON")
		}
		out = buf.Bytes()
	case "string":
		var str string
		if err := json.Unmarshal(v, &str); err != nil {
			return nil, errStatus(400, "value must be a JSON string in a string collection")
		}
		out = []byte(str)
	case "bytes":
		var str string
		if err := json.Unmarshal(v, &str); err != nil {
			return nil, errStatus(400, "value must be a base64 string in a bytes collection")
		}
		b, err := base64.StdEncoding.DecodeString(str)
		if err != nil {
			return nil, errStatus(400, "value is not valid base64")
		}
		out = b
	}
	if len(out) > maxSize {
		return nil, errStatus(413, "value is larger than %d bytes", maxSize)
	}
	return out, nil
}

// ttlArg is a parsed "ttl" field: absent, null (no expiry) or a duration.
type ttlArg struct {
	set  bool
	null bool
	d    time.Duration
}

func parseTTL(raw json.RawMessage) (ttlArg, error) {
	if len(raw) == 0 {
		return ttlArg{}, nil
	}
	if string(raw) == "null" {
		return ttlArg{set: true, null: true}, nil
	}
	var n float64
	if err := json.Unmarshal(raw, &n); err == nil {
		return ttlArg{set: true, d: time.Duration(n * float64(time.Second))}, nil
	}
	var str string
	if err := json.Unmarshal(raw, &str); err != nil {
		return ttlArg{}, errStatus(400, "ttl must be seconds, a duration like \"30m\"/\"7d\", or null")
	}
	d, err := config.ParseDuration(str)
	if err != nil {
		return ttlArg{}, errStatus(400, "ttl: %v", err)
	}
	return ttlArg{set: true, d: d}, nil
}

// expiry computes the new expires_at. keep is the current value (for "unchanged").
func expiry(c *Collection, t ttlArg, keep *int64, isNew, replace bool) (*int64, error) {
	if c.Mode == "persistent" {
		if t.set && !t.null {
			return nil, errStatus(400, "collection %s is persistent: ttl is not allowed", c.Name)
		}
		return nil, nil
	}
	if !t.set {
		if !isNew && !replace {
			return keep, nil
		}
		if c.defaultTTL == 0 {
			return nil, nil
		}
		t = ttlArg{set: true, d: c.defaultTTL}
	}
	if t.null {
		if c.Mode == "expiring" {
			return nil, errStatus(400, "collection %s is expiring: every key needs a ttl", c.Name)
		}
		return nil, nil
	}
	if t.d <= 0 {
		return nil, errStatus(400, "ttl must be positive")
	}
	if c.maxTTL > 0 && t.d > c.maxTTL {
		return nil, errStatus(400, "ttl exceeds the collection max_ttl (%s)", c.MaxTTL)
	}
	e := store.Now() + t.d.Milliseconds()
	return &e, nil
}

func validateLabels(l map[string]string) error {
	if len(l) > 32 {
		return errStatus(400, "at most 32 labels")
	}
	for k, v := range l {
		if !labelKeyRe.MatchString(k) || len(v) > 256 {
			return errStatus(400, "invalid label %q", k)
		}
	}
	return nil
}

func etag(rev int64) string { return strconv.Quote(strconv.FormatInt(rev, 10)) }

func parseETag(h string) (int64, bool) {
	h = strings.TrimPrefix(strings.TrimSpace(h), "W/")
	if u, err := strconv.Unquote(h); err == nil {
		h = u
	}
	n, err := strconv.ParseInt(h, 10, 64)
	return n, err == nil
}

// kvCtx resolves env/collection/key and checks perm.
func (s *Server) kvCtx(w http.ResponseWriter, r *http.Request, perm auth.Perm, withKey bool) (*Collection, string, bool) {
	pj, envName, collName := project(r), chi.URLParam(r, "env"), chi.URLParam(r, "coll")
	key := ""
	res := collResource(pj, envName, collName)
	if withKey {
		var err error
		if key, err = keyParam(r); err != nil {
			s.fail(w, r, err)
			return nil, "", false
		}
		res = keyResource(pj, envName, collName, key)
	}
	if !s.authorize(w, r, perm, res, envName) {
		return nil, "", false
	}
	c, err := getColl(r.Context(), s.st.R, pj, envName, collName)
	if err != nil {
		s.fail(w, r, err)
		return nil, "", false
	}
	return c, key, true
}

func (s *Server) readEvent(r *http.Request, c *Collection, action, res string, detail map[string]any) {
	e := s.ev(r, action, res, c.Env)
	if detail != nil {
		if e.Detail == nil {
			e.Detail = map[string]any{}
		}
		for k, v := range detail {
			e.Detail[k] = v
		}
	}
	s.audit.Read(r.Context(), e, c.AuditReads)
}

func (s *Server) handleKVList(w http.ResponseWriter, r *http.Request) {
	c, _, ok := s.kvCtx(w, r, auth.PermRead, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	withValues := q.Get("values") != "0"
	sqlq := itemSelect + " WHERE k.coll_id = ? AND (k.expires_at IS NULL OR k.expires_at > ?)"
	args := []any{c.ID, store.Now()}
	if me := principal(r); !kvAdmin(me, c) { // private rows of others are not listed
		sqlq += " AND (k.access = 'shared' OR k.owner_id = ?)"
		args = append(args, me.ID)
	}
	if pfx := q.Get("prefix"); pfx != "" {
		sqlq += " AND k.key >= ? AND substr(k.key, 1, ?) = ?"
		args = append(args, pfx, utf8.RuneCountInString(pfx), pfx)
	}
	if cur := q.Get("cursor"); cur != "" {
		sqlq += " AND k.key > ?"
		args = append(args, cur)
	}
	for _, l := range q["label"] {
		k, v, ok := strings.Cut(l, "=")
		if !ok || !labelKeyRe.MatchString(k) {
			problem(w, 400, "label filter must be key=value")
			return
		}
		sqlq += ` AND json_extract(k.labels, '$."` + k + `"') = ?`
		args = append(args, v)
	}
	sqlq += " ORDER BY k.key LIMIT ?"
	args = append(args, limit+1)
	rows, err := s.st.R.QueryContext(r.Context(), sqlq, args...)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer rows.Close()
	items := []Item{}
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if withValues {
			if it.Value, err = s.decodeValue(c, it); err != nil {
				s.fail(w, r, err)
				return
			}
		}
		items = append(items, it.Item)
	}
	next := ""
	if len(items) > limit {
		items = items[:limit]
		next = items[limit-1].Key
	}
	if withValues {
		s.readEvent(r, c, "kv.list", collResource(c.Project, c.Env, c.Name), map[string]any{"returned": len(items)})
	}
	writeJSON(w, 200, map[string]any{"items": items, "next_cursor": next})
}

func (s *Server) handleKVGet(w http.ResponseWriter, r *http.Request) {
	c, key, ok := s.kvCtx(w, r, auth.PermRead, true)
	if !ok {
		return
	}
	it, err := getItem(r.Context(), s.st.R, c.ID, key)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	res := keyResource(c.Project, c.Env, c.Name, key)
	if it != nil && !rowAllowed(principal(r), c, it) {
		s.denyRow(r, c, "kv.get", key)
		it = nil
	}
	if it == nil {
		problem(w, 404, "key not found")
		return
	}
	if it.Value, err = s.decodeValue(c, it); err != nil {
		s.fail(w, r, err)
		return
	}
	s.readEvent(r, c, "kv.get", res, nil)
	w.Header().Set("ETag", etag(it.Rev))
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		if rev, ok := parseETag(inm); ok && rev == it.Rev {
			w.WriteHeader(304)
			return
		}
	}
	writeJSON(w, 200, it.Item)
}

type kvWrite struct {
	Op     string             `json:"op,omitempty"` // batch only: put | delete
	Key    string             `json:"key,omitempty"`
	Value  json.RawMessage    `json:"value"`
	TTL    json.RawMessage    `json:"ttl"`
	Labels *map[string]string `json:"labels"`
	IfRev  *int64             `json:"if_rev,omitempty"` // 0 = must not exist
	Access *string            `json:"access"`           // shared | private; owner or admin only
}

// applyPut writes one key inside tx. replace=true for PUT semantics.
func (s *Server) applyPut(ctx context.Context, tx *store.Tx, c *Collection, key string, in kvWrite, p *auth.Principal, replace bool) (*itemRow, bool, error) {
	cur, err := getItem(ctx, tx, c.ID, key)
	if err != nil {
		return nil, false, err
	}
	if cur != nil && !rowAllowed(p, c, cur) {
		return nil, false, errPrivate(key)
	}
	access := accessShared
	if cur != nil {
		access = cur.Access
	}
	if in.Access != nil && *in.Access != access {
		if *in.Access != accessShared && *in.Access != accessPrivate {
			return nil, false, errStatus(400, "access must be shared or private")
		}
		if cur != nil && !(cur.ownerID.Valid && cur.ownerID.Int64 == p.ID) && !kvAdmin(p, c) {
			return nil, false, errStatus(403, "only the owner of key %q or an admin can change its access", key)
		}
		access = *in.Access
	}
	if in.IfRev != nil {
		if (*in.IfRev == 0 && cur != nil) || (*in.IfRev != 0 && (cur == nil || cur.Rev != *in.IfRev)) {
			return nil, false, errStatus(412, "precondition failed for key %q", key)
		}
	}
	if cur == nil && !replace && len(in.Value) == 0 {
		return nil, false, errStatus(404, "key not found")
	}
	t, err := parseTTL(in.TTL)
	if err != nil {
		return nil, false, err
	}
	var keep *int64
	if cur != nil {
		keep = cur.ExpiresAt
	}
	exp, err := expiry(c, t, keep, cur == nil, replace)
	if err != nil {
		return nil, false, err
	}
	labels := map[string]string{}
	if cur != nil { // labels are kept unless given, also on PUT
		labels = cur.Labels
	}
	if in.Labels != nil {
		if err := validateLabels(*in.Labels); err != nil {
			return nil, false, err
		}
		labels = *in.Labels
	}
	lj, _ := json.Marshal(labels)
	var stored, dek []byte
	if len(in.Value) > 0 {
		val, err := encodeValue(c, in.Value, s.cfg.KV.MaxValueSize)
		if err != nil {
			return nil, false, err
		}
		stored = val
		if c.Encrypted {
			if stored, dek, err = s.kr.Seal(val, kvAAD(c.ID, key)); err != nil {
				return nil, false, err
			}
		}
	} else {
		stored, dek = cur.raw, cur.dek
	}
	now := store.Now()
	rev := int64(1)
	created := now
	owner := any(nil)
	if p != nil && p.ID > 0 {
		owner = p.ID
	}
	if cur != nil {
		rev, created = cur.Rev+1, cur.CreatedAt
		if cur.ownerID.Valid {
			owner = cur.ownerID.Int64
		}
	}
	// INSERT OR REPLACE also overwrites an expired-but-not-yet-swept row.
	_, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO kv(coll_id, key, value, dek, rev, owner_id, labels, access, expires_at,
		created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, c.ID, key, stored, dek, rev, owner, string(lj), access, exp, created, now)
	if err != nil {
		return nil, false, err
	}
	it := &itemRow{Item: Item{Key: key, Rev: rev, Labels: labels, Access: access, ExpiresAt: exp, CreatedAt: created, UpdatedAt: now}}
	if cur != nil {
		it.Owner = cur.Owner
	} else if p != nil {
		it.Owner = p.Name
	}
	return it, cur == nil, nil
}

func (s *Server) writeKV(w http.ResponseWriter, r *http.Request, replace bool) {
	c, key, ok := s.kvCtx(w, r, auth.PermWrite, true)
	if !ok {
		return
	}
	var in kvWrite
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if in.Op != "" || in.Key != "" || in.IfRev != nil {
		problem(w, 400, "op, key and if_rev are only valid in _batch; use If-Match / If-None-Match headers")
		return
	}
	if replace && len(in.Value) == 0 {
		problem(w, 400, "value is required")
		return
	}
	if inm := r.Header.Get("If-None-Match"); inm == "*" {
		zero := int64(0)
		in.IfRev = &zero
	}
	if im := r.Header.Get("If-Match"); im != "" {
		rev, ok := parseETag(im)
		if !ok {
			problem(w, 400, "If-Match must be a revision ETag")
			return
		}
		in.IfRev = &rev
	}
	res := keyResource(c.Project, c.Env, c.Name, key)
	var it *itemRow
	var created bool
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		var err error
		it, created, err = s.applyPut(r.Context(), tx, c, key, in, principal(r), replace)
		if err != nil {
			return err
		}
		action := "kv.update"
		if created {
			action = "kv.create"
		}
		e := s.ev(r, action, res, c.Env)
		if e.Detail == nil {
			e.Detail = map[string]any{}
		}
		e.Detail["rev"], e.Detail["expires_at"], e.Detail["access"] = it.Rev, it.ExpiresAt, it.Access
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.auditPrivate(r, c, "kv.write", err)
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(it.Rev))
	status := 200
	if created {
		status = 201
	}
	writeJSON(w, status, it.Item)
}

func (s *Server) handleKVPut(w http.ResponseWriter, r *http.Request)   { s.writeKV(w, r, true) }
func (s *Server) handleKVPatch(w http.ResponseWriter, r *http.Request) { s.writeKV(w, r, false) }

func (s *Server) handleKVDelete(w http.ResponseWriter, r *http.Request) {
	c, key, ok := s.kvCtx(w, r, auth.PermWrite, true)
	if !ok {
		return
	}
	var ifRev *int64
	if im := r.Header.Get("If-Match"); im != "" {
		rev, ok := parseETag(im)
		if !ok {
			problem(w, 400, "If-Match must be a revision ETag")
			return
		}
		ifRev = &rev
	}
	res := keyResource(c.Project, c.Env, c.Name, key)
	hidden := false
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		cur, err := getItem(r.Context(), tx, c.ID, key)
		if err != nil {
			return err
		}
		if cur != nil && !rowAllowed(principal(r), c, cur) {
			hidden, cur = true, nil // logged after the transaction (one writer at a time)
		}
		if cur == nil {
			return errStatus(404, "key not found")
		}
		if ifRev != nil && cur.Rev != *ifRev {
			return errStatus(412, "precondition failed: key is at rev %d", cur.Rev)
		}
		if _, err := tx.ExecContext(r.Context(), "DELETE FROM kv WHERE coll_id = ? AND key = ?", c.ID, key); err != nil {
			return err
		}
		e := s.ev(r, "kv.delete", res, c.Env)
		if e.Detail == nil {
			e.Detail = map[string]any{}
		}
		e.Detail["rev"] = cur.Rev
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if hidden {
		s.denyRow(r, c, "kv.delete", key)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) handleKVIncr(w http.ResponseWriter, r *http.Request) {
	c, key, ok := s.kvCtx(w, r, auth.PermWrite, true)
	if !ok {
		return
	}
	if c.ValueType == "bytes" {
		problem(w, 400, "incr is not supported on bytes collections")
		return
	}
	var in struct {
		By  *int64          `json:"by"`
		TTL json.RawMessage `json:"ttl"`
	}
	if r.ContentLength != 0 {
		if err := decode(r, &in); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	by := int64(1)
	if in.By != nil {
		by = *in.By
	}
	res := keyResource(c.Project, c.Env, c.Name, key)
	var it *itemRow
	var newVal int64
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		cur, err := getItem(r.Context(), tx, c.ID, key)
		if err != nil {
			return err
		}
		var n int64
		if cur != nil && !rowAllowed(principal(r), c, cur) {
			return errPrivate(key)
		}
		if cur != nil {
			v, err := s.decodeValue(c, cur)
			if err != nil {
				return err
			}
			var str string
			switch x := v.(type) {
			case json.RawMessage:
				str = string(x)
			case string:
				str = x
			}
			if n, err = strconv.ParseInt(strings.TrimSpace(str), 10, 64); err != nil {
				return errStatus(409, "current value is not an integer")
			}
		}
		newVal = n + by
		var raw json.RawMessage
		if c.ValueType == "json" {
			raw = json.RawMessage(strconv.FormatInt(newVal, 10))
		} else {
			raw, _ = json.Marshal(strconv.FormatInt(newVal, 10))
		}
		it, _, err = s.applyPut(r.Context(), tx, c, key, kvWrite{Value: raw, TTL: in.TTL}, principal(r), false)
		if err != nil {
			return err
		}
		e := s.ev(r, "kv.incr", res, c.Env)
		if e.Detail == nil {
			e.Detail = map[string]any{}
		}
		e.Detail["by"], e.Detail["rev"] = by, it.Rev
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.auditPrivate(r, c, "kv.incr", err)
		s.fail(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(it.Rev))
	it.Value = newVal
	writeJSON(w, 200, it.Item)
}

func (s *Server) handleKVBatch(w http.ResponseWriter, r *http.Request) {
	c, _, ok := s.kvCtx(w, r, auth.PermWrite, false)
	if !ok {
		return
	}
	var in struct {
		Ops []kvWrite `json:"ops"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if len(in.Ops) == 0 || len(in.Ops) > 100 {
		problem(w, 400, "ops must contain 1-100 operations")
		return
	}
	p := principal(r)
	for i, op := range in.Ops {
		if !p.Can(auth.PermWrite, keyResource(c.Project, c.Env, c.Name, op.Key)) {
			problem(w, 403, fmt.Sprintf("op %d: no write permission on key %q", i, op.Key))
			return
		}
	}
	results := make([]Item, 0, len(in.Ops))
	keys := make([]string, 0, len(in.Ops))
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		for i, op := range in.Ops {
			if op.Key == "" || len(op.Key) > 512 {
				return errStatus(400, "op %d: key is required", i)
			}
			keys = append(keys, op.Key)
			switch op.Op {
			case "put", "":
				it, _, err := s.applyPut(r.Context(), tx, c, op.Key, op, p, true)
				if err != nil {
					return fmt.Errorf("op %d: %w", i, err)
				}
				results = append(results, it.Item)
			case "delete":
				cur, err := getItem(r.Context(), tx, c.ID, op.Key)
				if err != nil {
					return err
				}
				if cur != nil && !rowAllowed(p, c, cur) {
					return fmt.Errorf("op %d: %w", i, errPrivate(op.Key))
				}
				if op.IfRev != nil && (cur == nil || cur.Rev != *op.IfRev) {
					return errStatus(412, "op %d: precondition failed for key %q", i, op.Key)
				}
				if _, err := tx.ExecContext(r.Context(), "DELETE FROM kv WHERE coll_id = ? AND key = ?", c.ID, op.Key); err != nil {
					return err
				}
				results = append(results, Item{Key: op.Key})
			default:
				return errStatus(400, "op %d: op must be put or delete", i)
			}
		}
		e := s.ev(r, "kv.batch", collResource(c.Project, c.Env, c.Name), c.Env)
		if e.Detail == nil {
			e.Detail = map[string]any{}
		}
		e.Detail["ops"], e.Detail["keys"] = len(in.Ops), keys
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.auditPrivate(r, c, "kv.batch", err)
		var he *httpError
		if errors.As(err, &he) {
			problem(w, he.status, err.Error())
			return
		}
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"results": results})
}

// runSweeper deletes expired keys in batches.
func (s *Server) runSweeper(ctx context.Context) {
	t := time.NewTicker(s.cfg.KV.SweepInterval.D())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			total := int64(0)
			for {
				res, err := s.st.W.ExecContext(ctx, `DELETE FROM kv WHERE (coll_id, key) IN (SELECT coll_id, key FROM kv
					WHERE expires_at IS NOT NULL AND expires_at <= ? LIMIT 1000)`, store.Now())
				if err != nil {
					if ctx.Err() == nil {
						s.log.Error("kv sweep failed", "err", err)
					}
					break
				}
				n, _ := res.RowsAffected()
				total += n
				if n < 1000 {
					break
				}
			}
			if total > 0 {
				s.log.Debug("kv sweep", "expired_deleted", total)
			}
		}
	}
}
