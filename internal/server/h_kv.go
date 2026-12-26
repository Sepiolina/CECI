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
	"ceci/internal/interp"
	"ceci/internal/policy"
	"ceci/internal/store"
)

// collNameRe is shared with ${kv:…} references in configs.
var collNameRe = interp.CollectionRe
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
	// RLS is the collection's row-level security policy (null when off).
	RLS *policy.RLS `json:"rls"`

	defaultTTL, maxTTL time.Duration
}

const collSelect = `SELECT c.id, c.env_id, p.name, e.name, c.name, c.mode, c.default_ttl, c.max_ttl, c.value_type, c.encrypted,
	c.audit_reads, c.description, c.created_at, c.rls_policy,
	(SELECT COUNT(*) FROM kv k WHERE k.coll_id = c.id AND (k.expires_at IS NULL OR k.expires_at > ?))
	FROM collections c JOIN environments e ON e.id = c.env_id JOIN projects p ON p.id = e.project_id`

func scanColl(sc interface{ Scan(...any) error }) (*Collection, error) {
	c := &Collection{}
	var dt, mt int64
	var rls string
	if err := sc.Scan(&c.ID, &c.EnvID, &c.Project, &c.Env, &c.Name, &c.Mode, &dt, &mt, &c.ValueType, &c.Encrypted, &c.AuditReads,
		&c.Description, &c.CreatedAt, &rls, &c.Keys); err != nil {
		return nil, err
	}
	if rls != "" {
		p := &policy.RLS{}
		if json.Unmarshal([]byte(rls), p) != nil {
			// A policy that cannot be read refuses everything until a new one is saved.
			p = &policy.RLS{Read: "false", Create: "false", Write: "false", Delete: "false"}
		}
		if !p.Empty() {
			c.RLS = p
		}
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
	pols, err := s.netPolicies(r.Context())
	if err != nil {
		return nil, err
	}
	out := []*Collection{}
	for rows.Next() {
		c, err := scanColl(rows)
		if err != nil {
			return nil, err
		}
		if p.Can(auth.PermRead, collResource(c.Project, c.Env, c.Name)) && envReachable(r, pols, c.Project, c.Env) {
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
	Name        string      `json:"name"`
	Mode        string      `json:"mode"`
	DefaultTTL  *string     `json:"default_ttl"`
	MaxTTL      *string     `json:"max_ttl"`
	ValueType   string      `json:"value_type"`
	Encrypted   *bool       `json:"encrypted"`
	AuditReads  *string     `json:"audit_reads"`
	Description *string     `json:"description"`
	RLS         *policy.RLS `json:"rls"`
}

// rlsJSON validates a policy and returns what to store ("" when off).
func rlsJSON(p *policy.RLS) (string, error) {
	if p.Empty() {
		return "", nil
	}
	if err := p.Validate(); err != nil {
		return "", errStatus(400, "row-level security: %v", err)
	}
	b, _ := json.Marshal(p)
	return string(b), nil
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
	rls, err := rlsJSON(in.RLS)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var out *Collection
	err = s.st.Tx(r.Context(), func(tx *store.Tx) error {
		env, err := getEnv(r.Context(), tx, pj, envName)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(r.Context(), `INSERT INTO collections(env_id, name, mode, default_ttl, max_ttl, value_type,
			encrypted, audit_reads, description, rls_policy, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			env.ID, in.Name, in.Mode, def.Milliseconds(), max.Milliseconds(), in.ValueType, enc, ar, desc, rls, store.Now())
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
			"value_type": in.ValueType, "encrypted": enc, "rls": out.RLS}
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
		rls, _ := rlsJSON(c.RLS)
		if in.RLS != nil {
			if rls, err = rlsJSON(in.RLS); err != nil {
				return err
			}
			changes["rls"] = in.RLS
		}
		if _, err := tx.ExecContext(r.Context(), `UPDATE collections SET default_ttl = ?, max_ttl = ?, audit_reads = ?,
			description = ?, rls_policy = ? WHERE id = ?`, def.Milliseconds(), max.Milliseconds(), ar, desc, rls, c.ID); err != nil {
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
	return k, validKey(k)
}

func validKey(k string) error {
	if k == "" || len(k) > 512 || !utf8.ValidString(k) || strings.ContainsFunc(k, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		return errStatus(400, "key must be 1-512 bytes of printable UTF-8")
	}
	return nil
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

// rowCheck decides one KV operation on one row: private rows first, then the
// collection's row-level security policy. It returns "" when allowed, or why
// not. action is read, create, write or delete; it is nil for a new key;
// labels are the labels the request writes (nil when it writes none).
func (s *Server) rowCheck(r *http.Request, c *Collection, action string, it *itemRow, key string, labels map[string]string) string {
	p := principal(r)
	if it != nil && !rowAllowed(p, c, it) {
		return "private key: only its owner and admins"
	}
	if c.RLS.Empty() || c.RLS.Expr(action) == "" {
		return ""
	}
	ok, err := c.RLS.Eval(action, s.rlsInput(r, c, action, p, it, key, labels))
	if err != nil {
		return fmt.Sprintf("row-level security: the %s policy failed (%v)", action, err)
	}
	if !ok {
		return fmt.Sprintf("row-level security: the %s policy does not allow it", action)
	}
	return ""
}

// rlsInput is what a policy sees. See package policy for the fields.
func (s *Server) rlsInput(r *http.Request, c *Collection, action string, p *auth.Principal, it *itemRow, key string, labels map[string]string) policy.Input {
	if labels == nil {
		labels = map[string]string{}
	}
	pr := map[string]any{"id": int64(0), "name": "", "kind": "", "groups": []string{}, "roles": []string{}, "admin": false}
	if p != nil {
		groups := p.Groups
		if groups == nil {
			groups = []string{}
		}
		pr = map[string]any{"id": p.ID, "name": p.Name, "kind": p.Kind, "groups": groups,
			"roles": p.RolesOn(collResource(c.Project, c.Env, c.Name)), "admin": kvAdmin(p, c)}
	}
	now := store.Now()
	var row map[string]any
	if it == nil { // a key that does not exist yet: the row as it would be created
		row = map[string]any{"key": key, "owner": pr["id"], "owner_name": pr["name"], "labels": labels, "access": accessShared,
			"created_at": now, "updated_at": now, "expires_at": int64(0)}
	} else {
		owner := int64(0)
		if it.ownerID.Valid {
			owner = it.ownerID.Int64
		}
		exp := int64(0)
		if it.ExpiresAt != nil {
			exp = *it.ExpiresAt
		}
		rl := it.Labels
		if rl == nil {
			rl = map[string]string{}
		}
		row = map[string]any{"key": it.Key, "owner": owner, "owner_name": it.Owner, "labels": rl, "access": it.Access,
			"created_at": it.CreatedAt, "updated_at": it.UpdatedAt, "expires_at": exp}
	}
	req := map[string]any{"ip": info(r).IP, "project": c.Project, "env": c.Env, "collection": c.Name,
		"action": action, "labels": labels}
	return policy.Input{Principal: pr, Row: row, Request: req, Now: now}
}

// denyRow records a refused row access. Reads and deletes answer 404, so a
// row the caller may not see does not exist from its point of view.
func (s *Server) denyRow(r *http.Request, c *Collection, action, key, why string) {
	s.metrics.deny("row")
	e := s.ev(r, action, keyResource(c.Project, c.Env, c.Name, key), c.Env)
	e.Outcome, e.Reason = audit.OutcomeDeny, why
	s.audit.Log(r.Context(), e)
}

func errRowDenied(key, why string) error {
	return &httpError{status: 403, msg: fmt.Sprintf("key %q: %s", key, why), deniedKey: key, deniedWhy: why}
}

// auditDenied logs a write refused inside a transaction (the transaction
// rolled back, and SQLite has one writer, so it is logged afterwards).
func (s *Server) auditDenied(r *http.Request, c *Collection, action string, err error) {
	var he *httpError
	if errors.As(err, &he) && he.deniedKey != "" {
		s.denyRow(r, c, action, he.deniedKey, he.deniedWhy)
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
	if r.URL.Query().Get("watch") == "1" {
		s.watchKV(w, r, c)
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, 500)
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
	for _, l := range q["label"] {
		k, v, ok := strings.Cut(l, "=")
		if !ok || !labelKeyRe.MatchString(k) {
			problem(w, 400, "label filter must be key=value")
			return
		}
		sqlq += ` AND json_extract(k.labels, '$."` + k + `"') = ?`
		args = append(args, v)
	}
	// Fetch in batches after the cursor. With a read policy, rows it refuses
	// are skipped and the next batch fills the page; at most maxScan rows are
	// looked at per request, then next_cursor continues from there.
	const maxScan = 5000
	filter := c.RLS.Expr("read") != ""
	batch := limit + 1
	if filter {
		batch = 200
	}
	cursor := q.Get("cursor")
	items := []Item{}
	scanned, lastSeen, more := 0, "", true
	for more && len(items) <= limit && scanned < maxScan {
		bq, bargs := sqlq, append([]any{}, args...)
		if cursor != "" {
			bq += " AND k.key > ?"
			bargs = append(bargs, cursor)
		}
		bq += " ORDER BY k.key LIMIT ?"
		bargs = append(bargs, batch)
		rows, err := s.st.R.QueryContext(r.Context(), bq, bargs...)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		n := 0
		for rows.Next() {
			it, err := scanItem(rows)
			if err != nil {
				rows.Close()
				s.fail(w, r, err)
				return
			}
			n++
			scanned++
			cursor, lastSeen = it.Key, it.Key
			if filter && s.rowCheck(r, c, "read", it, it.Key, nil) != "" {
				continue
			}
			if len(items) > limit {
				continue // one extra is enough to know there is a next page
			}
			if withValues {
				if it.Value, err = s.decodeValue(c, it); err != nil {
					rows.Close()
					s.fail(w, r, err)
					return
				}
			}
			items = append(items, it.Item)
		}
		rows.Close()
		more = n == batch
	}
	next := ""
	switch {
	case len(items) > limit:
		items = items[:limit]
		next = items[limit-1].Key
	case more && scanned >= maxScan:
		next = lastSeen // stopped scanning; continue after the last row looked at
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
	if it != nil {
		if why := s.rowCheck(r, c, "read", it, key, nil); why != "" {
			s.denyRow(r, c, "kv.get", key, why)
			it = nil
		}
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
func (s *Server) applyPut(r *http.Request, tx *store.Tx, c *Collection, key string, in kvWrite, replace bool) (*itemRow, bool, error) {
	ctx, p := r.Context(), principal(r)
	cur, err := getItem(ctx, tx, c.ID, key)
	if err != nil {
		return nil, false, err
	}
	var newLabels map[string]string
	if in.Labels != nil {
		newLabels = *in.Labels
	}
	action := "write"
	if cur == nil {
		action = "create"
	}
	if why := s.rowCheck(r, c, action, cur, key, newLabels); why != "" {
		return nil, false, errRowDenied(key, why)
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
	if id, ok := owner.(int64); ok {
		it.ownerID = sql.NullInt64{Int64: id, Valid: true}
	}
	s.publishAfter(tx, kvChange(c, "put", it))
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
		it, created, err = s.applyPut(r, tx, c, key, in, replace)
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
		s.auditDenied(r, c, "kv.write", err)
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
	hidden := ""
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		cur, err := getItem(r.Context(), tx, c.ID, key)
		if err != nil {
			return err
		}
		if cur != nil {
			if why := s.rowCheck(r, c, "delete", cur, key, nil); why != "" {
				hidden, cur = why, nil // logged after the transaction (one writer at a time)
			}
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
		s.publishAfter(tx, kvChange(c, "delete", cur))
		e := s.ev(r, "kv.delete", res, c.Env)
		if e.Detail == nil {
			e.Detail = map[string]any{}
		}
		e.Detail["rev"] = cur.Rev
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if hidden != "" {
		s.denyRow(r, c, "kv.delete", key, hidden)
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
		if cur != nil { // incr returns the value, so it needs read as well as write
			if why := s.rowCheck(r, c, "read", cur, key, nil); why != "" {
				return errRowDenied(key, why)
			}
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
		if (newVal > n) != (by > 0) && by != 0 {
			return errStatus(409, "the result is too large for a 64-bit integer")
		}
		var raw json.RawMessage
		if c.ValueType == "json" {
			raw = json.RawMessage(strconv.FormatInt(newVal, 10))
		} else {
			raw, _ = json.Marshal(strconv.FormatInt(newVal, 10))
		}
		it, _, err = s.applyPut(r, tx, c, key, kvWrite{Value: raw, TTL: in.TTL}, false)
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
		s.auditDenied(r, c, "kv.incr", err)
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
			// Deleting stays possible for odd keys that older versions let in.
			if err := validKey(op.Key); err != nil && (op.Op != "delete" || op.Key == "") {
				return fmt.Errorf("op %d: %w", i, err)
			}
			keys = append(keys, op.Key)
			switch op.Op {
			case "put", "":
				it, _, err := s.applyPut(r, tx, c, op.Key, op, true)
				if err != nil {
					return fmt.Errorf("op %d: %w", i, err)
				}
				results = append(results, it.Item)
			case "delete":
				cur, err := getItem(r.Context(), tx, c.ID, op.Key)
				if err != nil {
					return err
				}
				if cur != nil {
					if why := s.rowCheck(r, c, "delete", cur, op.Key, nil); why != "" {
						return fmt.Errorf("op %d: %w", i, errRowDenied(op.Key, why))
					}
				}
				if op.IfRev != nil && (cur == nil || cur.Rev != *op.IfRev) {
					return errStatus(412, "op %d: precondition failed for key %q", i, op.Key)
				}
				if _, err := tx.ExecContext(r.Context(), "DELETE FROM kv WHERE coll_id = ? AND key = ?", c.ID, op.Key); err != nil {
					return err
				}
				if cur != nil {
					s.publishAfter(tx, kvChange(c, "delete", cur))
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
		s.auditDenied(r, c, "kv.batch", err)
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
			if n := s.sweepOnce(ctx); n > 0 {
				s.metrics.swept(n)
				s.log.Debug("kv sweep", "expired_deleted", n)
			}
		}
	}
}

// sweepOnce deletes expired keys in batches and announces each one to live
// streams as "expire". It returns how many were deleted.
func (s *Server) sweepOnce(ctx context.Context) int64 {
	total := int64(0)
	colls := map[int64]*Collection{}
	for {
		rows, err := s.st.W.QueryContext(ctx, `DELETE FROM kv WHERE (coll_id, key) IN (SELECT coll_id, key FROM kv
			WHERE expires_at IS NOT NULL AND expires_at <= ? LIMIT 1000)
			RETURNING coll_id, key, rev, owner_id, access, labels, expires_at, created_at, updated_at`, store.Now())
		if err != nil {
			if ctx.Err() == nil {
				s.log.Error("kv sweep failed", "err", err)
			}
			return total
		}
		var gone []change
		n := int64(0)
		for rows.Next() {
			it := &itemRow{}
			var cid int64
			var labels string
			var exp sql.NullInt64
			if err := rows.Scan(&cid, &it.Key, &it.Rev, &it.ownerID, &it.Access, &labels, &exp, &it.CreatedAt, &it.UpdatedAt); err != nil {
				continue
			}
			n++
			_ = json.Unmarshal([]byte(labels), &it.Labels)
			if exp.Valid {
				it.ExpiresAt = &exp.Int64
			}
			c, ok := colls[cid]
			if !ok {
				c, _ = scanColl(s.st.R.QueryRowContext(ctx, collSelect+" WHERE c.id = ?", store.Now(), cid))
				colls[cid] = c
			}
			if c != nil {
				gone = append(gone, kvChange(c, "expire", it))
			}
		}
		rows.Close()
		for _, ev := range gone {
			s.bus.publish(ev)
		}
		total += n
		if n < 1000 {
			return total
		}
	}
}

// handleRLSTest evaluates a policy (the one sent, or the collection's) for a
// principal and a key, without changing anything. Admins only.
func (s *Server) handleRLSTest(w http.ResponseWriter, r *http.Request) {
	pj, envName, name := project(r), chi.URLParam(r, "env"), chi.URLParam(r, "coll")
	if !s.authorize(w, r, auth.PermAdmin, collResource(pj, envName, name), envName) {
		return
	}
	var in struct {
		Policy    *policy.RLS       `json:"policy"`
		Action    string            `json:"action"`
		Principal string            `json:"principal"`
		Key       string            `json:"key"`
		Labels    map[string]string `json:"labels"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	switch in.Action {
	case "read", "create", "write", "delete":
	default:
		problem(w, 400, "action must be read, create, write or delete")
		return
	}
	if in.Key == "" {
		problem(w, 400, "key is required")
		return
	}
	c, err := getColl(r.Context(), s.st.R, pj, envName, name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	pol := c.RLS
	if in.Policy != nil {
		if err := in.Policy.Validate(); err != nil {
			writeJSON(w, 200, map[string]any{"allowed": false, "error": err.Error()})
			return
		}
		pol = in.Policy
	}
	who := principal(r)
	if in.Principal != "" {
		if who, err = s.auth.PrincipalByName(r.Context(), s.st.R, in.Principal); err != nil {
			problem(w, 404, fmt.Sprintf("principal %q not found", in.Principal))
			return
		}
	}
	it, err := getItem(r.Context(), s.st.R, c.ID, in.Key)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := map[string]any{"row_exists": it != nil, "principal": who.Name, "expression": pol.Expr(in.Action)}
	if it == nil && in.Action != "create" {
		out["note"] = "the key does not exist, so the policy sees it as it would be created"
	}
	if it != nil && in.Action == "create" {
		out["note"] = "the key exists, so a write would use the write policy"
	}
	ok, err := pol.Eval(in.Action, s.rlsInput(r, c, in.Action, who, it, in.Key, in.Labels))
	out["allowed"] = ok
	if err != nil {
		out["error"] = err.Error()
	}
	if it != nil && !rowAllowed(who, c, it) {
		out["allowed"], out["note"] = false, "the key is private: only its owner and admins, whatever the policy says"
	}
	writeJSON(w, 200, out)
}
