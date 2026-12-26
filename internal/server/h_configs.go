package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"ceci/internal/auth"
	"ceci/internal/configs"
	"ceci/internal/crypto"
	"ceci/internal/store"
)

var configNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

const maxConfigSize = 4 << 20

func configResource(pj, env, name string) string { return envResource(pj, env) + "/config/" + name }

type ConfigFile struct {
	ID          int64    `json:"id"`
	Project     string   `json:"project"`
	Env         string   `json:"env"`
	Name        string   `json:"name"`
	Format      string   `json:"format"`
	SecretKeys  []string `json:"secret_keys"`
	Interpolate bool     `json:"interpolate"`
	HeadVersion int      `json:"head_version"`
	Size        int      `json:"size"`
	SHA256      string   `json:"sha256"`
	CreatedAt   int64    `json:"created_at"`
	UpdatedAt   int64    `json:"updated_at"`
	UpdatedBy   string   `json:"updated_by"`
}

type ConfigVersion struct {
	Version   int    `json:"version"`
	SHA256    string `json:"sha256"`
	Size      int    `json:"size"`
	Author    string `json:"author"`
	Message   string `json:"message"`
	CreatedAt int64  `json:"created_at"`
}

const configSelect = `SELECT f.id, p.name, e.name, f.name, f.format, f.secret_keys, f.interpolate, f.head_version, f.created_at, f.updated_at,
	COALESCE(v.size, 0), COALESCE(v.sha256, ''), COALESCE(v.author, '')
	FROM config_files f JOIN environments e ON e.id = f.env_id JOIN projects p ON p.id = e.project_id
	LEFT JOIN config_versions v ON v.file_id = f.id AND v.version = f.head_version`

func scanConfig(sc interface{ Scan(...any) error }) (*ConfigFile, error) {
	c := &ConfigFile{}
	var sk string
	if err := sc.Scan(&c.ID, &c.Project, &c.Env, &c.Name, &c.Format, &sk, &c.Interpolate, &c.HeadVersion, &c.CreatedAt, &c.UpdatedAt,
		&c.Size, &c.SHA256, &c.UpdatedBy); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(sk), &c.SecretKeys)
	if c.SecretKeys == nil {
		c.SecretKeys = []string{}
	}
	return c, nil
}

func getConfig(ctx context.Context, q store.Querier, pj, env, name string) (*ConfigFile, error) {
	c, err := scanConfig(q.QueryRowContext(ctx, configSelect+" WHERE p.name = ? AND e.name = ? AND f.name = ?", pj, env, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errStatus(404, "config %s not found in %s", name, env)
	}
	return c, err
}

func listConfigs(ctx context.Context, q store.Querier, where string, args ...any) ([]*ConfigFile, error) {
	rows, err := q.QueryContext(ctx, configSelect+where+" ORDER BY p.position, p.id, e.position, e.id, f.name", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ConfigFile{}
	for rows.Next() {
		c, err := scanConfig(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func versionAAD(fileID int64, version int) []byte {
	return []byte(fmt.Sprintf("config/%d/%d", fileID, version))
}

func (s *Server) loadVersion(ctx context.Context, q store.Querier, fileID int64, version int) ([]byte, *ConfigVersion, error) {
	var ct, dek []byte
	v := &ConfigVersion{Version: version}
	err := q.QueryRowContext(ctx, `SELECT content, dek, sha256, size, author, message, created_at FROM config_versions
		WHERE file_id = ? AND version = ?`, fileID, version).Scan(&ct, &dek, &v.SHA256, &v.Size, &v.Author, &v.Message, &v.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, errStatus(404, "version %d not found", version)
	}
	if err != nil {
		return nil, nil, err
	}
	pt, err := s.kr.Open(ct, dek, versionAAD(fileID, version))
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt config %d v%d: %w", fileID, version, err)
	}
	return pt, v, nil
}

func (s *Server) filterReadable(r *http.Request, in []*ConfigFile) []*ConfigFile {
	p := principal(r)
	pols, err := s.netPolicies(r.Context())
	if err != nil {
		s.log.Error("network policies", "err", err)
		return []*ConfigFile{}
	}
	out := []*ConfigFile{}
	for _, c := range in {
		if p.Can(auth.PermRead, configResource(c.Project, c.Env, c.Name)) && envReachable(r, pols, c.Project, c.Env) {
			out = append(out, c)
		}
	}
	return out
}

func (s *Server) handleListAllConfigs(w http.ResponseWriter, r *http.Request) {
	where, args := projectFilter(r)
	list, err := listConfigs(r.Context(), s.st.R, where, args...)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, s.filterReadable(r, list))
}

func (s *Server) handleListConfigs(w http.ResponseWriter, r *http.Request) {
	pj, env := project(r), chi.URLParam(r, "env")
	if _, err := getEnv(r.Context(), s.st.R, pj, env); err != nil {
		s.fail(w, r, err)
		return
	}
	list, err := listConfigs(r.Context(), s.st.R, " WHERE p.name = ? AND e.name = ?", pj, env)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, s.filterReadable(r, list))
}

// logReveal records access to secret config content: humans (sessions) always,
// services (tokens) as sampled reads.
func (s *Server) logReveal(r *http.Request, action, resource, env string, detail map[string]any) {
	e := s.ev(r, action, resource, env)
	for k, v := range detail {
		if e.Detail == nil {
			e.Detail = map[string]any{}
		}
		e.Detail[k] = v
	}
	if principal(r).Method == "session" {
		s.audit.Log(r.Context(), e)
		return
	}
	s.audit.Read(r.Context(), e, "")
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	pj, env, name := project(r), chi.URLParam(r, "env"), chi.URLParam(r, "name")
	res := configResource(pj, env, name)
	if !s.authorize(w, r, auth.PermReveal, res, env) {
		return
	}
	q := r.URL.Query()
	c, err := getConfig(r.Context(), s.st.R, pj, env, name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	version := c.HeadVersion
	if v := q.Get("version"); v != "" {
		if version, err = strconv.Atoi(v); err != nil {
			problem(w, 400, "version must be a number")
			return
		}
	}
	// render=0 returns the template, render=1 the rendered content. Only files
	// with interpolation on are rendered, by default except for meta=1 (the
	// editor's view, which must always be the template).
	meta := q.Get("meta") == "1"
	render := c.Interpolate && !meta
	switch q.Get("render") {
	case "":
	case "0":
		render = false
	case "1":
		render = c.Interpolate
	default:
		problem(w, 400, "render must be 0 or 1")
		return
	}
	content, ver, err := s.loadVersion(r.Context(), s.st.R, c.ID, version)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := content
	detail := map[string]any{"version": version}
	if render {
		var n int
		if out, n, err = s.renderConfig(r, c, content); err != nil {
			s.failRender(w, r, err)
			return
		}
		detail["rendered"], detail["kv_reads"] = true, n
	}
	s.logReveal(r, "config.read", res, env, detail)
	w.Header().Set("ETag", strconv.Quote(strconv.Itoa(c.HeadVersion)))
	if meta {
		body := map[string]any{"config": c, "version": ver, "content": string(content)}
		if render {
			body["rendered"] = string(out)
		}
		writeJSON(w, 200, body)
		return
	}
	out, ctype, err := configs.Render(c.Format, q.Get("format"), out)
	if err != nil {
		status := 400
		if render { // the template parsed on save; the values broke it
			status = 422
		}
		problem(w, status, err.Error())
		return
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Ceci-Version", strconv.Itoa(version))
	if render {
		w.Header().Set("X-Ceci-Rendered", "1")
	}
	w.Write(out)
}

type putConfigInput struct {
	Content     *string   `json:"content"`
	Format      string    `json:"format"`
	Message     string    `json:"message"`
	Reason      string    `json:"reason"`
	SecretKeys  *[]string `json:"secret_keys"`
	Interpolate *bool     `json:"interpolate"`
	BaseVersion *int      `json:"base_version"`
}

func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	pj, envName, name := project(r), chi.URLParam(r, "env"), chi.URLParam(r, "name")
	res := configResource(pj, envName, name)
	if !configNameRe.MatchString(name) {
		problem(w, 400, "config name may contain letters, digits, '.', '_' and '-' (max 128)")
		return
	}
	if !s.authorize(w, r, auth.PermWrite, res, envName) {
		return
	}
	if s.fourEyes(w, r, "put") {
		return
	}
	var in putConfigInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var result *ConfigFile
	unchanged, created := false, false
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		env, err := getEnv(r.Context(), tx, pj, envName)
		if err != nil {
			return err
		}
		cur, err := getConfig(r.Context(), tx, pj, envName, name)
		var he *httpError
		if errors.As(err, &he) && he.status == 404 {
			cur, err = nil, nil
		}
		if err != nil {
			return err
		}
		if env.Protected && strings.TrimSpace(in.Reason) == "" {
			return errStatus(400, "%s is a protected environment: a reason is required", envName)
		}
		if in.BaseVersion != nil {
			head := 0
			if cur != nil {
				head = cur.HeadVersion
			}
			if *in.BaseVersion != head {
				return errStatus(409, "config changed since you loaded it (now at version %d)", head)
			}
		}
		format := in.Format
		if format == "" {
			if cur != nil {
				format = cur.Format
			} else {
				format = configs.GuessFormat(name)
			}
		}
		if !configs.ValidFormat(format) {
			return errStatus(400, "format must be one of %s", strings.Join(configs.Formats, ", "))
		}
		now := store.Now()
		p := principal(r)
		if cur == nil {
			if in.Content == nil {
				return errStatus(400, "content is required")
			}
			sk := "[]"
			if in.SecretKeys != nil {
				b, _ := json.Marshal(*in.SecretKeys)
				sk = string(b)
			}
			interpolate := in.Interpolate != nil && *in.Interpolate
			if _, err := tx.ExecContext(r.Context(), `INSERT INTO config_files(env_id, name, format, secret_keys, interpolate, created_at, updated_at)
				VALUES(?,?,?,?,?,?,?)`, env.ID, name, format, sk, interpolate, now, now); err != nil {
				return err
			}
			if cur, err = getConfig(r.Context(), tx, pj, envName, name); err != nil {
				return err
			}
			created = true
		}
		detail := map[string]any{}
		// A new file was inserted with its flag; an existing one changes here.
		interpChanged := in.Interpolate != nil && *in.Interpolate != cur.Interpolate
		if interpChanged {
			if _, err := tx.ExecContext(r.Context(), "UPDATE config_files SET interpolate = ?, updated_at = ? WHERE id = ?",
				*in.Interpolate, now, cur.ID); err != nil {
				return err
			}
			cur.Interpolate = *in.Interpolate
			detail["interpolate"] = cur.Interpolate
		}
		if cur.HeadVersion == 0 && cur.Interpolate {
			detail["interpolate"] = true
		}
		if format != cur.Format || in.SecretKeys != nil {
			sk := cur.SecretKeys
			if in.SecretKeys != nil {
				sk = *in.SecretKeys
			}
			b, _ := json.Marshal(sk)
			if _, err := tx.ExecContext(r.Context(), "UPDATE config_files SET format = ?, secret_keys = ?, updated_at = ? WHERE id = ?",
				format, string(b), now, cur.ID); err != nil {
				return err
			}
			detail["format"], detail["secret_keys"] = format, sk
		}
		if in.Content != nil {
			content := []byte(*in.Content)
			if len(content) > maxConfigSize {
				return errStatus(413, "config is larger than %d bytes", maxConfigSize)
			}
			if err := checkConfigContent(format, content, cur.Interpolate); err != nil {
				return err
			}
			sum := crypto.SHA256Hex(content)
			if sum == cur.SHA256 && cur.HeadVersion > 0 {
				unchanged = len(detail) == 0
			} else {
				var oldContent []byte
				if cur.HeadVersion > 0 {
					oldContent, _, _ = s.loadVersion(r.Context(), tx, cur.ID, cur.HeadVersion)
				}
				ver := cur.HeadVersion + 1
				ct, dek, err := s.kr.Seal(content, versionAAD(cur.ID, ver))
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(r.Context(), `INSERT INTO config_versions(file_id, version, content, dek, sha256, size,
					author_id, author, message, created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
					cur.ID, ver, ct, dek, sum, len(content), p.ID, p.Name, in.Message, now); err != nil {
					return err
				}
				if _, err := tx.ExecContext(r.Context(), "UPDATE config_files SET head_version = ?, updated_at = ? WHERE id = ?",
					ver, now, cur.ID); err != nil {
					return err
				}
				detail["version"], detail["sha256"] = ver, sum
				if ch := keyChanges(format, oldContent, content); ch != nil {
					detail["keys"] = ch
				}
			}
		}
		if (interpChanged && cur.Interpolate || format != cur.Format) && in.Content == nil && cur.HeadVersion > 0 {
			head, _, err := s.loadVersion(r.Context(), tx, cur.ID, cur.HeadVersion)
			if err != nil {
				return err
			}
			if err := checkConfigContent(format, head, cur.Interpolate); err != nil {
				return err
			}
		}
		if len(detail) > 0 {
			action := "config.update"
			if cur.HeadVersion == 0 {
				action = "config.create"
			}
			e := s.ev(r, action, res, envName)
			e.Reason = in.Reason
			if in.Message != "" {
				detail["message"] = in.Message
			}
			e.Detail = mergeDetail(e.Detail, detail)
			if err := s.audit.LogTx(r.Context(), tx, e); err != nil {
				return err
			}
			if v, ok := detail["version"].(int); ok {
				s.publishAfter(tx, change{Kind: "config", Op: "put", Project: pj, Env: envName, Name: name, Rev: int64(v)})
			} else if interpChanged { // same template, different output
				s.publishAfter(tx, change{Kind: "config", Op: "put", Project: pj, Env: envName, Name: name, Rev: int64(cur.HeadVersion)})
			}
		}
		result, err = getConfig(r.Context(), tx, pj, envName, name)
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	status := 200
	if created {
		status = 201
	}
	writeJSON(w, status, map[string]any{"config": result, "unchanged": unchanged})
}

// checkConfigContent validates content on write: a template when
// interpolation is on, the file itself otherwise.
func checkConfigContent(format string, content []byte, interpolate bool) error {
	if interpolate {
		return validateTemplate(format, content)
	}
	if _, err := configs.Parse(format, content); err != nil {
		return errStatus(400, "%s", err.Error())
	}
	return nil
}

// keyChanges summarises which keys were added/removed/changed, never values.
func keyChanges(format string, old, cur []byte) map[string][]string {
	if format == "text" {
		return nil
	}
	ot, _ := configs.Parse(format, old)
	nt, err := configs.Parse(format, cur)
	if err != nil {
		return nil
	}
	o, n := configs.Flatten(ot), configs.Flatten(nt)
	ch := map[string][]string{"added": {}, "removed": {}, "changed": {}}
	for k, v := range n {
		if ov, ok := o[k]; !ok {
			ch["added"] = append(ch["added"], k)
		} else if ov != v {
			ch["changed"] = append(ch["changed"], k)
		}
	}
	for k := range o {
		if _, ok := n[k]; !ok {
			ch["removed"] = append(ch["removed"], k)
		}
	}
	for _, v := range ch {
		sort.Strings(v)
	}
	return ch
}

func (s *Server) handleDeleteConfig(w http.ResponseWriter, r *http.Request) {
	pj, envName, name := project(r), chi.URLParam(r, "env"), chi.URLParam(r, "name")
	res := configResource(pj, envName, name)
	if !s.authorize(w, r, auth.PermWrite, res, envName) {
		return
	}
	if s.fourEyes(w, r, "delete") {
		return
	}
	reason := r.URL.Query().Get("reason")
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		env, err := getEnv(r.Context(), tx, pj, envName)
		if err != nil {
			return err
		}
		if env.Protected && reason == "" {
			return errStatus(400, "%s is a protected environment: a reason is required", envName)
		}
		c, err := getConfig(r.Context(), tx, pj, envName, name)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(r.Context(), "DELETE FROM config_files WHERE id = ?", c.ID); err != nil {
			return err
		}
		s.publishAfter(tx, change{Kind: "config", Op: "delete", Project: pj, Env: envName, Name: name, Rev: int64(c.HeadVersion)})
		e := s.ev(r, "config.delete", res, envName)
		e.Reason, e.Detail = reason, mergeDetail(e.Detail, map[string]any{"versions": c.HeadVersion})
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) handleConfigVersions(w http.ResponseWriter, r *http.Request) {
	pj, env, name := project(r), chi.URLParam(r, "env"), chi.URLParam(r, "name")
	if !s.authorize(w, r, auth.PermRead, configResource(pj, env, name), env) {
		return
	}
	c, err := getConfig(r.Context(), s.st.R, pj, env, name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows, err := s.st.R.QueryContext(r.Context(), `SELECT version, sha256, size, author, message, created_at
		FROM config_versions WHERE file_id = ? ORDER BY version DESC`, c.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []ConfigVersion{}
	for rows.Next() {
		var v ConfigVersion
		if err := rows.Scan(&v.Version, &v.SHA256, &v.Size, &v.Author, &v.Message, &v.CreatedAt); err != nil {
			s.fail(w, r, err)
			return
		}
		out = append(out, v)
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleConfigRollback(w http.ResponseWriter, r *http.Request) {
	pj, envName, name := project(r), chi.URLParam(r, "env"), chi.URLParam(r, "name")
	res := configResource(pj, envName, name)
	if !s.authorize(w, r, auth.PermWrite, res, envName) {
		return
	}
	if s.fourEyes(w, r, "rollback") {
		return
	}
	var in struct {
		Version int    `json:"version"`
		Reason  string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	var result *ConfigFile
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		env, err := getEnv(r.Context(), tx, pj, envName)
		if err != nil {
			return err
		}
		if env.Protected && in.Reason == "" {
			return errStatus(400, "%s is a protected environment: a reason is required", envName)
		}
		c, err := getConfig(r.Context(), tx, pj, envName, name)
		if err != nil {
			return err
		}
		if in.Version == c.HeadVersion {
			return errStatus(400, "version %d is already the current version", in.Version)
		}
		content, _, err := s.loadVersion(r.Context(), tx, c.ID, in.Version)
		if err != nil {
			return err
		}
		ver := c.HeadVersion + 1
		ct, dek, err := s.kr.Seal(content, versionAAD(c.ID, ver))
		if err != nil {
			return err
		}
		p, now := principal(r), store.Now()
		msg := fmt.Sprintf("rollback to v%d", in.Version)
		if _, err := tx.ExecContext(r.Context(), `INSERT INTO config_versions(file_id, version, content, dek, sha256, size,
			author_id, author, message, created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			c.ID, ver, ct, dek, crypto.SHA256Hex(content), len(content), p.ID, p.Name, msg, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(r.Context(), "UPDATE config_files SET head_version = ?, updated_at = ? WHERE id = ?",
			ver, now, c.ID); err != nil {
			return err
		}
		s.publishAfter(tx, change{Kind: "config", Op: "rollback", Project: pj, Env: envName, Name: name, Rev: int64(ver)})
		e := s.ev(r, "config.rollback", res, envName)
		e.Reason, e.Detail = in.Reason, mergeDetail(e.Detail, map[string]any{"from": c.HeadVersion, "to": in.Version, "version": ver})
		if err := s.audit.LogTx(r.Context(), tx, e); err != nil {
			return err
		}
		result, err = getConfig(r.Context(), tx, pj, envName, name)
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"config": result})
}

// handleConfigReveal returns one secret value; always audited.
func (s *Server) handleConfigReveal(w http.ResponseWriter, r *http.Request) {
	pj, env, name := project(r), chi.URLParam(r, "env"), chi.URLParam(r, "name")
	key := r.URL.Query().Get("key")
	res := configResource(pj, env, name)
	if !s.authorize(w, r, auth.PermReveal, res, env) {
		return
	}
	c, err := getConfig(r.Context(), s.st.R, pj, env, name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	content, _, err := s.loadVersion(r.Context(), s.st.R, c.ID, c.HeadVersion)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tree, err := configs.Parse(c.Format, content)
	if err != nil || tree == nil {
		problem(w, 400, "this config has no keys")
		return
	}
	v, ok := configs.Flatten(tree)[key]
	if !ok {
		problem(w, 404, "key not found")
		return
	}
	e := s.ev(r, "config.reveal", res, env)
	if e.Detail == nil {
		e.Detail = map[string]any{}
	}
	e.Detail["key"] = key
	s.audit.Log(r.Context(), e)
	writeJSON(w, 200, map[string]string{"key": key, "value": v})
}

type compareCell struct {
	Present bool   `json:"present"`
	Value   string `json:"value,omitempty"`
	Hash    string `json:"hash,omitempty"`
}

type compareRow struct {
	Key    string                 `json:"key"`
	Secret bool                   `json:"secret"`
	Status string                 `json:"status"` // same | differs | missing
	Values map[string]compareCell `json:"values"`
}

type compareEnv struct {
	Env     string `json:"env"`
	Exists  bool   `json:"exists"`
	Format  string `json:"format,omitempty"`
	Version int    `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
}

// handleCompare builds the key matrix for one config name across environments.
// Secret values are masked; a short mark still shows whether they differ.
func (s *Server) handleCompare(w http.ResponseWriter, r *http.Request) {
	pj := project(r)
	q := r.URL.Query()
	name := q.Get("name")
	envNames := strings.Split(q.Get("envs"), ",")
	if name == "" || q.Get("envs") == "" || len(envNames) > 8 {
		problem(w, 400, "name and envs (comma separated, max 8) are required")
		return
	}
	p := principal(r)
	pols, err := s.netPolicies(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	envs := []compareEnv{}
	flat := map[string]map[string]string{}
	secret := map[string]bool{}
	for _, en := range envNames {
		ce := compareEnv{Env: en}
		if !p.Can(auth.PermRead, configResource(pj, en, name)) {
			ce.Error = "no access"
			envs = append(envs, ce)
			continue
		}
		if why := pols[pj+"/"+en].check(r); why != "" {
			ce.Error = "not reachable from here: " + why
			envs = append(envs, ce)
			continue
		}
		c, err := getConfig(r.Context(), s.st.R, pj, en, name)
		if err != nil {
			envs = append(envs, ce)
			continue
		}
		ce.Exists, ce.Format, ce.Version = true, c.Format, c.HeadVersion
		content, _, err := s.loadVersion(r.Context(), s.st.R, c.ID, c.HeadVersion)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		tree, err := configs.Parse(c.Format, content)
		if err != nil {
			ce.Error = err.Error()
		}
		f := configs.Flatten(tree)
		flat[en] = f
		for k, v := range f {
			if configs.IsSecret(k, v, c.SecretKeys) {
				secret[k] = true
			}
		}
		envs = append(envs, ce)
	}
	keys := map[string]bool{}
	for _, f := range flat {
		for k := range f {
			keys[k] = true
		}
	}
	// The marks only compare values within this answer. They are keyed with a
	// random key that is then forgotten: a plain hash of a weak secret could be
	// guessed by someone who may not reveal it.
	markKey := make([]byte, 32)
	_, _ = rand.Read(markKey)
	mark := func(v string) string {
		m := hmac.New(sha256.New, markKey)
		m.Write([]byte(v))
		return hex.EncodeToString(m.Sum(nil))[:8]
	}
	rows := []compareRow{}
	for k := range keys {
		row := compareRow{Key: k, Secret: secret[k], Values: map[string]compareCell{}, Status: "same"}
		var first *string
		for _, ce := range envs {
			if !ce.Exists {
				continue
			}
			v, ok := flat[ce.Env][k]
			cell := compareCell{Present: ok}
			if ok {
				cell.Hash = mark(v)
				if !row.Secret {
					cell.Value = v
				}
				if first == nil {
					first = &v
				} else if *first != v && row.Status == "same" {
					row.Status = "differs"
				}
			} else {
				row.Status = "missing"
			}
			row.Values[ce.Env] = cell
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Key < rows[j].Key })
	e := s.ev(r, "config.compare", "config/"+name, "")
	e.Detail = map[string]any{"envs": envNames}
	s.audit.Read(r.Context(), e, "")
	writeJSON(w, 200, map[string]any{"name": name, "envs": envs, "rows": rows})
}
