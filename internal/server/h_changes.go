package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/configs"
	"ceci/internal/store"
)

// Four-eyes approval. In an environment with four_eyes on, a config change
// (put, delete, rollback) is not applied: it is stored as a change request,
// encrypted, and answered with 202. A different person (a user, not a
// service) who may write that config approves it; then the request is
// replayed through the normal handler as its requester, so every check runs
// again, and it only applies if the config is still at the version the
// request was made against.

const changeTTL = 7 * 24 * time.Hour

type approvalKey struct{}

type approval struct {
	ID     int64
	ByID   int64
	ByName string
}

func approvalFrom(r *http.Request) *approval {
	a, _ := r.Context().Value(approvalKey{}).(*approval)
	return a
}

type ChangeRequest struct {
	ID            int64               `json:"id"`
	Project       string              `json:"project"`
	Env           string              `json:"env"`
	Config        string              `json:"config"`
	Action        string              `json:"action"`
	Summary       map[string][]string `json:"summary"`
	BaseVersion   int                 `json:"base_version"`
	Reason        string              `json:"reason"`
	Message       string              `json:"message"`
	RequestedBy   string              `json:"requested_by"`
	Status        string              `json:"status"`
	DecidedBy     string              `json:"decided_by,omitempty"`
	DecisionNote  string              `json:"decision_note,omitempty"`
	ResultVersion *int                `json:"result_version,omitempty"`
	CreatedAt     int64               `json:"created_at"`
	ExpiresAt     int64               `json:"expires_at"`
	DecidedAt     *int64              `json:"decided_at,omitempty"`

	requestedByID sql.NullInt64
	envID         int64
	payload, dek  []byte
}

// changePayload is the stored request, replayed on approval.
type changePayload struct {
	Method string `json:"method"`
	Query  string `json:"query"`
	Body   []byte `json:"body"`
}

const changeSelect = `SELECT c.id, p.name, e.name, c.config_name, c.action, c.summary, c.base_version, c.reason, c.message,
	c.requested_by, c.requested_by_name, c.status, c.decided_by_name, c.decision_note, c.result_version, c.created_at,
	c.expires_at, c.decided_at, c.env_id, c.payload, c.dek
	FROM change_requests c JOIN environments e ON e.id = c.env_id JOIN projects p ON p.id = e.project_id`

func scanChange(sc interface{ Scan(...any) error }) (*ChangeRequest, error) {
	c := &ChangeRequest{}
	var summary string
	var rv, dat sql.NullInt64
	if err := sc.Scan(&c.ID, &c.Project, &c.Env, &c.Config, &c.Action, &summary, &c.BaseVersion, &c.Reason, &c.Message,
		&c.requestedByID, &c.RequestedBy, &c.Status, &c.DecidedBy, &c.DecisionNote, &rv, &c.CreatedAt, &c.ExpiresAt, &dat,
		&c.envID, &c.payload, &c.dek); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(summary), &c.Summary)
	if rv.Valid {
		v := int(rv.Int64)
		c.ResultVersion = &v
	}
	if dat.Valid {
		c.DecidedAt = &dat.Int64
	}
	return c, nil
}

func changeAAD(id int64) []byte { return []byte(fmt.Sprintf("change-request/%d", id)) }

// writersOf counts the enabled people (users, not services) who may change
// configs in the environment.
func (s *Server) writersOf(ctx context.Context, q store.Querier, pj, env string) int {
	rows, err := q.QueryContext(ctx, "SELECT id FROM principals WHERE kind = 'user' AND disabled = 0")
	if err != nil {
		return 0
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	n := 0
	for _, id := range ids {
		if p, err := s.auth.PrincipalIn(ctx, q, id); err == nil && p.Can(auth.PermWrite, configResource(pj, env, "any")) {
			n++
		}
	}
	return n
}

// fourEyes stores the request as a change request when the environment
// requires approval. It returns true when it answered the request.
func (s *Server) fourEyes(w http.ResponseWriter, r *http.Request, action string) bool {
	if approvalFrom(r) != nil {
		return false // an approved change being applied
	}
	pj, envName, name := project(r), chi.URLParam(r, "env"), chi.URLParam(r, "name")
	env, err := getEnv(r.Context(), s.st.R, pj, envName)
	var he *httpError
	if errors.As(err, &he) && he.status == 404 {
		return false // a missing environment is reported by the handler
	} else if err != nil {
		s.fail(w, r, err)
		return true
	}
	if !env.FourEyes {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	var in struct {
		Content     *string `json:"content"`
		Format      string  `json:"format"`
		Reason      string  `json:"reason"`
		Message     string  `json:"message"`
		Interpolate *bool   `json:"interpolate"`
	}
	if action != "delete" {
		if err := json.Unmarshal(body, &in); err != nil {
			problem(w, 400, "the body must be JSON")
			return true
		}
	} else {
		in.Reason = r.URL.Query().Get("reason")
	}
	if env.Protected && strings.TrimSpace(in.Reason) == "" {
		problem(w, 400, fmt.Sprintf("%s is a protected environment: a reason is required", envName))
		return true
	}
	cur, err := getConfig(r.Context(), s.st.R, pj, envName, name)
	if errors.As(err, &he) && he.status == 404 {
		cur, err = nil, nil
	}
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	if cur == nil && action != "put" {
		problem(w, 404, fmt.Sprintf("config %s not found in %s", name, envName))
		return true
	}
	base := 0
	if cur != nil {
		base = cur.HeadVersion
	}
	if action == "put" { // tell the requester now, not the person who approves it
		if err := checkPut(cur, name, in.Format, in.Content, in.Interpolate); err != nil {
			s.fail(w, r, err)
			return true
		}
	}
	// What would change, by key name only (values stay in the encrypted payload).
	summary := map[string][]string{}
	if action == "put" && in.Content != nil {
		format := in.Format
		var old []byte
		if cur != nil {
			if format == "" {
				format = cur.Format
			}
			if old, _, err = s.loadVersion(r.Context(), s.st.R, cur.ID, cur.HeadVersion); err != nil {
				s.fail(w, r, err)
				return true
			}
		}
		if ch := keyChanges(format, old, []byte(*in.Content)); ch != nil {
			summary = ch
		}
	}
	if action == "put" && in.Interpolate != nil && (cur == nil || cur.Interpolate != *in.Interpolate) {
		summary["interpolation"] = []string{map[bool]string{true: "on", false: "off"}[*in.Interpolate]}
	}
	p := principal(r)
	pl, _ := json.Marshal(changePayload{Method: r.Method, Query: r.URL.RawQuery, Body: body})
	sum, _ := json.Marshal(summary)
	now := store.Now()
	var id int64
	err = s.st.Tx(r.Context(), func(tx *store.Tx) error {
		res, err := tx.ExecContext(r.Context(), `INSERT INTO change_requests(env_id, config_name, action, payload, dek, summary, base_version,
			reason, message, requested_by, requested_by_name, created_at, expires_at) VALUES(?,?,?,x'',x'',?,?,?,?,?,?,?,?)`,
			env.ID, name, action, string(sum), base, in.Reason, in.Message, p.ID, p.Name, now, now+changeTTL.Milliseconds())
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		ct, dek, err := s.kr.Seal(pl, changeAAD(id))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(r.Context(), "UPDATE change_requests SET payload = ?, dek = ? WHERE id = ?", ct, dek, id); err != nil {
			return err
		}
		e := s.ev(r, "change.request", configResource(pj, envName, name), envName)
		e.Reason = in.Reason
		e.Detail = mergeDetail(e.Detail, map[string]any{"change_request": id, "action": action, "base_version": base, "keys": summary})
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	cr, err := s.getChange(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	writeJSON(w, 202, map[string]any{"pending_approval": true, "change_request": cr,
		"message": fmt.Sprintf("%s needs a second person's approval: change request #%d waits for them", envName, id)})
	return true
}

// checkPut finds what would make a config change fail when it is applied. cur
// is nil for a new config.
func checkPut(cur *ConfigFile, name, format string, content *string, interpolate *bool) error {
	interp := cur != nil && cur.Interpolate
	if interpolate != nil {
		interp = *interpolate
	}
	if format == "" {
		if format = configs.GuessFormat(name); cur != nil {
			format = cur.Format
		}
	}
	if !configs.ValidFormat(format) {
		return errStatus(400, "format must be one of %s", strings.Join(configs.Formats, ", "))
	}
	if content == nil {
		if cur == nil {
			return errStatus(400, "content is required")
		}
		return nil
	}
	if len(*content) > maxConfigSize {
		return errStatus(413, "config is larger than %d bytes", maxConfigSize)
	}
	return checkConfigContent(format, []byte(*content), interp)
}

func (s *Server) getChange(ctx context.Context, id int64) (*ChangeRequest, error) {
	// A pending request past its time is expired from now on.
	_, _ = s.st.W.ExecContext(ctx, "UPDATE change_requests SET status = 'expired' WHERE status = 'pending' AND expires_at <= ?", store.Now())
	c, err := scanChange(s.st.R.QueryRowContext(ctx, changeSelect+" WHERE c.id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errStatus(404, "change request %d not found", id)
	}
	return c, err
}

func (s *Server) loadChange(w http.ResponseWriter, r *http.Request) (*ChangeRequest, bool) {
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	c, err := s.getChange(r.Context(), id)
	if err == nil && (c.Project != project(r) || !principal(r).Can(auth.PermRead, configResource(c.Project, c.Env, c.Config))) {
		err = errStatus(404, "change request %d not found", id)
	}
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	// The request shows and changes the environment's data.
	return c, s.fromAllowed(w, r, c.Project, c.Env)
}

// handleListChanges lists the project's change requests the caller can see.
func (s *Server) handleListChanges(w http.ResponseWriter, r *http.Request) {
	_, _ = s.st.W.ExecContext(r.Context(), "UPDATE change_requests SET status = 'expired' WHERE status = 'pending' AND expires_at <= ?", store.Now())
	where, args := " WHERE p.name = ?", []any{project(r)}
	if st := r.URL.Query().Get("status"); st != "" && st != "all" {
		where += " AND c.status = ?"
		args = append(args, st)
	}
	rows, err := s.st.R.QueryContext(r.Context(), changeSelect+where+" ORDER BY c.id DESC LIMIT 200", args...)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer rows.Close()
	pols, err := s.netPolicies(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	me := principal(r)
	out := []map[string]any{}
	for rows.Next() {
		c, err := scanChange(rows)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if !me.Can(auth.PermRead, configResource(c.Project, c.Env, c.Config)) || !envReachable(r, pols, c.Project, c.Env) {
			continue
		}
		out = append(out, map[string]any{"change_request": c, "can_decide": s.canDecide(me, c) == ""})
	}
	writeJSON(w, 200, out)
}

// canDecide returns "" when p may approve or reject c, or why not.
func (s *Server) canDecide(p *auth.Principal, c *ChangeRequest) string {
	switch {
	case c.Status != "pending":
		return "it is " + c.Status
	case p.Kind != "user":
		return "approvals are made by people, not services"
	case c.requestedByID.Valid && c.requestedByID.Int64 == p.ID:
		return "you made this request: someone else must approve it"
	case !p.Can(auth.PermWrite, configResource(c.Project, c.Env, c.Config)):
		return "you cannot change this config yourself"
	}
	return ""
}

// handleGetChange shows one request; with reveal permission also the
// current and proposed content.
func (s *Server) handleGetChange(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadChange(w, r)
	if !ok {
		return
	}
	me := principal(r)
	out := map[string]any{"change_request": c, "can_decide": s.canDecide(me, c) == "", "why_not": s.canDecide(me, c)}
	if me.Can(auth.PermReveal, configResource(c.Project, c.Env, c.Config)) {
		if pl, err := s.changePayloadOf(c); err == nil {
			var in struct {
				Content *string `json:"content"`
				Version int     `json:"version"`
			}
			_ = json.Unmarshal(pl.Body, &in)
			if in.Content != nil {
				out["proposed"] = *in.Content
			}
			if c.Action == "rollback" {
				out["rollback_to"] = in.Version
			}
		}
		if cur, err := getConfig(r.Context(), s.st.R, c.Project, c.Env, c.Config); err == nil {
			if content, _, err := s.loadVersion(r.Context(), s.st.R, cur.ID, cur.HeadVersion); err == nil {
				out["current"], out["current_version"] = string(content), cur.HeadVersion
			}
		}
		s.logReveal(r, "change.read", configResource(c.Project, c.Env, c.Config), c.Env, map[string]any{"change_request": c.ID})
	}
	writeJSON(w, 200, out)
}

func (s *Server) changePayloadOf(c *ChangeRequest) (*changePayload, error) {
	b, err := s.kr.Open(c.payload, c.dek, changeAAD(c.ID))
	if err != nil {
		return nil, err
	}
	pl := &changePayload{}
	return pl, json.Unmarshal(b, pl)
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request, c *ChangeRequest, status, note string, result *int) error {
	me := principal(r)
	return s.st.Tx(r.Context(), func(tx *store.Tx) error {
		res, err := tx.ExecContext(r.Context(), `UPDATE change_requests SET status = ?, decided_by = ?, decided_by_name = ?,
			decision_note = ?, decided_at = ?, result_version = ? WHERE id = ? AND status = 'pending'`,
			status, me.ID, me.Name, note, store.Now(), result, c.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errStatus(409, "change request %d was decided meanwhile", c.ID)
		}
		action := map[string]string{"approved": "change.approve", "rejected": "change.reject", "cancelled": "change.cancel", "failed": "change.approve"}[status]
		e := s.ev(r, action, configResource(c.Project, c.Env, c.Config), c.Env)
		e.Reason = note
		e.Detail = mergeDetail(e.Detail, map[string]any{"change_request": c.ID, "requested_by": c.RequestedBy, "status": status})
		if status == "failed" {
			e.Outcome = audit.OutcomeError
		}
		return s.audit.LogTx(r.Context(), tx, e)
	})
}

type decisionInput struct {
	Note string `json:"note"`
}

func (s *Server) handleApproveChange(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadChange(w, r)
	if !ok {
		return
	}
	var in decisionInput
	if r.ContentLength != 0 {
		if err := decode(r, &in); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	me := principal(r)
	if c.Status != "pending" {
		problem(w, 409, fmt.Sprintf("change request %d is %s", c.ID, c.Status))
		return
	}
	if why := s.canDecide(me, c); why != "" {
		s.metrics.deny("permission")
		e := s.ev(r, "change.approve", configResource(c.Project, c.Env, c.Config), c.Env)
		e.Outcome, e.Reason = audit.OutcomeDeny, why
		e.Detail = mergeDetail(e.Detail, map[string]any{"change_request": c.ID})
		s.audit.Log(r.Context(), e)
		problem(w, 403, "cannot approve: "+why)
		return
	}
	fail := func(why string) {
		_ = s.decide(w, r, c, "failed", why, nil)
		problem(w, 409, "not applied: "+why)
	}
	requester, err := s.auth.PrincipalByID(r.Context(), c.requestedByID.Int64)
	if !c.requestedByID.Valid || err != nil {
		fail("the requester no longer exists or is disabled")
		return
	}
	cur, err := getConfig(r.Context(), s.st.R, c.Project, c.Env, c.Config)
	head := 0
	if err == nil {
		head = cur.HeadVersion
	}
	if head != c.BaseVersion {
		fail(fmt.Sprintf("%s changed since the request (version %d, the request was made on %d): ask for a new request", c.Config, head, c.BaseVersion))
		return
	}
	pl, err := s.changePayloadOf(c)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body := pl.Body
	if c.Action == "put" { // apply only on top of the version that was reviewed
		var m map[string]any
		if json.Unmarshal(body, &m) == nil {
			m["base_version"] = c.BaseVersion
			body, _ = json.Marshal(m)
		}
	}
	// Replay as the requester, through the normal handler.
	ri := *info(r)
	ri.Principal = requester
	ctx := context.WithValue(r.Context(), ctxKey{}, &ri)
	ctx = context.WithValue(ctx, projectKey{}, projectCtx{name: c.Project, scoped: true})
	rc := chi.NewRouteContext()
	rc.URLParams.Add("env", c.Env)
	rc.URLParams.Add("name", c.Config)
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rc)
	ctx = context.WithValue(ctx, approvalKey{}, &approval{ID: c.ID, ByID: me.ID, ByName: me.Name})
	req, _ := http.NewRequestWithContext(ctx, pl.Method, "/?"+pl.Query, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	switch c.Action {
	case "put":
		s.handlePutConfig(rec, req)
	case "delete":
		s.handleDeleteConfig(rec, req)
	case "rollback":
		s.handleConfigRollback(rec, req)
	}
	if rec.Code >= 300 {
		var p struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		fail(p.Detail)
		return
	}
	var result *int
	if c.Action != "delete" {
		if after, err := getConfig(r.Context(), s.st.R, c.Project, c.Env, c.Config); err == nil {
			result = &after.HeadVersion
		}
	}
	if err := s.decide(w, r, c, "approved", in.Note, result); err != nil {
		s.fail(w, r, err)
		return
	}
	c, _ = s.getChange(r.Context(), c.ID)
	writeJSON(w, 200, map[string]any{"change_request": c})
}

func (s *Server) handleRejectChange(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadChange(w, r)
	if !ok {
		return
	}
	var in decisionInput
	if r.ContentLength != 0 {
		if err := decode(r, &in); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	me := principal(r)
	if c.Status != "pending" {
		problem(w, 409, fmt.Sprintf("change request %d is %s", c.ID, c.Status))
		return
	}
	why := s.canDecide(me, c)
	if why != "" && !(c.Status == "pending" && c.requestedByID.Valid && c.requestedByID.Int64 == me.ID) {
		problem(w, 403, "cannot reject: "+why)
		return
	}
	status := "rejected"
	if c.requestedByID.Valid && c.requestedByID.Int64 == me.ID {
		status = "cancelled" // the requester withdraws it
	}
	if err := s.decide(w, r, c, status, in.Note, nil); err != nil {
		s.fail(w, r, err)
		return
	}
	c, _ = s.getChange(r.Context(), c.ID)
	writeJSON(w, 200, map[string]any{"change_request": c})
}
