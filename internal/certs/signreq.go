package certs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"ceci/internal/attest"
	"ceci/internal/audit"
	"ceci/internal/pki"
	"ceci/internal/sigenv"
	"ceci/internal/store"
	"ceci/pkg/verify"
)

// Four-eyes signing requests and path B (RFC-005 sections 7.2 and 7.3).
//
// With four_eyes on, a signer certificate or digest signature is first a
// signing_requests row. A second person (a user, not the requester, with
// sign on the project's signing resource; the server checks the permission
// and the license) approves it, and the certificate is issued or the digest
// signed in the same transaction that marks the request issued. A request
// that fails a check when approved (policy disabled, requester disabled)
// stays pending, so nothing half-done is left behind.

const (
	kindCert   = "cert"
	kindDigest = "digest"

	// RequestTTL is how long a request waits for a decision.
	RequestTTL = 24 * time.Hour
)

// Actor is the authenticated caller that asks for or decides something.
type Actor struct {
	ID   int64
	Name string
	Kind string // user | service
}

func (a Actor) uri() (string, error) { return signerURI(a.Kind, a.Name) }

// SetReleaseKeys gives the manager CECI's release keys (path B).
func (m *Manager) SetReleaseKeys(k *attest.Keys) { m.release = k }

func (m *Manager) releaseSigners(ctx context.Context) ([]sigenv.Signer, error) {
	if m.release == nil {
		return nil, errf(503, "release keys are not available on this server")
	}
	return m.release.Signers(ctx)
}

type certRequest struct {
	CSR string `json:"csr"`
	TTL string `json:"ttl"`
}

type digestRequest struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	DigestAlg string `json:"digest_alg"`
	Digest    string `json:"digest"`
}

// SigningRequest is a four-eyes request (signing_requests).
type SigningRequest struct {
	ID            int64           `json:"id"`
	Project       string          `json:"project"`
	Kind          string          `json:"kind"` // cert | digest
	Request       json.RawMessage `json:"request"`
	RequestedBy   string          `json:"requested_by"`
	RequesterKind string          `json:"requested_by_kind"`
	Reason        string          `json:"reason"`
	Status        string          `json:"status"` // pending | rejected | cancelled | expired | issued
	DecidedBy     string          `json:"decided_by,omitempty"`
	DecisionNote  string          `json:"decision_note,omitempty"`
	// Result is the signer serial (cert) or the receipt id (digest) once issued.
	Result string `json:"result,omitempty"`
	// Certificate and Chain: the issued signer certificate (public data).
	Certificate string `json:"certificate,omitempty"`
	Chain       string `json:"chain,omitempty"`
	CreatedAt   int64  `json:"created_at"`
	ExpiresAt   int64  `json:"expires_at"`
	DecidedAt   *int64 `json:"decided_at"`

	requesterID sql.NullInt64
}

// RequestedByID is the requester's principal id (0 when deleted).
func (r *SigningRequest) RequestedByID() int64 { return r.requesterID.Int64 }

type issuedCert struct {
	Certificate string `json:"certificate"`
	Chain       string `json:"chain"`
}

const requestCols = `r.id, p.name, r.kind, r.request, r.requested_by, r.requested_by_name, r.requested_by_kind, r.reason,
	r.status, r.decided_by_name, r.decision_note, r.result, r.result_data, r.created_at, r.expires_at, r.decided_at`

func scanRequest(sc interface{ Scan(...any) error }, now int64) (*SigningRequest, error) {
	r := &SigningRequest{}
	var body, data string
	if err := sc.Scan(&r.ID, &r.Project, &r.Kind, &body, &r.requesterID, &r.RequestedBy, &r.RequesterKind, &r.Reason,
		&r.Status, &r.DecidedBy, &r.DecisionNote, &r.Result, &data, &r.CreatedAt, &r.ExpiresAt, &r.DecidedAt); err != nil {
		return nil, err
	}
	r.Request = json.RawMessage(body)
	if r.Status == "pending" && r.ExpiresAt <= now {
		// Expiry is applied when read: no sweeper has to run for a request
		// to stop being approvable (approval re-checks expires_at itself).
		r.Status = "expired"
	}
	if data != "" {
		var c issuedCert
		if json.Unmarshal([]byte(data), &c) == nil {
			r.Certificate, r.Chain = c.Certificate, c.Chain
		}
	}
	return r, nil
}

func getRequest(ctx context.Context, q store.Querier, project string, id int64) (*SigningRequest, error) {
	r, err := scanRequest(q.QueryRowContext(ctx, `SELECT `+requestCols+` FROM signing_requests r JOIN projects p ON p.id = r.project_id
		WHERE r.id = ? AND p.name = ?`, id, project), store.Now())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errf(404, "project %s has no signing request %d", project, id)
	}
	return r, err
}

// GetRequest returns one request of project.
func (m *Manager) GetRequest(ctx context.Context, project string, id int64) (*SigningRequest, error) {
	return getRequest(ctx, m.st.R, project, id)
}

// ListRequests lists a project's requests, newest first (at most 500);
// status "" lists all, otherwise only that status (pending excludes the
// ones that expired).
func (m *Manager) ListRequests(ctx context.Context, project, status string) ([]SigningRequest, error) {
	now := store.Now()
	q := `SELECT ` + requestCols + ` FROM signing_requests r JOIN projects p ON p.id = r.project_id WHERE p.name = ?`
	args := []any{project}
	switch status {
	case "":
	case "pending":
		q += " AND r.status = 'pending' AND r.expires_at > ?"
		args = append(args, now)
	case "expired":
		q += " AND (r.status = 'expired' OR (r.status = 'pending' AND r.expires_at <= ?))"
		args = append(args, now)
	case "rejected", "cancelled", "issued":
		q += " AND r.status = ?"
		args = append(args, status)
	default:
		return nil, errf(400, "status must be pending, issued, rejected, cancelled or expired")
	}
	rows, err := m.st.R.QueryContext(ctx, q+" ORDER BY r.id DESC LIMIT 500", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SigningRequest{}
	for rows.Next() {
		r, err := scanRequest(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// createRequest stores a pending request (audited as codesign.request.create).
func (m *Manager) createRequest(ctx context.Context, ev audit.Event, pid int64, project, kind string, body any, who Actor) (*SigningRequest, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var req *SigningRequest
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		now := store.Now()
		res, err := tx.ExecContext(ctx, `INSERT INTO signing_requests(project_id, kind, request, requested_by, requested_by_name,
			requested_by_kind, reason, created_at, expires_at) VALUES(?,?,?,?,?,?,?,?,?)`, pid, kind, string(b), who.ID, who.Name,
			who.Kind, ev.Reason, now, now+RequestTTL.Milliseconds())
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		ev.Action, ev.Resource = "codesign.request.create", "proj/"+project+"/signing"
		detail := map[string]any{"request": id, "kind": kind}
		switch v := body.(type) {
		case certRequest:
			detail["ttl"] = v.TTL
		case digestRequest:
			detail["name"], detail["version"], detail["digest"] = v.Name, v.Version, v.DigestAlg+":"+v.Digest
		}
		ev.Detail = merge(ev.Detail, detail)
		if err := m.audit.LogTx(ctx, tx, ev); err != nil {
			return err
		}
		req, err = getRequest(ctx, tx, project, id)
		return err
	})
	return req, err
}

// CanDecide returns "" when who may approve or reject r, or why not. The
// server also requires sign on the project's signing resource.
func CanDecide(who Actor, r *SigningRequest) string {
	switch {
	case r.Status != "pending":
		return "it is " + r.Status
	case who.Kind != "user":
		return "approvals are made by people, not services"
	case r.requesterID.Valid && r.requesterID.Int64 == who.ID:
		return "you made this request: someone else must approve it"
	}
	return ""
}

// DecideInput approves or rejects a request.
type DecideInput struct {
	Project string
	ID      int64
	Who     Actor
	Note    string
	// License is copied into an issued signer certificate (informational).
	License *pki.LicenseClaim
}

// decideErr turns a refusal from CanDecide into an HTTP error.
func decideErr(why string) error {
	if strings.HasPrefix(why, "it is ") {
		return errf(409, "the request cannot be decided: %s", why)
	}
	return errf(403, "%s", why)
}

// claim marks a pending, unexpired request decided in tx. Exactly one
// decision wins: a concurrent or repeated one gets 409.
func claim(ctx context.Context, tx *store.Tx, r *SigningRequest, status string, who Actor, note string) error {
	now := store.Now()
	res, err := tx.ExecContext(ctx, `UPDATE signing_requests SET status = ?, decided_by = ?, decided_by_name = ?, decision_note = ?,
		decided_at = ? WHERE id = ? AND status = 'pending' AND expires_at > ?`, status, who.ID, who.Name, note, now, r.ID, now)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		cur, err := getRequest(ctx, tx, r.Project, r.ID)
		if err != nil {
			return err
		}
		return errf(409, "the request cannot be decided: it is %s", cur.Status)
	}
	return nil
}

// ApproveRequest approves a pending request and issues what it asks for:
// the signer certificate (for the requester's key and identity) or the
// digest signature. Every check of a direct issue runs again now.
func (m *Manager) ApproveRequest(ctx context.Context, ev audit.Event, in DecideInput) (*SigningRequest, error) {
	r, err := m.GetRequest(ctx, in.Project, in.ID)
	if err != nil {
		return nil, err
	}
	if why := CanDecide(in.Who, r); why != "" {
		return nil, decideErr(why)
	}
	approver, err := in.Who.uri()
	if err != nil {
		return nil, err
	}
	// Work that opens its own transaction happens first (one writer).
	var ca *pki.CA
	var rs []sigenv.Signer
	if r.Kind == kindCert {
		ca, err = m.ensureCodesign(ctx)
	} else {
		rs, err = m.releaseSigners(ctx)
	}
	if err != nil {
		return nil, err
	}
	note := strings.TrimSpace(in.Note)
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		if err := claim(ctx, tx, r, "issued", in.Who, note); err != nil {
			return err
		}
		requester, err := activeRequester(ctx, tx, r)
		if err != nil {
			return err
		}
		res := issuedCert{}
		var result string
		iev := ev
		iev.Reason = r.Reason
		if r.Kind == kindCert {
			var body certRequest
			if err := json.Unmarshal(r.Request, &body); err != nil {
				return err
			}
			plan, err := planSigner(ctx, tx, r.Project, requester, body.CSR, body.TTL)
			if err != nil {
				return err
			}
			sg, err := m.issueSignerTx(ctx, tx, iev, ca, plan, r.Project, requester, in.License, approver)
			if err != nil {
				return err
			}
			result, res.Certificate, res.Chain = sg.Serial, sg.Certificate, sg.Chain
		} else {
			var body digestRequest
			if err := json.Unmarshal(r.Request, &body); err != nil {
				return err
			}
			pid, pol, err := projectPolicy(ctx, tx, r.Project)
			if err != nil {
				return err
			}
			if !pol.Enabled {
				return errf(409, "code signing is disabled for project %s", r.Project)
			}
			a, _, err := m.signDigestTx(ctx, tx, iev, rs, pid, r.Project, requester, body, approver, strconv.FormatInt(r.ID, 10))
			if err != nil {
				return err
			}
			result = strconv.FormatInt(a.ID, 10)
		}
		data := ""
		if res.Certificate != "" {
			b, _ := json.Marshal(res)
			data = string(b)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE signing_requests SET result = ?, result_data = ? WHERE id = ?", result, data, r.ID); err != nil {
			return err
		}
		ev.Action, ev.Resource = "codesign.request.approve", "proj/"+r.Project+"/signing"
		ev.Detail = merge(ev.Detail, map[string]any{"request": r.ID, "kind": r.Kind, "requested_by": r.RequestedBy,
			"result": result, "note": note})
		return m.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	return m.GetRequest(ctx, in.Project, in.ID)
}

// activeRequester returns the requester as it is now: it must still exist
// with the same name and kind, and be enabled.
func activeRequester(ctx context.Context, tx *store.Tx, r *SigningRequest) (Actor, error) {
	if !r.requesterID.Valid {
		return Actor{}, errf(409, "the requester no longer exists")
	}
	a := Actor{ID: r.requesterID.Int64}
	var disabled bool
	err := tx.QueryRowContext(ctx, "SELECT kind, name, disabled FROM principals WHERE id = ?", a.ID).Scan(&a.Kind, &a.Name, &disabled)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Actor{}, errf(409, "the requester no longer exists")
	case err != nil:
		return Actor{}, err
	case disabled:
		return Actor{}, errf(409, "the requester %s is disabled", a.Name)
	case a.Name != r.RequestedBy || a.Kind != r.RequesterKind:
		return Actor{}, errf(409, "the requester no longer exists")
	}
	return a, nil
}

// RejectRequest rejects a pending request; a note saying why is required.
func (m *Manager) RejectRequest(ctx context.Context, ev audit.Event, in DecideInput) (*SigningRequest, error) {
	note := strings.TrimSpace(in.Note)
	if note == "" {
		return nil, errf(400, "say why the request is rejected (note)")
	}
	r, err := m.GetRequest(ctx, in.Project, in.ID)
	if err != nil {
		return nil, err
	}
	if why := CanDecide(in.Who, r); why != "" {
		return nil, decideErr(why)
	}
	return m.close(ctx, ev, r, "rejected", in.Who, note)
}

// CancelRequest withdraws a pending request; only its requester can.
func (m *Manager) CancelRequest(ctx context.Context, ev audit.Event, project string, id int64, who Actor) (*SigningRequest, error) {
	r, err := m.GetRequest(ctx, project, id)
	if err != nil {
		return nil, err
	}
	if !r.requesterID.Valid || r.requesterID.Int64 != who.ID {
		return nil, errf(403, "only the requester can cancel a request")
	}
	if r.Status != "pending" {
		return nil, errf(409, "the request cannot be cancelled: it is %s", r.Status)
	}
	return m.close(ctx, ev, r, "cancelled", who, "")
}

var closeAction = map[string]string{"rejected": "codesign.request.reject", "cancelled": "codesign.request.cancel"}

func (m *Manager) close(ctx context.Context, ev audit.Event, r *SigningRequest, status string, who Actor, note string) (*SigningRequest, error) {
	err := m.st.Tx(ctx, func(tx *store.Tx) error {
		if err := claim(ctx, tx, r, status, who, note); err != nil {
			return err
		}
		ev.Action, ev.Resource = closeAction[status], "proj/"+r.Project+"/signing"
		ev.Detail = merge(ev.Detail, map[string]any{"request": r.ID, "kind": r.Kind, "requested_by": r.RequestedBy, "note": note})
		return m.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	return m.GetRequest(ctx, r.Project, r.ID)
}

// ---- path B: CECI signs the digest ----

// DigestInput asks CECI to sign a digest with its release key.
type DigestInput struct {
	Project   string
	Who       Actor
	Name      string `json:"name"`
	Version   string `json:"version"`
	DigestAlg string `json:"digest_alg"`
	Digest    string `json:"digest"`
}

// DigestResult is a signed digest (Artifact, Attestation) or, with
// four-eyes, a pending Request.
type DigestResult struct {
	Artifact    *Artifact       `json:"artifact,omitempty"`
	Attestation json.RawMessage `json:"attestation,omitempty"`
	Request     *SigningRequest `json:"request,omitempty"`
	Created     bool            `json:"-"`
}

func checkArtifact(name, version, alg, digest string) error {
	if !validArtifactName(name) {
		return errf(400, "name is required (up to 256 characters, no control characters)")
	}
	if len(version) > 64 || (version != "" && !validArtifactName(version)) {
		return errf(400, "version is up to 64 characters, no control characters")
	}
	return CheckDigest(alg, digest)
}

// SignDigest signs a release attestation for a digest (path B). The
// caller has sign and the license allows feature:codesign (the server
// checks both). Signing the same artifact again without approval returns
// the first receipt (Created false).
func (m *Manager) SignDigest(ctx context.Context, ev audit.Event, in DigestInput) (*DigestResult, error) {
	if err := checkArtifact(in.Name, in.Version, in.DigestAlg, in.Digest); err != nil {
		return nil, err
	}
	if _, err := in.Who.uri(); err != nil {
		return nil, err
	}
	pid, pol, err := projectPolicy(ctx, m.st.R, in.Project)
	if err != nil {
		return nil, err
	}
	if !pol.Enabled {
		return nil, errf(409, "code signing is disabled for project %s: an admin enables it in its signing policy", in.Project)
	}
	body := digestRequest{Name: in.Name, Version: in.Version, DigestAlg: in.DigestAlg, Digest: in.Digest}
	if pol.FourEyes {
		req, err := m.createRequest(ctx, ev, pid, in.Project, kindDigest, body, in.Who)
		if err != nil {
			return nil, err
		}
		return &DigestResult{Request: req}, nil
	}
	rs, err := m.releaseSigners(ctx)
	if err != nil {
		return nil, err
	}
	out := &DigestResult{}
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		var id int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM signed_artifacts WHERE project_id = ? AND digest_alg = ? AND digest = ? AND name = ?
			AND version = ? AND signer_id = ? AND cert_serial = '' AND approved_by = '' AND attestation IS NOT NULL AND revoked_at IS NULL
			ORDER BY id LIMIT 1`, pid, in.DigestAlg, in.Digest, in.Name, in.Version, in.Who.ID).Scan(&id)
		if err == nil {
			if out.Artifact, err = getArtifact(ctx, tx, in.Project, id); err != nil {
				return err
			}
			out.Attestation, err = attestationOf(ctx, tx, in.Project, id)
			return err
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		out.Artifact, out.Attestation, err = m.signDigestTx(ctx, tx, ev, rs, pid, in.Project, in.Who, body, "", "")
		out.Created = err == nil
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// signDigestTx records the receipt, writes the audit row and signs the
// attestation that names both (RFC-005 section 7.3), all in tx.
func (m *Manager) signDigestTx(ctx context.Context, tx *store.Tx, ev audit.Event, rs []sigenv.Signer, pid int64, project string,
	who Actor, d digestRequest, approvedBy, requestID string) (*Artifact, json.RawMessage, error) {
	sub, err := who.uri()
	if err != nil {
		return nil, nil, err
	}
	now := store.Now()
	res, err := tx.ExecContext(ctx, `INSERT INTO signed_artifacts(project_id, name, version, digest_alg, digest, signer_id, signer_name,
		cert_serial, approved_by, request_id, created_at) VALUES(?,?,?,?,?,?,?,'',?,?,?)`, pid, d.Name, d.Version, d.DigestAlg, d.Digest,
		who.ID, who.Name, approvedBy, requestID, now)
	if err != nil {
		return nil, nil, err
	}
	id, _ := res.LastInsertId()
	keyIDs := make([]string, len(rs))
	for i, s := range rs {
		keyIDs[i] = s.KeyID()
	}
	ev.Action, ev.Resource = "codesign.digest.sign", "proj/"+project+"/signing"
	detail := map[string]any{"receipt": id, "name": d.Name, "version": d.Version, "digest": d.DigestAlg + ":" + d.Digest,
		"signer": sub, "key_ids": keyIDs}
	if approvedBy != "" {
		detail["approved_by"], detail["request"] = approvedBy, requestID
	}
	ev.Detail = merge(ev.Detail, detail)
	hash, err := m.audit.LogTxHash(ctx, tx, ev)
	if err != nil {
		return nil, nil, err
	}
	payload, err := attest.Payload(verify.Attestation{Project: project, Name: d.Name, Version: d.Version,
		Digest: verify.AttestationDigest{Alg: d.DigestAlg, Value: d.Digest}, Signer: sub, ApprovedBy: approvedBy,
		SignedAt: time.UnixMilli(now).UTC().Format(time.RFC3339), Receipt: id, AuditHash: hash})
	if err != nil {
		return nil, nil, err
	}
	env, err := attest.Seal(payload, rs...)
	if err != nil {
		return nil, nil, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE signed_artifacts SET attestation = ? WHERE id = ?", env, id); err != nil {
		return nil, nil, err
	}
	a, err := getArtifact(ctx, tx, project, id)
	return a, env, err
}

func attestationOf(ctx context.Context, q store.Querier, project string, id int64) (json.RawMessage, error) {
	var env []byte
	err := q.QueryRowContext(ctx, `SELECT a.attestation FROM signed_artifacts a JOIN projects p ON p.id = a.project_id
		WHERE a.id = ? AND p.name = ?`, id, project).Scan(&env)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errf(404, "project %s has no artifact receipt %d", project, id)
	} else if err != nil {
		return nil, err
	}
	if len(env) == 0 {
		return nil, errf(404, "receipt %d has no release attestation: its signer signed it (path A)", id)
	}
	return env, nil
}

// Attestation returns a receipt's release attestation (the envelope file).
func (m *Manager) Attestation(ctx context.Context, project string, id int64) ([]byte, error) {
	return attestationOf(ctx, m.st.R, project, id)
}
