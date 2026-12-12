package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/license"
	"ceci/internal/sigenv"
)

// licenseStatus is the license as seen now; UNLICENSED without a controller.
func (s *Server) licenseStatus() license.Status {
	if s.license == nil {
		return license.Status{State: license.Unlicensed, Features: []string{}, TrustSource: "none", TrustedKeyIDs: []string{}}
	}
	return s.withSeats(s.license.Status())
}

// GET /v1/license: any signed-in principal. Never the envelope bytes.
func (s *Server) handleGetLicense(w http.ResponseWriter, r *http.Request) {
	st := s.licenseStatus()
	if !principal(r).Can(auth.PermAdmin, "license") { // who uploaded it is for admins
		st.UploadedBy, st.UploadedAt = "", 0
	}
	writeJSON(w, 200, map[string]any{"license": st, "message": st.Text()})
}

// PUT /v1/license: admin on "license". The body is the license file as is
// (application/json), or a multipart form with a "file" part.
// ?force=1&reason=… applies a license that ends before the active one.
func (s *Server) handlePutLicense(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "license", "") {
		return
	}
	if s.license == nil {
		problem(w, 503, "the license controller is not running")
		return
	}
	env, err := readLicenseBody(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	force := q.Get("force") == "1" || q.Get("force") == "true"
	st, err := s.license.Apply(r.Context(), s.ev(r, "", "", ""), env, force, q.Get("reason"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"license": st, "message": st.Text()})
}

func readLicenseBody(r *http.Request) ([]byte, error) {
	limit := int64(sigenv.MaxEnvelopeSize)
	var src io.Reader = r.Body
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt == "multipart/form-data" {
		mr, err := r.MultipartReader()
		if err != nil {
			return nil, errStatus(400, "invalid multipart body: %v", err)
		}
		for {
			p, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				return nil, errStatus(400, `multipart body without a "file" part`)
			}
			if err != nil {
				return nil, errStatus(400, "invalid multipart body: %v", err)
			}
			if p.FormName() == "file" {
				src = p
				break
			}
		}
	}
	b, err := io.ReadAll(io.LimitReader(src, limit+1))
	if err != nil {
		return nil, errStatus(400, "reading the license file: %v", err)
	}
	if int64(len(b)) > limit {
		return nil, errStatus(413, "a license file is at most %d bytes", limit)
	}
	return b, nil
}

// DELETE /v1/license?reason=…: owners only. CECI is UNLICENSED again; the
// stored license stays in the history.
func (s *Server) handleDeleteLicense(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "license", "") {
		return
	}
	if !principal(r).IsOwner() {
		s.metrics.deny("permission")
		e := s.ev(r, "authz.owner", "license", "")
		e.Outcome, e.Reason = audit.OutcomeDeny, "only an owner of * may remove the license"
		s.audit.Log(r.Context(), e)
		problem(w, 403, "only an owner may remove the license")
		return
	}
	if s.license == nil {
		problem(w, 503, "the license controller is not running")
		return
	}
	st, err := s.license.Remove(r.Context(), s.ev(r, "", "", ""), r.URL.Query().Get("reason"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"license": st, "message": st.Text()})
}

// GET /v1/license/history: audit on "audit". Stored licenses without envelopes.
func (s *Server) handleLicenseHistory(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAudit, "audit", "") {
		return
	}
	if s.license == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}})
		return
	}
	h, err := s.license.History(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": h})
}

// requireLicense answers 402 (RFC-005 section 5.6), audits the refusal and
// returns false when feature is not licensed now. Only routes that start a
// new use of a licensed M5 feature call it; none exist yet (PR 7, PR 10).
func (s *Server) requireLicense(w http.ResponseWriter, r *http.Request, feature string) bool {
	var d *license.Denial
	if s.license == nil {
		d = license.Deny(s.licenseStatus(), feature)
	} else {
		d = s.license.Require(feature)
	}
	if d == nil {
		return true
	}
	s.writeLicenseDenial(w, r, d)
	return false
}

// writeLicenseDenial answers 402 with the problem, audits license.deny and
// counts it.
func (s *Server) writeLicenseDenial(w http.ResponseWriter, r *http.Request, d *license.Denial) {
	feature := d.Feature
	s.metrics.deny("license")
	e := s.ev(r, "license.deny", "license", "")
	e.Outcome, e.Reason = audit.OutcomeDeny, d.Type
	e.Detail = mergeDetail(e.Detail, map[string]any{"feature": feature, "license_state": string(d.State), "license_id": d.LicenseID})
	if d.Type == license.ProblemSeatLimit {
		e.Detail["limit"], e.Detail["used"] = d.Limit, d.Used
	}
	s.audit.Log(r.Context(), e)
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusPaymentRequired)
	_ = json.NewEncoder(w).Encode(d.Problem())
}
