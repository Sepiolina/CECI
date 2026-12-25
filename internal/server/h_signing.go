package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"ceci/internal/attest"
	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/certs"
	"ceci/internal/pki"
)

// Code signing, path A (RFC-005 section 7.2). Routes live under
// /v1/projects/{project}/signing. Permissions:
//   - sign on proj/<p>/signing: request signer certificates, record artifacts
//   - sign + admin on proj/<p>/signing: revoke signers and artifacts
//   - read on proj/<p>/signing: list
//   - admin on proj/<p>: the signing policy
//
// Only a new signer certificate is license-gated (feature:codesign, C3):
// recording, listing and revoking never are.

const featureCodesign = "feature:codesign"

func signingResource(project string) string { return projectResource(project) + "/signing" }

func (s *Server) signingRoutes(r chi.Router) {
	on := r.With(s.ifFeature("code_signing")) // listing and revoking always work
	r.Get("/signing/policy", s.handleGetSigningPolicy)
	r.Put("/signing/policy", s.handlePutSigningPolicy)
	r.Get("/signing/certs", s.handleListSigners)
	on.Post("/signing/certs", s.handleIssueSigner)
	r.Post("/signing/certs/{serial}/revoke", s.handleRevokeSigner)
	r.Get("/signing/artifacts", s.handleListArtifacts)
	on.Post("/signing/artifacts", s.handleRecordArtifact)
	r.Get("/signing/artifacts/{id}", s.handleGetArtifact)
	r.Post("/signing/artifacts/{id}/revoke", s.handleRevokeArtifact)
	r.Get("/signing/artifacts/{id}/attestation", s.handleGetAttestation)
	on.Post("/signing/digests", s.handleSignDigest)
	r.Get("/signing/requests", s.handleListSigningRequests)
	r.Get("/signing/requests/{id}", s.handleGetSigningRequest)
	on.Post("/signing/requests/{id}/approve", s.handleDecideSigningRequest("approve"))
	r.Post("/signing/requests/{id}/reject", s.handleDecideSigningRequest("reject"))
	r.Post("/signing/requests/{id}/cancel", s.handleDecideSigningRequest("cancel"))
}

func (s *Server) handleGetSigningPolicy(w http.ResponseWriter, r *http.Request) {
	p := project(r)
	if !s.authorize(w, r, auth.PermRead, signingResource(p), "") {
		return
	}
	pol, err := s.certs.SigningPolicyOf(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, pol)
}

func (s *Server) handlePutSigningPolicy(w http.ResponseWriter, r *http.Request) {
	p := project(r)
	if !s.authorize(w, r, auth.PermAdmin, projectResource(p), "") {
		return
	}
	var in certs.SigningPolicy
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.certs.SetSigningPolicy(r.Context(), s.ev(r, "", "", ""), p, in); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, in)
}

func (s *Server) licenseClaim() *pki.LicenseClaim { return licenseClaimOf(s.licenseStatus()) }

func (s *Server) handleIssueSigner(w http.ResponseWriter, r *http.Request) {
	p := project(r)
	if !s.authorize(w, r, auth.PermSign, signingResource(p), "") {
		return
	}
	if !s.requireLicense(w, r, featureCodesign) {
		return
	}
	var in struct {
		CSR    string `json:"csr"`
		TTL    string `json:"ttl"`
		Reason string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	me := principal(r)
	ev := s.ev(r, "", "", "")
	ev.Reason = strings.TrimSpace(in.Reason)
	sg, req, err := s.certs.IssueSigner(r.Context(), ev, certs.SignerInput{Project: p, PrincipalID: me.ID, PrincipalName: me.Name,
		PrincipalKind: me.Kind, CSR: in.CSR, TTL: in.TTL, License: s.licenseClaim()})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if req != nil {
		writeRequest(w, req)
		return
	}
	writeJSON(w, 201, sg)
}

func (s *Server) handleListSigners(w http.ResponseWriter, r *http.Request) {
	p := project(r)
	if !s.authorize(w, r, auth.PermRead, signingResource(p), "") {
		return
	}
	list, err := s.certs.ListSigners(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"certs": list})
}

// canRevokeSigning: revoking needs both sign and admin on the signing resource.
func (s *Server) canRevokeSigning(w http.ResponseWriter, r *http.Request, p string) bool {
	return s.authorize(w, r, auth.PermSign, signingResource(p), "") && s.authorize(w, r, auth.PermAdmin, signingResource(p), "")
}

func decodeReason(r *http.Request) (string, error) {
	var in struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		return "", err
	}
	return strings.TrimSpace(in.Reason), nil
}

func (s *Server) handleRevokeSigner(w http.ResponseWriter, r *http.Request) {
	p := project(r)
	if !s.canRevokeSigning(w, r, p) {
		return
	}
	reason, err := decodeReason(r)
	if err == nil {
		err = s.certs.RevokeSigner(r.Context(), s.ev(r, "", "", ""), p, chi.URLParam(r, "serial"), reason)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"serial": strings.ToLower(chi.URLParam(r, "serial")), "revoked": true})
}

func (s *Server) handleRecordArtifact(w http.ResponseWriter, r *http.Request) {
	p := project(r)
	if !s.authorize(w, r, auth.PermSign, signingResource(p), "") {
		return
	}
	var in certs.ArtifactInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	me := principal(r)
	in.Project, in.PrincipalID, in.PrincipalName, in.PrincipalKind = p, me.ID, me.Name, me.Kind
	a, created, err := s.certs.RecordArtifact(r.Context(), s.ev(r, "", "", ""), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	status := 200
	if created {
		status = 201
	}
	writeJSON(w, status, a)
}

func (s *Server) handleListArtifacts(w http.ResponseWriter, r *http.Request) {
	p := project(r)
	if !s.authorize(w, r, auth.PermRead, signingResource(p), "") {
		return
	}
	var alg, digest string
	if d := r.URL.Query().Get("digest"); d != "" {
		var ok bool
		if alg, digest, ok = strings.Cut(d, ":"); !ok {
			problem(w, 400, "digest is <alg>:<hex>, e.g. sha-256:…")
			return
		}
	}
	list, err := s.certs.ListArtifacts(r.Context(), p, alg, digest)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"artifacts": list})
}

func artifactID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	return id, err == nil && id > 0
}

func (s *Server) handleGetArtifact(w http.ResponseWriter, r *http.Request) {
	p := project(r)
	if !s.authorize(w, r, auth.PermRead, signingResource(p), "") {
		return
	}
	id, ok := artifactID(r)
	if !ok {
		problem(w, 404, "not found")
		return
	}
	a, err := s.certs.GetArtifact(r.Context(), p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, a)
}

func (s *Server) handleRevokeArtifact(w http.ResponseWriter, r *http.Request) {
	p := project(r)
	if !s.canRevokeSigning(w, r, p) {
		return
	}
	id, ok := artifactID(r)
	if !ok {
		problem(w, 404, "not found")
		return
	}
	reason, err := decodeReason(r)
	var a *certs.Artifact
	if err == nil {
		a, err = s.certs.RevokeArtifact(r.Context(), s.ev(r, "", "", ""), p, id, reason)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, a)
}

// POST /v1/pki/rotate-codesign: owner only, like the mTLS intermediate.
func (s *Server) handleRotateCodesign(w http.ResponseWriter, r *http.Request) {
	if !s.ownerOnly(w, r, "pki", "only an owner can rotate the code-signing CA") {
		return
	}
	in, err := s.certs.RotateCodesign(r.Context(), s.ev(r, "", "", ""))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, in)
}

// GET /pki/codesign-ca.pem and /pki/codesign-crl.pem: public, like /pki/ca.pem.
func (s *Server) handleCodesignFile(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		var err error
		if kind == "ca" {
			body, err = s.certs.CodesignCAPEM()
		} else {
			body, err = s.certs.CodesignCRL(r.Context())
		}
		if err != nil {
			s.fail(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(body)
	}
}

// ---- four-eyes requests and path B (RFC-005 sections 7.2 and 7.3) ----

func actorOf(r *http.Request) certs.Actor {
	me := principal(r)
	return certs.Actor{ID: me.ID, Name: me.Name, Kind: me.Kind}
}

// writeRequest answers 202 with a pending request and where to follow it.
func writeRequest(w http.ResponseWriter, req *certs.SigningRequest) {
	w.Header().Set("Location", "/v1/projects/"+req.Project+"/signing/requests/"+strconv.FormatInt(req.ID, 10))
	writeJSON(w, 202, map[string]any{"request": req})
}

// canSeeSigning: requests and attestations are visible with read or sign
// (an approver with only the signer role must see what it approves).
func (s *Server) canSeeSigning(w http.ResponseWriter, r *http.Request, p string) bool {
	if principal(r).Can(auth.PermSign, signingResource(p)) {
		return true
	}
	return s.authorize(w, r, auth.PermRead, signingResource(p), "")
}

// POST …/signing/digests: path B. CECI signs a release attestation for the
// digest (201), or with four-eyes stores a request (202).
func (s *Server) handleSignDigest(w http.ResponseWriter, r *http.Request) {
	p := project(r)
	if !s.authorize(w, r, auth.PermSign, signingResource(p), "") {
		return
	}
	if !s.requireLicense(w, r, featureCodesign) {
		return
	}
	var in struct {
		certs.DigestInput
		Reason string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	in.Project, in.Who = p, actorOf(r)
	ev := s.ev(r, "", "", "")
	ev.Reason = strings.TrimSpace(in.Reason)
	res, err := s.certs.SignDigest(r.Context(), ev, in.DigestInput)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if res.Request != nil {
		writeRequest(w, res.Request)
		return
	}
	status := 200
	if res.Created {
		status = 201
	}
	writeJSON(w, status, res)
}

// GET …/signing/artifacts/{id}/attestation: the envelope file.
func (s *Server) handleGetAttestation(w http.ResponseWriter, r *http.Request) {
	p := project(r)
	if !s.canSeeSigning(w, r, p) {
		return
	}
	id, ok := artifactID(r)
	if !ok {
		problem(w, 404, "not found")
		return
	}
	env, err := s.certs.Attestation(r.Context(), p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fmt.Sprintf("receipt-%d.ceciatt", id)))
	_, _ = w.Write(env)
}

func (s *Server) handleListSigningRequests(w http.ResponseWriter, r *http.Request) {
	p := project(r)
	if !s.canSeeSigning(w, r, p) {
		return
	}
	list, err := s.certs.ListRequests(r.Context(), p, r.URL.Query().Get("status"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	me := actorOf(r)
	mayDecide := principal(r).Can(auth.PermSign, signingResource(p))
	out := make([]map[string]any, 0, len(list))
	for i := range list {
		out = append(out, map[string]any{"request": list[i], "can_decide": mayDecide && certs.CanDecide(me, &list[i]) == ""})
	}
	writeJSON(w, 200, map[string]any{"requests": out})
}

func (s *Server) handleGetSigningRequest(w http.ResponseWriter, r *http.Request) {
	p := project(r)
	if !s.canSeeSigning(w, r, p) {
		return
	}
	id, ok := artifactID(r)
	if !ok {
		problem(w, 404, "not found")
		return
	}
	req, err := s.certs.GetRequest(r.Context(), p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	mayDecide := principal(r).Can(auth.PermSign, signingResource(p))
	writeJSON(w, 200, map[string]any{"request": req, "can_decide": mayDecide && certs.CanDecide(actorOf(r), req) == ""})
}

// handleDecideSigningRequest: approve and reject need sign (approve also
// the license, since it issues); cancel is the requester's. Refusals are
// audited as denials.
func (s *Server) handleDecideSigningRequest(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := project(r)
		if !s.authorize(w, r, auth.PermSign, signingResource(p), "") {
			return
		}
		if action == "approve" && !s.requireLicense(w, r, featureCodesign) {
			return
		}
		id, ok := artifactID(r)
		if !ok {
			problem(w, 404, "not found")
			return
		}
		var in struct {
			Note string `json:"note"`
		}
		if r.ContentLength != 0 {
			if err := decode(r, &in); err != nil {
				s.fail(w, r, err)
				return
			}
		}
		ev := s.ev(r, "", "", "")
		d := certs.DecideInput{Project: p, ID: id, Who: actorOf(r), Note: in.Note}
		var req *certs.SigningRequest
		var err error
		switch action {
		case "approve":
			d.License = s.licenseClaim()
			req, err = s.certs.ApproveRequest(r.Context(), ev, d)
		case "reject":
			req, err = s.certs.RejectRequest(r.Context(), ev, d)
		default:
			req, err = s.certs.CancelRequest(r.Context(), ev, p, id, d.Who)
		}
		var ce *certs.Error
		if errors.As(err, &ce) && ce.Code == 403 {
			e := s.ev(r, "codesign.request."+action, signingResource(p), "")
			e.Outcome, e.Reason = audit.OutcomeDeny, ce.Msg
			e.Detail = map[string]any{"request": id}
			s.audit.Log(r.Context(), e)
		}
		if err != nil {
			s.fail(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"request": req})
	}
}

// ---- release keys (RFC-005 section 7.3) ----

// GET /pki/release-keys.json: public, what verifiers and GIGI pin.
func (s *Server) handleReleaseKeysFile(w http.ResponseWriter, r *http.Request) {
	body, err := s.release.File(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(body)
}

// GET /v1/pki/release-keys: every release key with its state (owner).
func (s *Server) handleListReleaseKeys(w http.ResponseWriter, r *http.Request) {
	if !s.ownerOnly(w, r, "release-keys", "only an owner can manage release keys") {
		return
	}
	list, err := s.release.List(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"keys": list})
}

// POST /v1/pki/release-keys/rotate and /v1/pki/release-keys/{kid}/withdraw
// (owner, reason required).
func (s *Server) handleReleaseKeyChange(withdraw bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.ownerOnly(w, r, "release-keys", "only an owner can manage release keys") {
			return
		}
		reason, err := decodeReason(r)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if reason == "" {
			problem(w, 400, "say why (reason)")
			return
		}
		ev := s.ev(r, "", "", "")
		if withdraw {
			kid := chi.URLParam(r, "kid")
			if err := s.release.Withdraw(r.Context(), ev, kid, reason); errors.Is(err, attest.ErrUnknownKey) {
				problem(w, 404, err.Error())
				return
			} else if err != nil {
				s.fail(w, r, err)
				return
			}
			writeJSON(w, 200, map[string]any{"kid": kid, "withdrawn": true})
			return
		}
		kid, err := s.release.Rotate(r.Context(), ev, reason)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"active": kid})
	}
}

// ownerOnly refuses (and audits) callers that are not owners.
// ownerOnly lets owners through. An owner's API token with scopes also needs
// admin on resource, so a token for one project cannot do an owner's work.
func (s *Server) ownerOnly(w http.ResponseWriter, r *http.Request, resource, msg string) bool {
	if p := principal(r); p.IsOwner() && p.ScopesAllow(auth.PermAdmin, resource) {
		return true
	}
	s.metrics.deny("permission")
	e := s.ev(r, "authz.owner", resource, "")
	e.Outcome, e.Reason = audit.OutcomeDeny, "owner only"
	s.audit.Log(r.Context(), e)
	problem(w, 403, msg)
	return false
}
