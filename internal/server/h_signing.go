package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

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
	r.Get("/signing/policy", s.handleGetSigningPolicy)
	r.Put("/signing/policy", s.handlePutSigningPolicy)
	r.Get("/signing/certs", s.handleListSigners)
	r.Post("/signing/certs", s.handleIssueSigner)
	r.Post("/signing/certs/{serial}/revoke", s.handleRevokeSigner)
	r.Get("/signing/artifacts", s.handleListArtifacts)
	r.Post("/signing/artifacts", s.handleRecordArtifact)
	r.Get("/signing/artifacts/{id}", s.handleGetArtifact)
	r.Post("/signing/artifacts/{id}/revoke", s.handleRevokeArtifact)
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
	var in struct {
		certs.SigningPolicy
		FourEyes *bool `json:"four_eyes"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if in.FourEyes != nil && *in.FourEyes {
		// Refused rather than ignored: nobody may believe signing needs a
		// second person while it does not.
		problem(w, 400, "four-eyes code signing is not available yet (it arrives with signing requests, RFC-005 PR 8)")
		return
	}
	if err := s.certs.SetSigningPolicy(r.Context(), s.ev(r, "", "", ""), p, in.SigningPolicy); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, in.SigningPolicy)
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
	sg, err := s.certs.IssueSigner(r.Context(), ev, certs.SignerInput{Project: p, PrincipalID: me.ID, PrincipalName: me.Name,
		PrincipalKind: me.Kind, CSR: in.CSR, TTL: in.TTL, License: s.licenseClaim()})
	if err != nil {
		s.fail(w, r, err)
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
	if !principal(r).IsOwner() {
		problem(w, 403, "only an owner can rotate the code-signing CA")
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
