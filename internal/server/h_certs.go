package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"ceci/internal/auth"
	"ceci/internal/certs"
	"ceci/internal/config"
	"ceci/internal/fleet"
	"ceci/internal/store"
)

// Certificates are resources "cert/<name>". Viewing needs read; changing
// them, reading private keys, bindings and enrollment need admin. A service
// may always read the bundle of a certificate issued for it.

func certRes(name string) string { return "cert/" + name }

func ownsCert(p *auth.Principal, c *certs.Cert) bool {
	return p != nil && c.PrincipalID != nil && *c.PrincipalID == p.ID
}

func (s *Server) loadCert(w http.ResponseWriter, r *http.Request, perm auth.Perm) (*certs.Cert, bool) {
	ref := chi.URLParam(r, "cert")
	c, err := s.certs.Get(r.Context(), ref)
	if errors.Is(err, store.ErrNotFound) {
		// Same answer as a denial would give for names the caller cannot see.
		if !principal(r).Can(auth.PermRead, certRes(ref)) {
			s.authorize(w, r, auth.PermRead, certRes(ref), "")
			return nil, false
		}
		problem(w, 404, "no certificate named "+ref)
		return nil, false
	}
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	p := principal(r)
	if perm == auth.PermRead && ownsCert(p, c) && p.ScopesAllow(auth.PermRead, c.Resource()) {
		return c, true
	}
	if !s.authorize(w, r, perm, c.Resource(), "") {
		return nil, false
	}
	return c, true
}

type certDetail struct {
	*certs.Cert
	BindingList []*certs.Binding `json:"binding_list"`
	Files       []string         `json:"binding_files"`
}

func (s *Server) handleListCerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Has("limit") || q.Has("cursor") || q.Has("sort") {
		// Paged (RFC-005 section 9.4): the same array, the next cursor in a header.
		p := principal(r)
		f := certs.PageFilter{ListFilter: certs.ListFilter{Source: q.Get("source"), Status: q.Get("status"), Query: q.Get("q")},
			Sort: q.Get("sort"), Cursor: q.Get("cursor"), Allow: func(c *certs.Cert) bool { return p.Can(auth.PermRead, c.Resource()) || ownsCert(p, c) }}
		if l := q.Get("limit"); l != "" {
			n, err := strconv.Atoi(l)
			if err != nil {
				problem(w, 400, "limit must be a number")
				return
			}
			f.Limit = n
		}
		list, next, err := s.certs.Page(r.Context(), f)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		w.Header().Set("X-Next-Cursor", next)
		writeJSON(w, 200, list)
		return
	}
	list, err := s.certs.List(r.Context(), certs.ListFilter{Source: q.Get("source"), Status: q.Get("status"), Query: q.Get("q")})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p := principal(r)
	out := []*certs.Cert{}
	for _, c := range list {
		if p.Can(auth.PermRead, c.Resource()) || ownsCert(p, c) {
			out = append(out, c)
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleGetCert(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadCert(w, r, auth.PermRead)
	if !ok {
		return
	}
	bs, err := s.certs.Bindings(r.Context(), c.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, certDetail{Cert: c, BindingList: bs, Files: certs.BindingFileNames()})
}

type downloadLink struct {
	Path      string `json:"path"`
	ExpiresAt int64  `json:"expires_at"`
}

type certWithLink struct {
	*certs.Cert
	Download *downloadLink `json:"download,omitempty"`
}

func (s *Server) newLink(r *http.Request, name string) (*downloadLink, error) {
	tok, exp, err := s.certs.CreateDownload(r.Context(), s.ev(r, "", "", ""), name)
	if err != nil {
		return nil, err
	}
	return &downloadLink{Path: "/v1/download/" + tok, ExpiresAt: exp}, nil
}

func (s *Server) handleIssueCert(w http.ResponseWriter, r *http.Request) {
	var in certs.IssueInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.authorize(w, r, auth.PermAdmin, certRes(in.Name), "") {
		return
	}
	if !s.mayGetCredentials(w, r, 0, in.Service) {
		return
	}
	c, err := s.certs.Issue(r.Context(), s.ev(r, "", "", ""), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	link, err := s.newLink(r, c.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, certWithLink{Cert: c, Download: link})
}

func (s *Server) handleImportCert(w http.ResponseWriter, r *http.Request) {
	var in certs.ImportInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.authorize(w, r, auth.PermAdmin, certRes(in.Name), "") {
		return
	}
	c, err := s.certs.Import(r.Context(), s.ev(r, "", "", ""), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, c)
}

func (s *Server) handleReplaceCert(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadCert(w, r, auth.PermAdmin)
	if !ok {
		return
	}
	var in certs.ImportInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := s.certs.Replace(r.Context(), s.ev(r, "", "", ""), c.Name, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleUpdateCert(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadCert(w, r, auth.PermAdmin)
	if !ok {
		return
	}
	var in certs.UpdateInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := s.certs.Update(r.Context(), s.ev(r, "", "", ""), c.Name, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleRenewCert(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadCert(w, r, auth.PermAdmin)
	if !ok {
		return
	}
	if c.Source == "acme" {
		o, err := s.certs.RenewACME(r.Context(), s.ev(r, "", "", ""), c.Name)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.orderReply(w, r, o, 200)
		return
	}
	if !s.mayGetCredentials(w, r, 0, c.Service) { // the answer can hold a link to the new key
		return
	}
	out, err := s.certs.Renew(r.Context(), s.ev(r, "", "", ""), c.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	resp := certWithLink{Cert: out}
	if !out.KeepKey && out.Bindings == 0 {
		// The new key exists only on CECI until it is downloaded.
		if resp.Download, err = s.newLink(r, out.Name); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	writeJSON(w, 200, resp)
}

func (s *Server) handleRevokeCert(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadCert(w, r, auth.PermAdmin)
	if !ok {
		return
	}
	var body struct {
		Reason    string `json:"reason"`
		LocalOnly bool   `json:"local_only"` // ACME: do not ask the CA (it is gone for good)
	}
	if err := decode(r, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	if strings.TrimSpace(body.Reason) == "" {
		body.Reason = "unspecified"
	}
	out, err := s.certs.RevokeWith(r.Context(), s.ev(r, "", "", ""), c.Name, body.Reason, body.LocalOnly)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleDeleteCert(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadCert(w, r, auth.PermAdmin)
	if !ok {
		return
	}
	if r.URL.Query().Get("confirm") != c.Name {
		problem(w, 400, "add ?confirm="+c.Name+" to delete this certificate")
		return
	}
	if err := s.certs.DeleteWith(r.Context(), s.ev(r, "", "", ""), c.Name, r.URL.Query().Get("local_only") == "true"); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

// handleCertPEM returns the public certificate chain (no key).
func (s *Server) handleCertPEM(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadCert(w, r, auth.PermRead)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.pem"`, c.Name))
	_, _ = w.Write([]byte(c.CertPEM + c.ChainPEM))
}

// handleCertBundle returns the certificate with its private key.
// ?format=json (default) | pem | zip
func (s *Server) handleCertBundle(w http.ResponseWriter, r *http.Request) {
	ref := chi.URLParam(r, "cert")
	c, err := s.certs.Get(r.Context(), ref)
	p := principal(r)
	allowed := err == nil && ((ownsCert(p, c) && p.ScopesAllow(auth.PermReveal, c.Resource())) || p.Can(auth.PermAdmin, c.Resource()))
	if !allowed {
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, err)
			return
		}
		s.authorize(w, r, auth.PermAdmin, certRes(ref), "")
		return
	}
	if c.Source == "ca" {
		problem(w, 403, "CA private keys are never exported")
		return
	}
	if !ownsCert(p, c) && !s.mayGetCredentials(w, r, 0, c.Service) {
		return
	}
	format := r.URL.Query().Get("format")
	ev := s.ev(r, "cert.bundle", c.Resource(), "")
	ev.Detail = mergeDetail(ev.Detail, map[string]any{"serial": c.Serial, "format": format})
	switch format {
	case "zip":
		body, name, err := s.certs.Zip(c)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.audit.Log(r.Context(), ev)
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(body)
		return
	}
	f, err := s.certs.FilesFor(c, true)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit.Log(r.Context(), ev)
	if format == "pem" {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(append(append([]byte{}, f.Key...), f.FullChain...))
		return
	}
	writeJSON(w, 200, map[string]any{"name": c.Name, "serial": c.Serial, "not_after": c.NotAfter,
		"certificate": string(f.Cert), "key": string(f.Key), "chain": string(f.Chain), "ca": string(f.CA), "fullchain": string(f.FullChain)})
}

func mergeDetail(a, b map[string]any) map[string]any {
	if a == nil {
		return b
	}
	for k, v := range b {
		a[k] = v
	}
	return a
}

func (s *Server) handleDownloadLink(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadCert(w, r, auth.PermAdmin)
	if !ok {
		return
	}
	if c.Source == "ca" {
		problem(w, 403, "CA private keys are never exported")
		return
	}
	if !s.mayGetCredentials(w, r, 0, c.Service) {
		return
	}
	link, err := s.newLink(r, c.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, link)
}

// handleDownload serves a one-time bundle link. No sign-in needed: the link is the credential.
func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	body, name, err := s.certs.Download(r.Context(), s.ev(r, "", "", ""), chi.URLParam(r, "token"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}

// ---- bindings ----

func (s *Server) handleListBindings(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadCert(w, r, auth.PermRead)
	if !ok {
		return
	}
	bs, err := s.certs.Bindings(r.Context(), c.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, bs)
}

func bindingID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	return id
}

func (s *Server) handleSaveBinding(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadCert(w, r, auth.PermAdmin)
	if !ok {
		return
	}
	var bc certs.BindingConfig
	if err := decode(r, &bc); err != nil {
		s.fail(w, r, err)
		return
	}
	if strings.TrimSpace(bc.Reload) != "" && !principal(r).IsOwner() {
		problem(w, 403, "only an owner can set reload commands (they run on the CECI host)")
		return
	}
	id := bindingID(r)
	if chi.URLParam(r, "id") != "" && id == 0 {
		problem(w, 404, "no such binding")
		return
	}
	b, err := s.certs.SaveBinding(r.Context(), s.ev(r, "", "", ""), c.Name, id, bc)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	status := 200
	if id == 0 {
		status = 201
	}
	writeJSON(w, status, b)
}

func (s *Server) handleDeleteBinding(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadCert(w, r, auth.PermAdmin)
	if !ok {
		return
	}
	if err := s.certs.DeleteBinding(r.Context(), s.ev(r, "", "", ""), c.Name, bindingID(r)); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) handleApplyBinding(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadCert(w, r, auth.PermAdmin)
	if !ok {
		return
	}
	b, err := s.certs.ApplyBinding(r.Context(), c.Name, bindingID(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, b)
}

// ---- enrollment ----

func (s *Server) handleListEnrollTokens(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "cert/*", "") {
		return
	}
	ts, err := s.certs.ListEnrollTokens(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, ts)
}

func (s *Server) handleCreateEnrollToken(w http.ResponseWriter, r *http.Request) {
	var in certs.EnrollTokenInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	name := in.CertName
	if name == "" {
		name = in.Service
	}
	if !s.authorize(w, r, auth.PermAdmin, certRes(name), "") {
		return
	}
	if !s.mayGetCredentials(w, r, 0, in.Service) {
		return
	}
	tok, t, err := s.certs.CreateEnrollToken(r.Context(), s.ev(r, "", "", ""), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ca := s.certs.CAInfo()
	server := s.certs.ServiceURL()
	writeJSON(w, 201, map[string]any{"token": tok, "info": t, "server": server, "ca_fingerprint": ca.Fingerprint,
		"command": fmt.Sprintf("ceci enroll --server %s --token %s --ca-fingerprint %s --out ./tls", server, tok, ca.Fingerprint)})
}

func (s *Server) handleDeleteEnrollToken(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "cert/*", "") {
		return
	}
	if err := s.certs.DeleteEnrollToken(r.Context(), s.ev(r, "", "", ""), chi.URLParam(r, "id")); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

// handleEnroll is public: the single-use token in the body authorises it.
func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
		CSR   string `json:"csr"`
		// Fleet tokens only (RFC-005 section 9.1); ignored for ceci_enr_.
		Hostname     string `json:"hostname"`
		MachineHash  string `json:"machine_hash"`
		OS           string `json:"os"`
		Arch         string `json:"arch"`
		AgentVersion string `json:"agent_version"`
	}
	if err := decode(r, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	if isFleetToken(body.Token) {
		s.handleFleetEnroll(w, r, fleet.EnrollInput{Token: body.Token, CSR: body.CSR, Hostname: body.Hostname,
			MachineHash: body.MachineHash, OS: body.OS, Arch: body.Arch, AgentVersion: body.AgentVersion})
		return
	}
	res, err := s.certs.Enroll(r.Context(), s.ev(r, "", "", ""), body.Token, body.CSR)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, res)
}

// handleRenewCSR renews the client certificate the caller authenticated with.
func (s *Server) handleRenewCSR(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Method != "mtls" || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		problem(w, 400, "renewal with a CSR needs a connection authenticated by the current client certificate (mTLS)")
		return
	}
	var body struct {
		CSR string `json:"csr"`
	}
	if err := decode(r, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.certs.RenewWithCSR(r.Context(), s.ev(r, "", "", ""), r.TLS.PeerCertificates[0], p.ID, body.CSR)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, res)
}

// ---- PKI ----

func (s *Server) handlePKIInfo(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"ca": s.certs.CAInfo(), "service_url": s.certs.ServiceURL(), "mtls_listen": s.cfg.MTLSListen,
		"client_auth": s.cfg.TLS.ClientAuth, "allowed_dirs": s.cfg.Inject.AllowedDirs, "allow_hooks": s.cfg.Inject.AllowHooks,
		"default_ttl": config.FormatDuration(s.cfg.PKI.DefaultTTL.D()), "codesign_ca": s.certs.CodesignInfo()}
	if c, err := s.certs.Get(r.Context(), certs.ServerName); err == nil {
		out["server_cert"] = map[string]any{"names": append(c.Info.DNS, c.Info.IPs...), "not_after": c.NotAfter, "serial": c.Serial}
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleRotateIntermediate(w http.ResponseWriter, r *http.Request) {
	if !s.ownerOnly(w, r, "pki", "only an owner can rotate the intermediate CA") {
		return
	}
	in, err := s.certs.RotateIntermediate(r.Context(), s.ev(r, "", "", ""))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.certs.EnsureServerCert(r.Context())
	writeJSON(w, 200, in)
}

func (s *Server) handlePKIFile(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		switch kind {
		case "ca":
			body = s.certs.RootPEM()
		case "chain":
			body = s.certs.ChainPEM()
		case "crl":
			var err error
			if body, err = s.certs.CRL(r.Context()); err != nil {
				s.fail(w, r, err)
				return
			}
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(body)
	}
}

// ---- notifications ----

func (s *Server) handleGetNotify(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "settings/notify", "") {
		return
	}
	writeJSON(w, 200, s.certs.NotifySettings(r.Context()))
}

func (s *Server) handlePutNotify(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "settings/notify", "") {
		return
	}
	var in certs.NotifySettings
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.certs.SetNotifySettings(r.Context(), s.ev(r, "", "", ""), in); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, s.certs.NotifySettings(r.Context()))
}

func (s *Server) handleTestNotify(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "settings/notify", "") {
		return
	}
	if err := s.certs.TestNotify(r.Context(), s.ev(r, "", "", "")); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]string{"status": "sent"})
}
