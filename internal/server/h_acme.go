package server

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/certs"
)

// ACME client (RFC-007 phase 1). Accounts are owner-only: they hold a key
// that can order and revoke publicly trusted certificates, and accepting a
// CA's terms is the owner's decision. Ordering needs admin on cert/<name>,
// the same permission as issuing from the internal CA.

func (s *Server) acmeRoutes(r chi.Router) {
	on := r.With(s.ifFeature("acme")) // the rest keeps existing certificates working
	r.Get("/acme/directory", s.handleACMEDirectory)
	r.Get("/acme/accounts", s.handleListACMEAccounts)
	on.Post("/acme/accounts", s.handleCreateACMEAccount)
	r.Delete("/acme/accounts/{name}", s.handleDeleteACMEAccount)
	r.Get("/acme/solvers", s.handleListACMESolvers)
	on.Post("/acme/solvers", s.handleSaveACMESolver)
	r.Put("/acme/solvers/{name}", s.handleSaveACMESolver)
	r.Delete("/acme/solvers/{name}", s.handleDeleteACMESolver)
	r.Post("/acme/solvers/{name}/test", s.handleTestACMESolver)
	on.Post("/certs/acme", s.handleOrderACME)
	r.Get("/certs/{cert}/acme", s.handleCertACMEOrders)
	on.Post("/certs/{cert}/convert-acme", s.handleConvertACME)
	r.Delete("/acme/orders/{id}", s.handleCancelACMEOrder)
	r.Get("/acme/orders", s.handleListOpenACMEOrders)
	r.Get("/acme/orders/{id}", s.handleGetACMEOrder)
}

// handleACMEChallenge serves http-01 answers. It needs no authentication:
// the CA fetches it, and an unknown token is a plain 404.
func (s *Server) handleACMEChallenge(w http.ResponseWriter, r *http.Request) {
	if s.certs == nil {
		http.NotFound(w, r)
		return
	}
	ka, ok := s.certs.ACMEChallenge(chi.URLParam(r, "token"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(ka))
}

// ACMEChallengeHandler is the whole of the optional acme.http_listen
// listener: http-01 answers, and a redirect to public_url for anything else.
func (s *Server) ACMEChallengeHandler() http.Handler {
	r := chi.NewRouter()
	r.Use(s.recoverer)
	r.Get("/.well-known/acme-challenge/{token}", s.handleACMEChallenge)
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		if base := strings.TrimSuffix(s.cfg.PublicURL, "/"); strings.HasPrefix(base, "https://") {
			http.Redirect(w, r, base+r.URL.RequestURI(), http.StatusMovedPermanently)
			return
		}
		http.NotFound(w, r)
	})
	return r
}

func (s *Server) acmeReady(w http.ResponseWriter) bool {
	if s.certs == nil {
		problem(w, 503, "the certificate manager is not available")
		return false
	}
	return true
}

// GET /v1/acme/directory?url=letsencrypt — what an account would agree to.
func (s *Server) handleACMEDirectory(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) || !s.ownerOnly(w, r, "acme", "only an owner may manage ACME accounts") {
		return
	}
	info, err := s.certs.ACMEDirectory(r.Context(), r.URL.Query().Get("url"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, info)
}

// GET /v1/acme/accounts — anyone signed in may see which accounts exist
// (to pick one when ordering); keys never leave CECI.
func (s *Server) handleListACMEAccounts(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) {
		return
	}
	list, err := s.certs.ACMEAccounts(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"accounts": list, "presets": certs.ACMEDirectories})
}

func (s *Server) handleCreateACMEAccount(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) || !s.ownerOnly(w, r, "acme", "only an owner may manage ACME accounts") {
		return
	}
	var in certs.ACMEAccountInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	a, err := s.certs.CreateACMEAccount(r.Context(), s.ev(r, "", "", ""), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, a)
}

func (s *Server) handleDeleteACMEAccount(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) || !s.ownerOnly(w, r, "acme", "only an owner may manage ACME accounts") {
		return
	}
	if err := s.certs.DeleteACMEAccount(r.Context(), s.ev(r, "", "", ""), chi.URLParam(r, "name")); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

// orderReply waits up to ?wait= (at most 45 s) for the order. A new order
// or renewal answers 201/200 with the certificate when it is done, 202 while
// it runs and 502 when the CA refused it; reading an order is always 200.
func (s *Server) orderReply(w http.ResponseWriter, r *http.Request, o *certs.ACMEOrder, done int) {
	if v := r.URL.Query().Get("wait"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			if n, nerr := strconv.Atoi(v); nerr == nil {
				d, err = time.Duration(n)*time.Second, nil
			}
		}
		if err == nil && d > 0 {
			o, err = s.certs.WaitACMEOrder(r.Context(), o.ID, min(d, 45*time.Second))
			if err != nil {
				s.fail(w, r, err)
				return
			}
		}
	}
	out := map[string]any{"order": o, "warning": certs.CTWarning}
	code := 202
	switch o.Status {
	case "valid":
		if o.Kind == "test" {
			code = done
			break
		}
		c, err := s.certs.Get(r.Context(), o.CertName)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		out["cert"], code = c, done
	case "invalid":
		code = 502
	}
	if r.Method == http.MethodGet {
		code = 200
	}
	writeJSON(w, code, out)
}

// POST /v1/certs/acme[?wait=30s]
func (s *Server) handleOrderACME(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) {
		return
	}
	var in certs.ACMEOrderInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.authorize(w, r, auth.PermAdmin, certRes(in.Name), "") {
		return
	}
	o, err := s.certs.OrderACME(r.Context(), s.ev(r, "", "", ""), in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.orderReply(w, r, o, 201)
}

// GET /v1/certs/{cert}/acme — the latest orders and why they failed.
func (s *Server) handleCertACMEOrders(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) {
		return
	}
	name := chi.URLParam(r, "cert")
	if !s.authorize(w, r, auth.PermRead, certRes(name), "") {
		return
	}
	list, err := s.certs.ACMEOrders(r.Context(), name, 20)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := map[string]any{"orders": list}
	if c, err := s.certs.Get(r.Context(), name); err == nil && c.Source == "acme" {
		out["renewal"] = s.certs.ACMERenewalOf(r.Context(), c)
	}
	writeJSON(w, 200, out)
}

// GET /v1/acme/orders lists orders for certificates that do not exist yet:
// running, waiting for a host's CSR, or failed in the last week. Only names
// the caller may read are shown.
func (s *Server) handleListOpenACMEOrders(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) {
		return
	}
	list, err := s.certs.OpenACMEOrders(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := []*certs.ACMEOrder{}
	for _, o := range list {
		if principal(r).Can(auth.PermRead, certRes(o.CertName)) {
			out = append(out, o)
		}
	}
	writeJSON(w, 200, map[string]any{"orders": out})
}

// GET /v1/acme/orders/{id}[?wait=30s]
func (s *Server) handleGetACMEOrder(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) {
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	o, err := s.certs.ACMEOrderByID(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if o.Kind == "test" {
		if !s.ownerOnly(w, r, "acme", "only an owner may read solver dry runs") {
			return
		}
	} else if !s.authorize(w, r, auth.PermRead, certRes(o.CertName), "") {
		return
	}
	s.orderReply(w, r, o, 200)
}

// GET /v1/acme/solvers — anyone signed in may see solver names, kinds and
// domains (to pick one when ordering); owners also see their settings.
func (s *Server) handleListACMESolvers(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) {
		return
	}
	list, err := s.certs.ACMESolvers(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if p := principal(r); !p.IsOwner() || !p.ScopesAllow(auth.PermAdmin, "acme") {
		short := make([]map[string]any, 0, len(list))
		for _, x := range list {
			short = append(short, map[string]any{"name": x.Name, "kind": x.Kind, "domains": x.Domains})
		}
		writeJSON(w, 200, map[string]any{"solvers": short})
		return
	}
	writeJSON(w, 200, map[string]any{"solvers": list})
}

func (s *Server) handleSaveACMESolver(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) || !s.ownerOnly(w, r, "acme", "only an owner may manage ACME solvers") {
		return
	}
	var in certs.ACMESolverInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	old := chi.URLParam(r, "name")
	sv, err := s.certs.SaveACMESolver(r.Context(), s.ev(r, "", "", ""), old, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	code := 201
	if old != "" {
		code = 200
	}
	writeJSON(w, code, sv)
}

func (s *Server) handleDeleteACMESolver(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) || !s.ownerOnly(w, r, "acme", "only an owner may manage ACME solvers") {
		return
	}
	if err := s.certs.DeleteACMESolver(r.Context(), s.ev(r, "", "", ""), chi.URLParam(r, "name")); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

// POST /v1/acme/solvers/{name}/test {"account": "...", "name": "www.example.com"}[?wait=30s]
// proves the solver works without issuing a certificate.
func (s *Server) handleTestACMESolver(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) || !s.ownerOnly(w, r, "acme", "only an owner may test ACME solvers") {
		return
	}
	var in struct {
		Account string `json:"account"`
		Name    string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	o, err := s.certs.TestACMESolver(r.Context(), s.ev(r, "", "", ""), chi.URLParam(r, "name"), in.Account, in.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.orderReply(w, r, o, 200)
}

// POST /v1/certs/{cert}/convert-acme {"account": "...", "solver": "..."}[?wait=30s]
// replaces an imported certificate with one ordered for the same names.
func (s *Server) handleConvertACME(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) {
		return
	}
	c, ok := s.loadCert(w, r, auth.PermAdmin)
	if !ok {
		return
	}
	var in certs.ACMEConvertInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	o, err := s.certs.ConvertToACME(r.Context(), s.ev(r, "", "", ""), c.Name, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.orderReply(w, r, o, 200)
}

// DELETE /v1/acme/orders/{id} cancels an order that waits for a host's CSR.
func (s *Server) handleCancelACMEOrder(w http.ResponseWriter, r *http.Request) {
	if !s.acmeReady(w) {
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	o, err := s.certs.ACMEOrderByID(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.authorize(w, r, auth.PermAdmin, certRes(o.CertName), "") {
		return
	}
	if err := s.certs.CancelACMEOrder(r.Context(), s.ev(r, "", "", ""), id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

// agentOnly admits a host that signed in with its client certificate.
func (s *Server) agentOnly(w http.ResponseWriter, r *http.Request, action string) bool {
	if !s.acmeReady(w) {
		return false
	}
	if principal(r).Method == "mtls" {
		return true
	}
	s.metrics.deny("permission")
	e := s.ev(r, action, certRes(chi.URLParam(r, "cert")), "")
	e.Outcome, e.Reason = audit.OutcomeDeny, "not an mTLS connection"
	s.audit.Log(r.Context(), e)
	problem(w, 403, "this needs the host's own client certificate (mTLS)")
	return false
}

// GET /v1/agent/acme/{cert}: what a host that keeps the key of an ACME
// certificate needs: the names for its CSR, whether one is due, the state of
// the last order, and the current certificate.
func (s *Server) handleAgentACMECert(w http.ResponseWriter, r *http.Request) {
	if !s.agentOnly(w, r, "cert.acme.csr") {
		return
	}
	out, err := s.certs.ACMEAgentCert(r.Context(), chi.URLParam(r, "cert"), principal(r).ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, out)
}

// POST /v1/agent/acme/{cert} {"csr": "..."}: 202, the order runs in the
// background; the host reads GET until it is done.
func (s *Server) handleAgentACMECSR(w http.ResponseWriter, r *http.Request) {
	if !s.agentOnly(w, r, "cert.acme.csr") {
		return
	}
	var in struct {
		CSR string `json:"csr"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	o, err := s.certs.SubmitACMECSR(r.Context(), s.ev(r, "", "", ""), chi.URLParam(r, "cert"), principal(r).ID, in.CSR)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 202, map[string]any{"order": o})
}
