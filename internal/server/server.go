// Package server is CECI's HTTP API and web UI host.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"runtime/debug"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"ceci/internal/attest"
	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/backup"
	"ceci/internal/certs"
	"ceci/internal/config"
	"ceci/internal/crypto"
	"ceci/internal/fleet"
	"ceci/internal/license"
	"ceci/internal/pki"
	"ceci/internal/store"
	"ceci/internal/tokens"
	"ceci/internal/webui"
)

const sessionCookie = "ceci_session"

type Server struct {
	cfg     *config.Config
	st      *store.Store
	kr      *crypto.Keyring
	auth    *auth.Service
	audit   *audit.Logger
	certs   *certs.Manager
	backups *backup.Manager
	license *license.Controller
	keys    *tokens.Keys
	release *attest.Keys
	hosts   *fleet.Hosts
	log     *slog.Logger
	trusted []netip.Prefix
	version string
	started time.Time

	metrics        *metrics
	bus            *bus
	refs           *refIndex // KV keys → configs that interpolate them
	oidc           oidcClient
	oidcHTTPClient *http.Client // tests: reach a fake provider
	passkeys       passkeyFlows
	features       featureSet
}

type Deps struct {
	Config  *config.Config
	Store   *store.Store
	Keyring *crypto.Keyring
	Audit   *audit.Logger
	Certs   *certs.Manager
	Backups *backup.Manager     // nil: no backup routes or schedule
	License *license.Controller // nil: always UNLICENSED, no license changes
	Log     *slog.Logger
	Version string
}

func New(d Deps) (*Server, error) {
	s := &Server{cfg: d.Config, st: d.Store, kr: d.Keyring, audit: d.Audit, certs: d.Certs, backups: d.Backups, license: d.License, log: d.Log, version: d.Version,
		started: time.Now(), auth: auth.NewService(d.Store, d.Config.Auth.SessionTTL.D()), oidc: oidcClient{flows: map[string]oidcFlow{}}, passkeys: passkeyFlows{m: map[string]passkeyFlow{}}, metrics: newMetrics(), bus: newBus()}
	if d.Certs != nil {
		d.Certs.SetTrustSink(s)
		d.Certs.SetCapabilityResolver(s.serviceCapabilities)
	}
	if d.License != nil {
		d.License.SetTrustSink(s)
	}
	s.keys = tokens.NewKeys(d.Store, d.Keyring, d.Audit, d.Config.Auth.JWT.RotateEvery.D())
	s.keys.SetTrustSink(s)
	s.hosts = fleet.New(d.Store, d.Audit, d.Log)
	if d.Certs != nil {
		s.hosts.UseCerts(d.Certs, s.licenseStatus)
	}
	s.release = attest.New(d.Store, d.Keyring, d.Audit)
	s.release.SetTrustSink(s)
	s.release.UseEd25519Only(s.cfg.PKI.ReleaseKeys == "ed25519")
	if err := s.loadFeatures(context.Background()); err != nil {
		return nil, err
	}
	s.refs = newRefIndex()
	if err := s.buildRefIndex(context.Background()); err != nil {
		return nil, fmt.Errorf("index config references: %w", err)
	}
	s.bus.derive = s.derive
	if d.Certs != nil {
		d.Certs.SetReleaseKeys(s.release)
	}
	for _, c := range d.Config.TrustedProxies {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("trusted_proxies: %w", err)
		}
		s.trusted = append(s.trusted, p)
	}
	return s, nil
}

// Run starts background workers (KV sweeper, session cleanup) until ctx ends.
func (s *Server) Run(ctx context.Context) {
	go s.runSweeper(ctx)
	if s.certs != nil {
		go s.certs.Run(ctx)
	}
	if s.backups != nil {
		go s.backups.Run(ctx)
	}
	if s.license != nil {
		go s.license.Run(ctx)
	}
	go s.hosts.Run(ctx)
	s.tickJWTKeys(ctx)
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.auth.CleanupSessions(ctx)
			s.pruneTrustEvents(ctx)
			s.tickJWTKeys(ctx)
		}
	}
}

// tickJWTKeys moves the JWT signing keys along their schedule.
func (s *Server) tickJWTKeys(ctx context.Context) {
	if err := s.keys.Tick(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("JWT key rotation failed", "err", err)
	}
}

// projectRoutes are the environment, config and KV routes of one project.
func (s *Server) projectRoutes(r chi.Router) {
	r.Get("/hosts", s.handleListHosts)
	r.Get("/hosts/{id}", s.handleGetHost)
	r.Get("/envs", s.handleListEnvs)
	r.Post("/envs", s.handleCreateEnv)
	r.Patch("/envs/{env}", s.handleUpdateEnv)
	r.Delete("/envs/{env}", s.handleDeleteEnv)

	r.Get("/configs", s.handleListAllConfigs)
	r.Get("/compare", s.handleCompare)
	r.Get("/collections", s.handleListAllCollections)
	r.Get("/events", s.handleEvents)
	r.Get("/changes", s.handleListChanges)
	r.Get("/changes/{id}", s.handleGetChange)
	r.Post("/changes/{id}/approve", s.handleApproveChange)
	r.Post("/changes/{id}/reject", s.handleRejectChange)
	// An environment's data: guarded by its network policy.
	r.Group(func(r chi.Router) {
		r.Use(s.netGuard)
		s.envDataRoutes(r)
	})
	// The same without an environment in the path: it comes from the
	// caller's address (auto_map_cidrs), then the same guard applies.
	r.Group(func(r chi.Router) {
		r.Use(s.autoEnv, s.netGuard)
		r.Get("/env", s.handleAutoEnv)
		r.Get("/config/{name}", s.handleGetConfig)
		r.Get("/kv/{coll}", s.handleKVList)
		r.Get("/kv/{coll}/{key}", s.handleKVGet)
		r.Put("/kv/{coll}/{key}", s.handleKVPut)
		r.Patch("/kv/{coll}/{key}", s.handleKVPatch)
		r.Delete("/kv/{coll}/{key}", s.handleKVDelete)
		r.Post("/kv/{coll}/{key}/incr", s.handleKVIncr)
	})
}

func (s *Server) envDataRoutes(r chi.Router) {
	r.Get("/envs/{env}/configs", s.handleListConfigs)
	r.Get("/envs/{env}/configs/{name}", s.handleGetConfig)
	r.Put("/envs/{env}/configs/{name}", s.handlePutConfig)
	r.Delete("/envs/{env}/configs/{name}", s.handleDeleteConfig)
	r.Get("/envs/{env}/configs/{name}/versions", s.handleConfigVersions)
	r.Post("/envs/{env}/configs/{name}/rollback", s.handleConfigRollback)
	r.Get("/envs/{env}/configs/{name}/reveal", s.handleConfigReveal)

	r.Get("/envs/{env}/collections", s.handleListCollections)
	r.Post("/envs/{env}/collections", s.handleCreateCollection)
	r.Get("/envs/{env}/collections/{coll}", s.handleGetCollection)
	r.Patch("/envs/{env}/collections/{coll}", s.handleUpdateCollection)
	r.Delete("/envs/{env}/collections/{coll}", s.handleDeleteCollection)
	r.Post("/envs/{env}/collections/{coll}/rls/test", s.handleRLSTest)

	r.Get("/envs/{env}/kv/{coll}", s.handleKVList)
	r.Post("/envs/{env}/kv/{coll}/_batch", s.handleKVBatch)
	r.Get("/envs/{env}/kv/{coll}/{key}", s.handleKVGet)
	r.Put("/envs/{env}/kv/{coll}/{key}", s.handleKVPut)
	r.Patch("/envs/{env}/kv/{coll}/{key}", s.handleKVPatch)
	r.Delete("/envs/{env}/kv/{coll}/{key}", s.handleKVDelete)
	r.Post("/envs/{env}/kv/{coll}/{key}/incr", s.handleKVIncr)
}

func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	r.Use(s.recoverer, s.requestInfo, s.securityHeaders, s.accessLog, s.authenticate)

	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	r.Get("/readyz", s.handleReady)
	r.Get("/metrics", s.handleMetrics)
	r.Get("/pki/ca.pem", s.handlePKIFile("ca"))
	r.Get("/pki/chain.pem", s.handlePKIFile("chain"))
	r.Get("/pki/crl.pem", s.handlePKIFile("crl"))
	r.Get("/pki/crl/{file}", s.handleIssuerCRL)
	r.Get("/pki/codesign-ca.pem", s.handleCodesignFile("ca"))
	r.Get("/pki/codesign-crl.pem", s.handleCodesignFile("crl"))
	r.Get("/pki/release-keys.json", s.handleReleaseKeysFile)
	r.Get("/.well-known/jwks.json", s.handleJWKS)
	r.Get("/.well-known/acme-challenge/{token}", s.handleACMEChallenge)

	r.Route("/v1", func(r chi.Router) {
		r.Post("/auth/login", s.handleLogin)
		r.Get("/auth/methods", s.handleAuthMethods)
		r.Get("/auth/oidc/start", s.handleOIDCStart)
		r.Get("/auth/oidc/callback", s.handleOIDCCallback)
		r.With(s.ifFeature("passkeys")).Post("/auth/passkey/login/start", s.handlePasskeyLoginStart)
		r.With(s.ifFeature("passkeys")).Post("/auth/passkey/login/finish", s.handlePasskeyLoginFinish)
		r.Post("/enroll", s.handleEnroll)
		r.Get("/download/{token}", s.handleDownload)
		r.Group(func(r chi.Router) {
			r.Use(s.requireAuth)
			r.Post("/auth/logout", s.handleLogout)
			r.Get("/auth/me", s.handleMe)
			r.Get("/auth/totp", s.handleTOTPStatus)
			r.Post("/auth/totp/setup", s.handleTOTPSetup)
			r.Post("/auth/totp/enable", s.handleTOTPEnable)
			r.Post("/auth/totp/disable", s.handleTOTPDisable)
			r.Post("/auth/totp/recovery-codes", s.handleTOTPRecovery)
			r.Get("/auth/passkeys", s.handleListPasskeys)
			r.With(s.ifFeature("passkeys")).Post("/auth/passkeys/start", s.handlePasskeyAddStart)
			r.With(s.ifFeature("passkeys")).Post("/auth/passkeys/finish", s.handlePasskeyAddFinish)
			r.Patch("/auth/passkeys/{id}", s.handleRenamePasskey)
			r.Delete("/auth/passkeys/{id}", s.handleDeletePasskey)
			r.Post("/auth/password", s.handleChangePassword)
			r.Get("/info", s.handleInfo)
			r.Get("/trust/events", s.handleTrustEvents)
			r.Post("/agent/heartbeat", s.handleHeartbeat)
			r.Get("/agent/acme/{cert}", s.handleAgentACMECert)
			r.Post("/agent/acme/{cert}", s.handleAgentACMECSR)
			r.Post("/auth/token", s.handleMintToken)
			r.Get("/auth/jwt-keys", s.handleListJWTKeys)
			r.Post("/auth/jwt-keys/rotate", s.handleRotateJWTKeys)
			r.Get("/audiences", s.handleListAudiences)
			r.Post("/audiences", s.handleSaveAudience)
			r.Patch("/audiences/{name}", s.handleSaveAudience)
			r.Delete("/audiences/{name}", s.handleDeleteAudience)
			r.Get("/stats", s.handleStats)

			r.Get("/projects", s.handleListProjects)
			r.Post("/projects", s.handleCreateProject)
			r.Route("/projects/{project}", func(r chi.Router) {
				r.Use(s.withProject(false))
				r.Get("/", s.handleGetProject)
				r.Patch("/", s.handleUpdateProject)
				r.Delete("/", s.handleDeleteProject)
				s.projectRoutes(r)
				s.signingRoutes(r) // explicit projects only: no legacy alias
				s.fleetRoutes(r)
			})
			// Legacy paths without a project refer to the "default" project.
			r.Group(func(r chi.Router) {
				r.Use(s.withProject(true))
				s.projectRoutes(r)
			})

			r.Get("/audit", s.handleAuditList)
			r.Get("/audit/verify", s.handleAuditVerify)
			r.Post("/audit/prune", s.handleAuditPrune)
			r.Get("/settings/audit", s.handleGetAuditSettings)
			r.Put("/settings/audit", s.handlePutAuditSettings)

			r.Get("/principals", s.handleListPrincipals)
			r.Post("/principals", s.handleCreatePrincipal)
			r.Patch("/principals/{id}", s.handleUpdatePrincipal)
			r.Delete("/principals/{id}", s.handleDeletePrincipal)
			s.roleRoutes(r)
			r.Get("/tokens", s.handleListTokens)
			r.Post("/tokens", s.handleCreateToken)
			r.Delete("/tokens/{id}", s.handleDeleteToken)

			r.Get("/pki", s.handlePKIInfo)
			r.Post("/pki/rotate-intermediate", s.handleRotateIntermediate)
			r.Post("/pki/rotate-codesign", s.handleRotateCodesign)
			r.Get("/pki/release-keys", s.handleListReleaseKeys)
			r.Post("/pki/release-keys/rotate", s.handleReleaseKeyChange(false))
			r.Post("/pki/release-keys/{kid}/withdraw", s.handleReleaseKeyChange(true))
			r.Post("/pki/renew", s.handleRenewCSR)
			r.Get("/cert-profiles", s.handleListCertProfiles)
			r.Post("/cert-profiles", s.handleCreateCertProfile)
			r.Put("/cert-profiles/{name}", s.handleUpdateCertProfile)
			r.Delete("/cert-profiles/{name}", s.handleDeleteCertProfile)
			s.acmeRoutes(r)
			r.Get("/certs", s.handleListCerts)
			r.Post("/certs/issue", s.handleIssueCert)
			r.Post("/certs/import", s.handleImportCert)
			r.Get("/certs/{cert}", s.handleGetCert)
			r.Patch("/certs/{cert}", s.handleUpdateCert)
			r.Delete("/certs/{cert}", s.handleDeleteCert)
			r.Put("/certs/{cert}/import", s.handleReplaceCert)
			r.Post("/certs/{cert}/renew", s.handleRenewCert)
			r.Post("/certs/{cert}/revoke", s.handleRevokeCert)
			r.Get("/certs/{cert}/pem", s.handleCertPEM)
			r.Get("/certs/{cert}/bundle", s.handleCertBundle)
			r.Post("/certs/{cert}/download-link", s.handleDownloadLink)
			r.Get("/certs/{cert}/bindings", s.handleListBindings)
			r.Post("/certs/{cert}/bindings", s.handleSaveBinding)
			r.Put("/certs/{cert}/bindings/{id}", s.handleSaveBinding)
			r.Delete("/certs/{cert}/bindings/{id}", s.handleDeleteBinding)
			r.Post("/certs/{cert}/bindings/{id}/apply", s.handleApplyBinding)
			r.Get("/enroll-tokens", s.handleListEnrollTokens)
			r.Post("/enroll-tokens", s.handleCreateEnrollToken)
			r.Delete("/enroll-tokens/{id}", s.handleDeleteEnrollToken)
			r.Get("/backups", s.handleListBackups)
			r.Post("/backups", s.handleRunBackup)
			r.Post("/backups/password", s.handleNewBackupPassword)
			r.Put("/backups/password", s.handleSetBackupPassword)
			r.Delete("/backups/password", s.handleClearBackupPassword)
			r.With(s.ifFeature("backup_downloads")).Post("/backups/{name}/download", s.handleDownloadBackup)
			r.Get("/features", s.handleListFeatures)
			r.Put("/features/{name}", s.handleSetFeature)
			r.Get("/license", s.handleGetLicense)
			r.Put("/license", s.handlePutLicense)
			r.Delete("/license", s.handleDeleteLicense)
			r.Get("/license/history", s.handleLicenseHistory)
			r.Get("/settings/notify", s.handleGetNotify)
			r.Put("/settings/notify", s.handlePutNotify)
			r.Post("/settings/notify/test", s.handleTestNotify)
		})
		r.NotFound(func(w http.ResponseWriter, r *http.Request) { problem(w, 404, "no such API endpoint") })
		r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) { problem(w, 405, "method not allowed") })
	})

	ui := webui.Handler()
	r.NotFound(ui.ServeHTTP)
	return r
}

// ---- request context ----

type ctxKey struct{}

type reqInfo struct {
	ID        string
	IP        string
	UA        string
	Secure    bool
	Principal *auth.Principal
	CertErr   string
}

func info(r *http.Request) *reqInfo {
	if ri, ok := r.Context().Value(ctxKey{}).(*reqInfo); ok {
		return ri
	}
	return &reqInfo{}
}

func principal(r *http.Request) *auth.Principal { return info(r).Principal }

var reqIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func (s *Server) requestInfo(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ri := &reqInfo{ID: r.Header.Get("X-Request-ID"), UA: r.UserAgent(), Secure: r.TLS != nil}
		if !reqIDRe.MatchString(ri.ID) {
			ri.ID = crypto.RandomToken(12)
		}
		ri.IP = s.clientIP(r, &ri.Secure)
		w.Header().Set("X-Request-ID", ri.ID)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, ri)))
	})
}

// clientIP returns the socket peer address, or X-Forwarded-For / X-Real-IP
// when the peer is a trusted proxy.
func (s *Server) clientIP(r *http.Request, secure *bool) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if !s.isTrusted(peer) {
		return peer.String()
	}
	if r.Header.Get("X-Forwarded-Proto") == "https" {
		*secure = true
	}
	// Some proxies add a line of their own below the one the client sent: all
	// lines are one list, and the last entries are the ones a proxy wrote.
	if xff := strings.Join(r.Header.Values("X-Forwarded-For"), ","); xff != "" {
		// Walk right to left, skipping trusted proxies.
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
			if err != nil {
				break
			}
			a = a.Unmap()
			if !s.isTrusted(a) || i == 0 {
				return a.String()
			}
		}
	}
	if xr := r.Header.Get("X-Real-IP"); xr != "" {
		if a, err := netip.ParseAddr(strings.TrimSpace(xr)); err == nil {
			return a.Unmap().String()
		}
	}
	return peer.String()
}

func (s *Server) isTrusted(a netip.Addr) bool {
	for _, p := range s.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
			"img-src 'self' data:; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if info(r).Secure {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	n      int
}

func (w *statusWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }
func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	n, err := w.ResponseWriter.Write(b)
	w.n += n
	return n, err
}

// Unwrap lets http.ResponseController reach the connection (SSE deadlines).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if sw.status == 0 {
			sw.status = 200
		}
		if r.URL.Path != "/metrics" {
			s.metrics.observe(routeOf(r), r.Method, sw.status, time.Since(start))
		}
		if !strings.HasPrefix(r.URL.Path, "/v1/") && sw.status < 400 {
			return // don't log static UI assets
		}
		ri := info(r)
		actor := ""
		if ri.Principal != nil {
			actor = ri.Principal.Name
		}
		s.log.Info("http", "method", r.Method, "path", r.URL.Path, "status", sw.status, "bytes", sw.n,
			"dur_ms", time.Since(start).Milliseconds(), "ip", ri.IP, "actor", actor, "request_id", ri.ID)
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.log.Error("panic", "err", v, "stack", string(debug.Stack()))
				problem(w, 500, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ri := info(r)
		if h := r.Header.Get("Authorization"); h != "" {
			tok, ok := strings.CutPrefix(h, "Bearer ")
			if !ok {
				problem(w, 401, "unsupported Authorization scheme (use Bearer)")
				return
			}
			p, err := s.auth.TokenPrincipal(r.Context(), strings.TrimSpace(tok))
			if err != nil {
				s.audit.Log(r.Context(), audit.Event{Action: "auth.token", Outcome: audit.OutcomeDeny, Reason: "invalid or expired token",
					RequestID: ri.ID, IP: ri.IP, UserAgent: ri.UA, AuthMethod: "token"})
				problem(w, 401, "invalid or expired token")
				return
			}
			ri.Principal = p
		} else if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
			p, err := s.auth.SessionPrincipal(r.Context(), c.Value)
			if err == nil {
				if isMutating(r.Method) && r.Header.Get("X-CSRF-Token") != p.CSRF {
					problem(w, 403, "missing or invalid CSRF token")
					return
				}
				ri.Principal = p
			}
		}
		if ri.Principal == nil && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 && s.certs != nil {
			// The handshake already verified the chain and the deny-list.
			leaf := r.TLS.PeerCertificates[0]
			pid, err := s.certs.ClientPrincipal(r.Context(), leaf)
			if err == nil {
				if p, err := s.auth.PrincipalByID(r.Context(), pid); err == nil {
					p.Method, p.CertSerial = "mtls", pki.SerialHex(leaf.SerialNumber)
					ri.Principal = p
				}
			}
			if ri.Principal == nil {
				ri.CertErr = "client certificate is not linked to an enabled CECI service"
			}
		}
		next.ServeHTTP(w, r)
	})
}

func isMutating(m string) bool {
	return m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if principal(r) == nil {
			if ri := info(r); ri.CertErr != "" && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				leaf := r.TLS.PeerCertificates[0]
				s.audit.Log(r.Context(), audit.Event{Action: "auth.mtls", Outcome: audit.OutcomeDeny, Reason: ri.CertErr,
					RequestID: ri.ID, IP: ri.IP, UserAgent: ri.UA, AuthMethod: "mtls",
					Detail: map[string]any{"serial": pki.SerialHex(leaf.SerialNumber), "subject": leaf.Subject.String()}})
				problem(w, 401, ri.CertErr)
				return
			}
			problem(w, 401, "authentication required")
			return
		}
		if p := principal(r); p.SetupOnly && !setupOnlyAllowed(r.URL.Path) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(403)
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": "Forbidden", "status": 403,
				"detail": "set up two-factor sign-in first (it is required on this CECI)", "totp_setup_required": true})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- helpers ----

// ev returns an audit event pre-filled with the request's actor and metadata.
func (s *Server) ev(r *http.Request, action, resource, env string) audit.Event {
	ri := info(r)
	if env != "" {
		if pc, ok := r.Context().Value(projectKey{}).(projectCtx); ok {
			env = pc.name + "/" + env
		}
	}
	e := audit.Event{RequestID: ri.ID, IP: ri.IP, UserAgent: ri.UA, Action: action, Resource: resource, Env: env}
	if a := approvalFrom(r); a != nil { // an approved change being applied
		e.Detail = map[string]any{"approved_by": a.ByName, "change_request": a.ID}
	}
	if p := ri.Principal; p != nil {
		e.ActorID, e.ActorName, e.ActorKind, e.AuthMethod = p.ID, p.Name, p.Kind, p.Method
		if p.TokenID != "" {
			e.Detail = map[string]any{"token_id": p.TokenID}
		}
		if p.CertSerial != "" {
			e.Detail = map[string]any{"cert_serial": p.CertSerial}
		}
	}
	return e
}

// authorize checks perm on resource; on failure it logs a denial and writes 403.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, perm auth.Perm, resource, env string) bool {
	if principal(r).Can(perm, resource) {
		return true
	}
	s.metrics.deny("permission")
	e := s.ev(r, "authz."+string(perm), resource, env)
	e.Outcome, e.Reason = audit.OutcomeDeny, "missing permission "+string(perm)
	s.audit.Log(r.Context(), e)
	problem(w, 403, fmt.Sprintf("you do not have %q permission on %s", perm, resource))
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// problem writes an RFC 9457 problem+json response.
func problem(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": http.StatusText(status),
		"status": status, "detail": detail})
}

// httpError maps known errors to statuses.
type httpError struct {
	status    int
	msg       string
	deniedKey string // set when a KV row access was refused, for the audit log
	deniedWhy string
}

func (e *httpError) Error() string { return e.msg }

func errStatus(status int, format string, a ...any) error {
	return &httpError{status: status, msg: fmt.Sprintf(format, a...)}
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var he *httpError
	var se interface{ HTTPStatus() int }
	switch {
	case errors.As(err, &he):
		problem(w, he.status, he.msg)
	case errors.As(err, &se):
		problem(w, se.HTTPStatus(), err.Error())
	case errors.Is(err, store.ErrNotFound):
		problem(w, 404, "not found")
	default:
		s.log.Error("request failed", "err", err, "path", r.URL.Path, "request_id", info(r).ID)
		problem(w, 500, "internal error (request id "+info(r).ID+")")
	}
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errStatus(400, "invalid JSON body: %v", err)
	}
	return nil
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: value, Path: "/", HttpOnly: true,
		Secure: info(r).Secure, SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if err := s.st.R.PingContext(r.Context()); err != nil {
		problem(w, 503, "database unavailable")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ready"})
}
