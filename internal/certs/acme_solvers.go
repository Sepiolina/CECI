package certs

// ACME challenge solvers (RFC-007 phase 2). A solver says how to prove
// control of a name: http-01 (CECI answers itself), dns-01 through an
// operator's hook command, or dns-01 through an RFC 2136 dynamic update
// signed with TSIG. Its secrets (TSIG key, hook environment) are
// envelope-encrypted apart from the rest of its settings.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"ceci/internal/audit"
	"ceci/internal/dnsupd"
	"ceci/internal/store"
)

const (
	SolverHTTP01  = "http-01"
	SolverHook    = "dns-01-hook"
	SolverRFC2136 = "dns-01-rfc2136"

	defaultPropagation = 3 * time.Minute
	maxPropagation     = 30 * time.Minute
	hookTimeout        = 2 * time.Minute
	hookOutputMax      = 4096
)

// ACMESolverInput creates or replaces a solver. Secret fields left empty on
// a replace keep their stored values.
type ACMESolverInput struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Domains []string `json:"domains"` // allowed name suffixes; [] = any

	// dns-01 (both kinds)
	Nameservers        []string `json:"nameservers"`         // host:port checked for the TXT record; [] = the zone's authoritative servers
	PropagationTimeout string   `json:"propagation_timeout"` // default 3m, at most 30m

	// dns-01-hook
	Command string            `json:"command"` // absolute path
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"` // secret: e.g. a DNS API token

	// dns-01-rfc2136
	Server        string `json:"server"` // host:port of the primary, port 53 by default
	Zone          string `json:"zone"`
	TSIGName      string `json:"tsig_name"`
	TSIGAlgorithm string `json:"tsig_algorithm"` // hmac-sha256 (default) or hmac-sha512
	TSIGSecret    string `json:"tsig_secret"`    // secret, base64 as in BIND key files
	TTL           int    `json:"ttl"`            // of the TXT record, default 60
}

// solverConfig is the stored, non-secret part.
type solverConfig struct {
	Nameservers        []string `json:"nameservers,omitempty"`
	PropagationTimeout string   `json:"propagation_timeout,omitempty"`
	Command            string   `json:"command,omitempty"`
	Args               []string `json:"args,omitempty"`
	Server             string   `json:"server,omitempty"`
	Zone               string   `json:"zone,omitempty"`
	TSIGName           string   `json:"tsig_name,omitempty"`
	TSIGAlgorithm      string   `json:"tsig_algorithm,omitempty"`
	TTL                int      `json:"ttl,omitempty"`
}

type solverSecret struct {
	Env        map[string]string `json:"env,omitempty"`
	TSIGSecret string            `json:"tsig_secret,omitempty"`
}

// ACMESolver is the API view: settings, never secret values.
type ACMESolver struct {
	ID      int64    `json:"id"`
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Domains []string `json:"domains"`
	solverConfig
	EnvKeys    []string `json:"env_keys,omitempty"` // names only
	HasTSIG    bool     `json:"has_tsig_secret,omitempty"`
	CreatedBy  string   `json:"created_by"`
	CreatedAt  int64    `json:"created_at"`
	UpdatedAt  int64    `json:"updated_at"`
	Certs      int      `json:"certs"`
	secret     solverSecret
	secretEnc  []byte
	secretDek  []byte
	unsealedOK bool
}

func solverAAD(name string) []byte { return []byte("acmesolver/" + name) }

var envKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

const solverCols = `s.id, s.name, s.kind, s.domains, s.config, s.secret_enc, s.secret_dek, s.created_by, s.created_at, s.updated_at,
	(SELECT COUNT(*) FROM certificates c WHERE c.source = 'acme' AND json_extract(c.params, '$.acme_solver') = s.name)`

func (m *Manager) scanSolver(sc interface{ Scan(...any) error }) (*ACMESolver, error) {
	var s ACMESolver
	var domains, cfg string
	if err := sc.Scan(&s.ID, &s.Name, &s.Kind, &domains, &cfg, &s.secretEnc, &s.secretDek, &s.CreatedBy, &s.CreatedAt,
		&s.UpdatedAt, &s.Certs); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(domains), &s.Domains)
	_ = json.Unmarshal([]byte(cfg), &s.solverConfig)
	if s.Domains == nil {
		s.Domains = []string{}
	}
	if len(s.secretEnc) > 0 {
		if p, err := m.kr.Open(s.secretEnc, s.secretDek, solverAAD(s.Name)); err == nil {
			_ = json.Unmarshal(p, &s.secret)
			clear(p)
			s.unsealedOK = true
		}
	}
	for k := range s.secret.Env {
		s.EnvKeys = append(s.EnvKeys, k)
	}
	sort.Strings(s.EnvKeys)
	s.HasTSIG = s.secret.TSIGSecret != ""
	return &s, nil
}

// ACMESolvers lists the solvers.
func (m *Manager) ACMESolvers(ctx context.Context) ([]*ACMESolver, error) {
	rows, err := m.st.R.QueryContext(ctx, "SELECT "+solverCols+" FROM acme_solvers s ORDER BY s.name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ACMESolver{}
	for rows.Next() {
		s, err := m.scanSolver(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (m *Manager) acmeSolver(ctx context.Context, q store.Querier, name string) (*ACMESolver, error) {
	s, err := m.scanSolver(q.QueryRowContext(ctx, "SELECT "+solverCols+" FROM acme_solvers s WHERE s.name = ?", name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errf(404, "no ACME solver named %q", name)
	}
	return s, err
}

func cleanSuffixes(in []string) ([]string, error) {
	out := []string{}
	for _, d := range in {
		d = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), "."), "*.")
		if d == "" {
			continue
		}
		if net.ParseIP(d) != nil || strings.ContainsAny(d, " /*") || !strings.Contains(d, ".") {
			return nil, errf(400, "domain %q must be a DNS suffix such as example.com", d)
		}
		out = append(out, d)
	}
	return out, nil
}

// checkHookCommand: absolute, an existing regular file, and on Unix not
// writable by group or others (anyone who can edit it runs code as CECI).
func checkHookCommand(path string) error {
	if !filepath.IsAbs(path) {
		return errf(400, "command must be an absolute path")
	}
	st, err := os.Stat(path)
	if err != nil {
		return errf(400, "command %s: %v", path, err)
	}
	if !st.Mode().IsRegular() {
		return errf(400, "command %s is not a file", path)
	}
	if runtime.GOOS != "windows" {
		if st.Mode().Perm()&0o022 != 0 {
			return errf(400, "command %s can be changed by other users (%v): chmod go-w it", path, st.Mode().Perm())
		}
		if st.Mode().Perm()&0o111 == 0 {
			return errf(400, "command %s is not executable", path)
		}
	}
	return nil
}

func (m *Manager) checkSolver(in *ACMESolverInput, old *ACMESolver) (solverConfig, solverSecret, error) {
	var cfg solverConfig
	var sec solverSecret
	if old != nil && old.Kind == in.Kind {
		sec = old.secret
	}
	if in.PropagationTimeout != "" {
		d, err := time.ParseDuration(in.PropagationTimeout)
		if err != nil || d < 10*time.Second || d > maxPropagation {
			return cfg, sec, errf(400, "propagation_timeout must be between 10s and 30m")
		}
		cfg.PropagationTimeout = d.String()
	}
	for _, ns := range in.Nameservers {
		ns = strings.TrimSpace(ns)
		if ns == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(ns); err != nil {
			ns = net.JoinHostPort(ns, "53")
		}
		cfg.Nameservers = append(cfg.Nameservers, ns)
	}
	switch in.Kind {
	case SolverHTTP01:
		if in.Command != "" || in.Server != "" {
			return cfg, sec, errf(400, "an http-01 solver takes no command or server")
		}
		cfg.Nameservers, cfg.PropagationTimeout = nil, ""
	case SolverHook:
		if !m.cfg.Inject.AllowHooks {
			return cfg, sec, errf(400, "hook commands are disabled (inject.allow_hooks: false)")
		}
		if err := checkHookCommand(in.Command); err != nil {
			return cfg, sec, err
		}
		cfg.Command, cfg.Args = in.Command, in.Args
		if in.Env != nil {
			env := map[string]string{}
			for k, v := range in.Env {
				if !envKeyRe.MatchString(k) || strings.HasPrefix(strings.ToUpper(k), "CECI_ACME_") {
					return cfg, sec, errf(400, "env name %q is not allowed", k)
				}
				if v == "" && sec.Env != nil {
					v = sec.Env[k] // keep the stored value
				}
				env[k] = v
			}
			sec.Env = env
		}
	case SolverRFC2136:
		if in.Zone == "" || in.Server == "" {
			return cfg, sec, errf(400, "an RFC 2136 solver needs server and zone")
		}
		server := strings.TrimSpace(in.Server)
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(server, "53")
		}
		cfg.Server, cfg.Zone = server, dnsupd.Fqdn(in.Zone)
		cfg.TSIGName, cfg.TSIGAlgorithm = dnsupd.Fqdn(in.TSIGName), strings.ToLower(in.TSIGAlgorithm)
		if in.TSIGName == "" {
			return cfg, sec, errf(400, "tsig_name is required: CECI only sends signed updates")
		}
		if in.TSIGSecret != "" {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.TSIGSecret))
			if err != nil || len(b) < 16 {
				return cfg, sec, errf(400, "tsig_secret must be base64 (as in a BIND key file), at least 16 bytes")
			}
			sec.TSIGSecret = strings.TrimSpace(in.TSIGSecret)
		}
		if sec.TSIGSecret == "" {
			return cfg, sec, errf(400, "tsig_secret is required")
		}
		k := &dnsupd.Key{Name: cfg.TSIGName, Algorithm: cfg.TSIGAlgorithm}
		if _, err := dnsupd.UpdateMessage(0, cfg.Zone, nil); err != nil {
			return cfg, sec, errf(400, "zone: %v", err)
		}
		if _, _, err := dnsupd.Sign(make([]byte, 12), k, nil, time.Now()); err != nil {
			return cfg, sec, errf(400, "%v", err)
		}
		cfg.TTL = in.TTL
		if cfg.TTL <= 0 {
			cfg.TTL = 60
		}
	default:
		return cfg, sec, errf(400, "kind must be http-01, dns-01-hook or dns-01-rfc2136")
	}
	return cfg, sec, nil
}

// SaveACMESolver creates (old == "") or replaces a solver.
func (m *Manager) SaveACMESolver(ctx context.Context, ev audit.Event, oldName string, in ACMESolverInput) (*ACMESolver, error) {
	in.Name = strings.TrimSpace(in.Name)
	if oldName != "" && in.Name == "" {
		in.Name = oldName
	}
	if !ValidName(in.Name) || (oldName != "" && in.Name != oldName) {
		return nil, errf(400, "invalid name (letters, digits, . _ -; up to 64; a solver cannot be renamed)")
	}
	var old *ACMESolver
	if oldName != "" {
		var err error
		if old, err = m.acmeSolver(ctx, m.st.R, oldName); err != nil {
			return nil, err
		}
		if len(old.secretEnc) > 0 && !old.unsealedOK {
			return nil, errf(500, "the stored solver secrets cannot be decrypted")
		}
	}
	domains, err := cleanSuffixes(in.Domains)
	if err != nil {
		return nil, err
	}
	cfg, sec, err := m.checkSolver(&in, old)
	if err != nil {
		return nil, err
	}
	dj, _ := json.Marshal(domains)
	cj, _ := json.Marshal(cfg)
	var enc, dek []byte
	if sec.TSIGSecret != "" || len(sec.Env) > 0 {
		sj, _ := json.Marshal(sec)
		enc, dek, err = m.kr.Seal(sj, solverAAD(in.Name))
		clear(sj)
		if err != nil {
			return nil, err
		}
	}
	now := store.Now()
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		action := "acme.solver.create"
		if old == nil {
			if _, err := tx.ExecContext(ctx, `INSERT INTO acme_solvers(name, kind, domains, config, secret_enc, secret_dek, created_by,
				created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?)`, in.Name, in.Kind, string(dj), string(cj), enc, dek, ev.ActorName, now, now); err != nil {
				if strings.Contains(err.Error(), "UNIQUE") {
					return errf(409, "an ACME solver named %q already exists", in.Name)
				}
				return err
			}
		} else {
			action = "acme.solver.update"
			if _, err := tx.ExecContext(ctx, `UPDATE acme_solvers SET kind = ?, domains = ?, config = ?, secret_enc = ?, secret_dek = ?,
				updated_at = ? WHERE id = ?`, in.Kind, string(dj), string(cj), enc, dek, now, old.ID); err != nil {
				return err
			}
		}
		envKeys := []string{}
		for k := range sec.Env {
			envKeys = append(envKeys, k)
		}
		sort.Strings(envKeys)
		ev.Action, ev.Resource = action, "acme-solver/"+in.Name
		ev.Detail = merge(ev.Detail, map[string]any{"kind": in.Kind, "domains": domains, "command": cfg.Command,
			"server": cfg.Server, "zone": cfg.Zone, "tsig_name": cfg.TSIGName, "env_keys": envKeys})
		return m.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	return m.acmeSolver(ctx, m.st.R, in.Name)
}

// DeleteACMESolver removes a solver no certificate renews through.
func (m *Manager) DeleteACMESolver(ctx context.Context, ev audit.Event, name string) error {
	s, err := m.acmeSolver(ctx, m.st.R, name)
	if err != nil {
		return err
	}
	if s.Certs > 0 {
		return errf(409, "%d certificate(s) renew through %s: move them to another solver first", s.Certs, name)
	}
	return m.st.Tx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM acme_solvers WHERE id = ?", s.ID); err != nil {
			return err
		}
		ev.Action, ev.Resource = "acme.solver.delete", "acme-solver/"+name
		ev.Detail = merge(ev.Detail, map[string]any{"kind": s.Kind})
		return m.audit.LogTx(ctx, tx, ev)
	})
}

// covers reports whether a name (wildcards included) is under one of the
// solver's domains.
func (s *ACMESolver) covers(name string) bool {
	if len(s.Domains) == 0 {
		return true
	}
	name = strings.TrimPrefix(name, "*.")
	for _, d := range s.Domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

func (s *ACMESolver) challengeType() string {
	if s == nil || s.Kind == SolverHTTP01 {
		return "http-01"
	}
	return "dns-01"
}

func (s *ACMESolver) propagation() time.Duration {
	if d, err := time.ParseDuration(s.PropagationTimeout); err == nil && d > 0 {
		return d
	}
	return defaultPropagation
}

// ---- dns-01 ----

// presentDNS publishes value at fqdn; the returned function removes it.
func (m *Manager) presentDNS(ctx context.Context, s *ACMESolver, ev audit.Event, domain, fqdn, value string) (func(), error) {
	switch s.Kind {
	case SolverHook:
		if err := m.runHook(ctx, s, ev, "present", domain, fqdn, value); err != nil {
			return nil, err
		}
		return func() {
			cctx, cancel := context.WithTimeout(context.Background(), hookTimeout)
			defer cancel()
			if err := m.runHook(cctx, s, ev, "cleanup", domain, fqdn, value); err != nil {
				m.log.Warn("acme: dns cleanup hook", "solver", s.Name, "err", err)
			}
		}, nil
	case SolverRFC2136:
		k := &dnsupd.Key{Name: s.TSIGName, Algorithm: s.TSIGAlgorithm}
		var err error
		if k.Secret, err = base64.StdEncoding.DecodeString(s.secret.TSIGSecret); err != nil || !s.unsealedOK {
			return nil, errors.New("the solver's TSIG secret cannot be read")
		}
		if !strings.HasSuffix(fqdn, "."+strings.TrimSuffix(s.Zone, ".")+".") && fqdn != s.Zone {
			return nil, fmt.Errorf("%s is not inside the zone %s", fqdn, s.Zone)
		}
		if err := dnsupd.AddTXT(ctx, s.Server, s.Zone, k, fqdn, value, uint32(s.TTL)); err != nil {
			return nil, err
		}
		return func() {
			cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := dnsupd.DeleteTXT(cctx, s.Server, s.Zone, k, fqdn, value); err != nil {
				m.log.Warn("acme: dns cleanup", "solver", s.Name, "err", err)
			}
		}, nil
	}
	return nil, fmt.Errorf("solver %s cannot answer dns-01", s.Name)
}

// runHook runs the solver's command with the challenge in its environment.
func (m *Manager) runHook(ctx context.Context, s *ACMESolver, ev audit.Event, action, domain, fqdn, value string) error {
	if !m.cfg.Inject.AllowHooks {
		return errors.New("hook commands are disabled (inject.allow_hooks: false)")
	}
	if err := checkHookCommand(s.Command); err != nil {
		return err
	}
	hctx, cancel := context.WithTimeout(ctx, hookTimeout)
	defer cancel()
	cmd := exec.CommandContext(hctx, s.Command, s.Args...)
	env := []string{"CECI_ACME_ACTION=" + action, "CECI_ACME_DOMAIN=" + domain, "CECI_ACME_FQDN=" + fqdn,
		"CECI_ACME_VALUE=" + value, "CECI_ACME_SOLVER=" + s.Name}
	for _, k := range []string{"PATH", "SystemRoot", "TEMP", "TMP", "HOME"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for k, v := range s.secret.Env {
		env = append(env, k+"="+v)
	}
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	text := out.String()
	for _, v := range s.secret.Env {
		if len(v) >= 4 {
			text = strings.ReplaceAll(text, v, "***")
		}
	}
	if len(text) > hookOutputMax {
		text = text[:hookOutputMax]
	}
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		code = -1
	}
	hev := ev
	hev.Action, hev.Resource = "acme.hook.run", "acme-solver/"+s.Name
	hev.Detail = map[string]any{"hook_action": action, "domain": domain, "fqdn": fqdn, "exit_code": code, "output": text}
	if err != nil {
		hev.Outcome, hev.Reason = audit.OutcomeError, err.Error()
	}
	m.audit.Log(context.Background(), hev)
	if err != nil {
		if hctx.Err() != nil {
			return fmt.Errorf("hook %s %s timed out after %s", s.Command, action, hookTimeout)
		}
		return fmt.Errorf("hook %s %s failed (exit %d): %s", s.Command, action, code, strings.TrimSpace(text))
	}
	return nil
}

// txtLookup asks one server for the TXT values at name (tests replace it).
var txtLookup = func(ctx context.Context, server, name string) ([]string, error) {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", server) // every authoritative server speaks TCP
	}}
	return r.LookupTXT(ctx, name)
}

// authoritative finds the name servers of the zone that holds fqdn.
func authoritative(ctx context.Context, fqdn string) ([]string, error) {
	labels := strings.Split(strings.TrimSuffix(fqdn, "."), ".")
	for i := 0; i < len(labels)-1; i++ {
		zone := strings.Join(labels[i:], ".") + "."
		ns, err := net.DefaultResolver.LookupNS(ctx, zone)
		if err != nil || len(ns) == 0 {
			continue
		}
		var out []string
		for _, n := range ns {
			out = append(out, net.JoinHostPort(strings.TrimSuffix(n.Host, "."), "53"))
		}
		return out, nil
	}
	return nil, fmt.Errorf("no name servers found for %s", fqdn)
}

// waitTXT waits until every checked server returns value at fqdn.
func (m *Manager) waitTXT(ctx context.Context, s *ACMESolver, fqdn, value string) error {
	servers := s.Nameservers
	if len(servers) == 0 {
		var err error
		if servers, err = authoritative(ctx, fqdn); err != nil {
			if s.Kind != SolverRFC2136 {
				return err
			}
			servers = []string{s.Server} // an internal zone: its primary is the authority
		}
	}
	deadline := time.Now().Add(s.propagation())
	missing := servers
	for {
		var still []string
		for _, srv := range missing {
			qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			vals, _ := txtLookup(qctx, srv, fqdn)
			cancel()
			found := false
			for _, v := range vals {
				if v == value {
					found = true
				}
			}
			if !found {
				still = append(still, srv)
			}
		}
		if len(still) == 0 {
			return nil
		}
		missing = still
		if time.Now().After(deadline) {
			return fmt.Errorf("the TXT record %s did not appear on %s within %s", fqdn, strings.Join(missing, ", "), s.propagation())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(propagationPoll):
		}
	}
}

// propagationPoll is how often waitTXT asks again (tests shorten it).
var propagationPoll = 5 * time.Second
