package fleet

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/certs"
	"ceci/internal/config"
	ccrypto "ceci/internal/crypto"
	"ceci/internal/license"
	"ceci/internal/pki"
	"ceci/internal/store"
)

// Fleet bootstrap tokens (RFC-005 section 9.1): reusable, limited by uses,
// time and source networks, for one service in one project.

// TokenPrefix starts every fleet token: ceci_flt_<id>_<secret>.
const TokenPrefix = "ceci_flt_"

const (
	// MaxTokenTTL is the longest a fleet token may be valid.
	MaxTokenTTL = 90 * 24 * time.Hour
	// MaxUses is the most enrollments one token allows.
	MaxUses = 100000
	// MaxCIDRs is the most networks one token lists.
	MaxCIDRs = 64
)

var (
	tokenNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	tokenIDRe   = regexp.MustCompile(`^[a-z0-9]{8,32}$`)
)

// UseCerts connects the certificate manager (enrollment issues and bulk
// revoke revokes) and the license status (gates new hosts).
func (h *Hosts) UseCerts(m *certs.Manager, lic func() license.Status) {
	h.certs, h.license = m, lic
}

// Token is the public view of a fleet token. The secret is never stored.
type Token struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Project     string   `json:"project"`
	Service     string   `json:"service"`
	Env         string   `json:"env"`
	CertProfile string   `json:"cert_profile"`
	AllowCIDRs  []string `json:"allow_cidrs"`
	MaxUses     int64    `json:"max_uses"`
	Uses        int64    `json:"uses"`
	ExpiresAt   int64    `json:"expires_at"`
	RevokedAt   *int64   `json:"revoked_at"`
	CreatedBy   string   `json:"created_by"`
	CreatedAt   int64    `json:"created_at"`
	Status      string   `json:"status"` // active | used-up | expired | revoked
}

func (t *Token) status(now int64) string {
	switch {
	case t.RevokedAt != nil:
		return "revoked"
	case t.ExpiresAt <= now:
		return "expired"
	case t.Uses >= t.MaxUses:
		return "used-up"
	}
	return "active"
}

// TokenInput creates a fleet token (POST /v1/projects/{p}/fleet-tokens).
type TokenInput struct {
	Name        string   `json:"name"`
	Service     string   `json:"service"`
	Env         string   `json:"env"`
	CertProfile string   `json:"cert_profile"`
	AllowCIDRs  []string `json:"allow_cidrs"`
	MaxUses     int64    `json:"max_uses"`
	ExpiresIn   string   `json:"expires_in"`
}

// DefaultProfile is used when a token names none.
const DefaultProfile = "short-client-24h"

func projectID(ctx context.Context, q store.Querier, name string) (int64, error) {
	var id int64
	err := q.QueryRowContext(ctx, "SELECT id FROM projects WHERE name = ?", name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, errf(404, "no project named %q", name)
	}
	return id, err
}

// cleanCIDRs validates allow_cidrs: at least one, each a network or a
// single address, none covering every address.
func cleanCIDRs(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, errf(400, "allow_cidrs must list the networks hosts enroll from, e.g. [\"10.20.0.0/16\"]: a reusable token without one is refused")
	}
	if len(in) > MaxCIDRs {
		return nil, errf(400, "allow_cidrs lists at most %d networks", MaxCIDRs)
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			a, err2 := netip.ParseAddr(s)
			if err2 != nil {
				return nil, errf(400, "allow_cidrs: %q is not a network such as 10.20.0.0/16", s)
			}
			a = a.Unmap()
			pfx = netip.PrefixFrom(a, a.BitLen())
		}
		if pfx.Addr().Is4In6() {
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		pfx = pfx.Masked()
		if pfx.Bits() <= 0 {
			return nil, errf(400, "allow_cidrs: %s covers every address; list the networks hosts enroll from", pfx)
		}
		if !seen[pfx.String()] {
			seen[pfx.String()] = true
			out = append(out, pfx.String())
		}
	}
	return out, nil
}

// inCIDRs reports whether ip is in one of cidrs.
func inCIDRs(cidrs []string, ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// checkService enforces who fleet hosts may act as: an enabled service
// whose every binding sits inside the project (plus feature/* entitlements
// and viewer on trust), with at least one there, and never admin or owner.
// Otherwise a project admin could mint identities with wider rights.
func checkService(ctx context.Context, q store.Querier, pid int64, project string) error {
	var kind string
	var disabled bool
	if err := q.QueryRowContext(ctx, "SELECT kind, disabled FROM principals WHERE id = ?", pid).Scan(&kind, &disabled); err != nil {
		return errf(400, "the service does not exist")
	}
	if kind != "service" {
		return errf(400, "fleet hosts act as a service, not a user")
	}
	if disabled {
		return errf(403, "the service is disabled")
	}
	rows, err := q.QueryContext(ctx, "SELECT role, scope FROM role_bindings WHERE principal_id = ? ORDER BY id", pid)
	if err != nil {
		return err
	}
	var bindings []auth.Binding
	for rows.Next() {
		var b auth.Binding
		if err := rows.Scan(&b.Role, &b.Scope); err != nil {
			rows.Close()
			return err
		}
		bindings = append(bindings, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	names := make([]string, 0, len(bindings))
	for _, b := range bindings {
		names = append(names, b.Role)
	}
	custom, err := auth.LoadRolePerms(ctx, q, names)
	if err != nil {
		return err
	}
	inside := false
	base := "proj/" + project
	for _, b := range bindings {
		role, scope := b.Role, auth.NormalizeScope(b.Scope)
		perms, builtin := auth.Roles[role]
		if !builtin {
			perms = custom[role]
		}
		// By perm, not by name: a custom role that grants admin is refused
		// like the built-in admin and owner (RFC-005 section 10.2).
		switch {
		case slices.Contains(perms, auth.PermAdmin):
			return errf(403, "fleet hosts may not act as a service with the %s role (binding %s): it grants admin", role, scope)
		case scope == base || strings.HasPrefix(scope, base+"/"):
			inside = true
		case strings.HasPrefix(scope, "feature/"):
		case scope == "trust" && len(perms) > 0 && !slices.ContainsFunc(perms, func(p auth.Perm) bool { return p != auth.PermRead }):
		default:
			return errf(403, "the service has a binding outside project %s (%s on %s); fleet hosts may only act as a service "+
				"that is bound inside the project", project, role, scope)
		}
	}
	if !inside {
		return errf(400, "the service has no role binding in project %s", project)
	}
	return nil
}

// CreateToken makes a fleet token for project and returns it once.
func (h *Hosts) CreateToken(ctx context.Context, ev audit.Event, project string, in TokenInput) (string, *Token, error) {
	if !tokenNameRe.MatchString(in.Name) {
		return "", nil, errf(400, "name must be 1-63 lower-case letters, digits, '.', '_' or '-'")
	}
	pjID, err := projectID(ctx, h.st.R, project)
	if err != nil {
		return "", nil, err
	}
	var pid int64
	if err := h.st.R.QueryRowContext(ctx, "SELECT id FROM principals WHERE name = ?", in.Service).Scan(&pid); err != nil {
		return "", nil, errf(400, "no service named %q", in.Service)
	}
	if err := checkService(ctx, h.st.R, pid, project); err != nil {
		return "", nil, err
	}
	if in.Env != "" {
		var n int
		_ = h.st.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM environments WHERE project_id = ? AND name = ?", pjID, in.Env).Scan(&n)
		if n == 0 {
			return "", nil, errf(400, "project %s has no environment %q", project, in.Env)
		}
	}
	if in.CertProfile == "" {
		in.CertProfile = DefaultProfile
	}
	prof, ok := h.certs.LookupProfile(in.CertProfile)
	if !ok || prof.Base != pki.ProfileClient {
		return "", nil, errf(400, "cert_profile must be a client profile: client or short-client-*")
	}
	cidrs, err := cleanCIDRs(in.AllowCIDRs)
	if err != nil {
		return "", nil, err
	}
	if in.MaxUses < 1 || in.MaxUses > MaxUses {
		return "", nil, errf(400, "max_uses must be between 1 and %d", MaxUses)
	}
	ttl := 7 * 24 * time.Hour
	if in.ExpiresIn != "" {
		d, err := config.ParseDuration(in.ExpiresIn)
		if err != nil || d < time.Minute || d > MaxTokenTTL {
			return "", nil, errf(400, "expires_in must be between 1m and 90d")
		}
		ttl = d
	}
	id := strings.ToLower(strings.NewReplacer("-", "x", "_", "y").Replace(ccrypto.RandomToken(12)))
	secret := ccrypto.RandomToken(24)
	now := store.Now()
	cj, _ := json.Marshal(cidrs)
	t := &Token{ID: id, Name: in.Name, Project: project, Service: in.Service, Env: in.Env, CertProfile: in.CertProfile,
		AllowCIDRs: cidrs, MaxUses: in.MaxUses, ExpiresAt: now + ttl.Milliseconds(), CreatedBy: ev.ActorName, CreatedAt: now}
	t.Status = t.status(now)
	err = h.st.Tx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO fleet_tokens(id, secret_hash, name, project_id, principal_id, env, cert_profile,
			allow_cidrs, max_uses, expires_at, created_by, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
			id, ccrypto.SHA256Hex([]byte(secret)), in.Name, pjID, pid, in.Env, in.CertProfile, string(cj), in.MaxUses, t.ExpiresAt,
			ev.ActorName, now); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return errf(409, "a fleet token named %q already exists", in.Name)
			}
			return err
		}
		ev.Action, ev.Resource = "fleet.token.create", "proj/"+project+"/fleet-tokens/"+id
		ev.Detail = mergeDetail(ev.Detail, map[string]any{"token_id": id, "name": in.Name, "service": in.Service, "env": in.Env,
			"cert_profile": in.CertProfile, "allow_cidrs": cidrs, "max_uses": in.MaxUses, "expires_in": config.FormatDuration(ttl)})
		return h.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return "", nil, err
	}
	return TokenPrefix + id + "_" + secret, t, nil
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

const tokenCols = `t.id, t.name, p.name, IFNULL(pr.name, ''), t.env, t.cert_profile, t.allow_cidrs, t.max_uses, t.uses, t.expires_at,
	t.revoked_at, t.created_by, t.created_at FROM fleet_tokens t JOIN projects p ON p.id = t.project_id
	LEFT JOIN principals pr ON pr.id = t.principal_id`

func scanToken(sc interface{ Scan(...any) error }, now int64) (*Token, error) {
	t := &Token{}
	var cj string
	if err := sc.Scan(&t.ID, &t.Name, &t.Project, &t.Service, &t.Env, &t.CertProfile, &cj, &t.MaxUses, &t.Uses, &t.ExpiresAt,
		&t.RevokedAt, &t.CreatedBy, &t.CreatedAt); err != nil {
		return nil, err
	}
	if json.Unmarshal([]byte(cj), &t.AllowCIDRs) != nil || t.AllowCIDRs == nil {
		t.AllowCIDRs = []string{}
	}
	t.Status = t.status(now)
	return t, nil
}

// ListTokens lists the project's fleet tokens, newest first.
func (h *Hosts) ListTokens(ctx context.Context, project string) ([]Token, error) {
	rows, err := h.st.R.QueryContext(ctx, `SELECT `+tokenCols+` WHERE p.name = ? ORDER BY t.created_at DESC, t.id`, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := store.Now()
	out := []Token{}
	for rows.Next() {
		t, err := scanToken(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// RevokeToken stops a fleet token. Hosts it enrolled are not affected.
func (h *Hosts) RevokeToken(ctx context.Context, ev audit.Event, project, id, reason string) (*Token, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 500 {
		return nil, errf(400, "give a reason (up to 500 characters)")
	}
	var t *Token
	err := h.st.Tx(ctx, func(tx *store.Tx) error {
		now := store.Now()
		var err error
		t, err = scanToken(tx.QueryRowContext(ctx, `SELECT `+tokenCols+` WHERE p.name = ? AND t.id = ?`, project, id), now)
		if errors.Is(err, sql.ErrNoRows) {
			return errf(404, "project %s has no fleet token %q", project, id)
		} else if err != nil {
			return err
		}
		if t.RevokedAt != nil {
			return errf(409, "the token is already revoked")
		}
		if _, err := tx.ExecContext(ctx, "UPDATE fleet_tokens SET revoked_at = ? WHERE id = ?", now, id); err != nil {
			return err
		}
		t.RevokedAt, t.Status = &now, "revoked"
		ev.Action, ev.Resource, ev.Reason = "fleet.token.revoke", "proj/"+project+"/fleet-tokens/"+id, reason
		ev.Detail = mergeDetail(ev.Detail, map[string]any{"token_id": id, "name": t.Name, "uses": t.Uses})
		return h.audit.LogTx(ctx, tx, ev)
	})
	return t, err
}

// ---- enrollment ----

// EnrollInput is POST /v1/enroll with a ceci_flt_ token.
type EnrollInput struct {
	Token        string
	CSR          string
	Hostname     string
	MachineHash  string
	OS           string
	Arch         string
	AgentVersion string
}

// EnrollResult is the certificate plus the host it identifies.
type EnrollResult struct {
	*certs.EnrollResult
	HostID    int64 `json:"host_id"`
	Reinstall bool  `json:"reinstall"`
}

// ErrBadToken is the answer for every token problem, so a caller cannot
// tell a wrong secret from a used-up or expired token.
var ErrBadToken = errf(401, "invalid, revoked, expired or used-up fleet token")

// ErrBadSecret is ErrBadToken for a token that does not exist or has the
// wrong secret: guessing, which the server rate-limits. A used-up or
// expired token needed the right secret, so it is not counted.
var ErrBadSecret = errf(401, "invalid, revoked, expired or used-up fleet token")

var machineHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParseToken splits ceci_flt_<id>_<secret>; ok is false for anything else.
func ParseToken(tok string) (id, secret string, ok bool) {
	rest, ok1 := strings.CutPrefix(strings.TrimSpace(tok), TokenPrefix)
	id, secret, ok2 := strings.Cut(rest, "_")
	if !ok1 || !ok2 || !tokenIDRe.MatchString(id) || secret == "" || len(secret) > 128 {
		return "", "", false
	}
	return id, secret, true
}

// denyErr is a refusal that the caller audits: Reason is for the audit
// row, the embedded error is what the client sees.
type denyErr struct {
	error
	Reason string
}

func (d *denyErr) Unwrap() error { return d.error }

func deny(err error, reason string) error { return &denyErr{error: err, Reason: reason} }

// Enroll redeems a fleet token for one host (RFC-005 section 9.1), in one
// transaction. ev carries the caller's IP. A *license.Denial is returned
// when the license or the seat cap refuses a new host; every other refusal
// is audited here as fleet.enroll deny.
func (h *Hosts) Enroll(ctx context.Context, ev audit.Event, in EnrollInput) (*EnrollResult, error) {
	id, secret, ok := ParseToken(in.Token)
	if !ok {
		return nil, h.enrollDenied(ctx, ev, "", &denyErr{ErrBadSecret, "malformed token"})
	}
	b := Beat{Hostname: in.Hostname, OS: in.OS, Arch: in.Arch, AgentVersion: in.AgentVersion}
	if err := b.Check(); err != nil {
		return nil, err
	}
	in.MachineHash = strings.ToLower(strings.TrimSpace(in.MachineHash))
	if !machineHashRe.MatchString(in.MachineHash) {
		return nil, errf(400, "machine_hash must be 64 hex characters (SHA-256); `ceci enroll` computes it")
	}
	csr, err := pki.ParseCSR(in.CSR)
	if err != nil {
		return nil, errf(400, "%v", err)
	}
	var res *EnrollResult
	err = h.st.Tx(ctx, func(tx *store.Tx) error {
		now := store.Now()
		var hash, env, profile, cj, project string
		var pjID, pid, maxUses, uses, exp int64
		var revoked sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT t.secret_hash, t.project_id, p.name, t.principal_id, t.env, t.cert_profile, t.allow_cidrs,
			t.max_uses, t.uses, t.expires_at, t.revoked_at FROM fleet_tokens t JOIN projects p ON p.id = t.project_id WHERE t.id = ?`, id).
			Scan(&hash, &pjID, &project, &pid, &env, &profile, &cj, &maxUses, &uses, &exp, &revoked)
		want := ccrypto.SHA256Hex([]byte(secret))
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return deny(ErrBadSecret, "unknown token")
		case err != nil:
			return err
		case subtle.ConstantTimeCompare([]byte(hash), []byte(want)) != 1:
			return deny(ErrBadSecret, "wrong secret")
		case revoked.Valid:
			return deny(ErrBadToken, "token revoked")
		case exp <= now:
			return deny(ErrBadToken, "token expired")
		case uses >= maxUses:
			return deny(ErrBadToken, "token used up")
		}
		var cidrs []string
		_ = json.Unmarshal([]byte(cj), &cidrs)
		if len(cidrs) == 0 || !inCIDRs(cidrs, ev.IP) {
			return deny(errf(403, "this token may only be used from %s", strings.Join(cidrs, ", ")), "source address not allowed")
		}
		if err := checkService(ctx, tx, pid, project); err != nil {
			return deny(err, "service not allowed: "+err.Error())
		}
		var svc string
		if err := tx.QueryRowContext(ctx, "SELECT name FROM principals WHERE id = ?", pid).Scan(&svc); err != nil {
			return err
		}
		// Stored per project, so the same machine has unrelated values in
		// two projects (RFC-005 section 9.1).
		mh := ccrypto.SHA256Hex([]byte("ceci-fleet-host-v1\x00" + project + "\x00" + in.MachineHash))
		var hostID int64
		var hostPID int64
		var hostRevoked sql.NullInt64
		err = tx.QueryRowContext(ctx, "SELECT id, principal_id, revoked_at FROM hosts WHERE project_id = ? AND machine_hash = ?",
			pjID, mh).Scan(&hostID, &hostPID, &hostRevoked)
		reinstall := err == nil
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		case hostRevoked.Valid:
			return deny(errf(403, "this machine's host record (%d) was revoked; an admin must delete it before the machine can enroll again", hostID),
				"host revoked")
		case hostPID != pid:
			return deny(errf(409, "this machine is already enrolled in project %s as another service; revoke host %d first", project, hostID),
				"host enrolled as another service")
		}
		if !reinstall {
			// A new host is a new use of a licensed feature (C3); a reinstall is not.
			st := h.license()
			if d := license.Deny(st, "feature:fleet"); d != nil {
				return d
			}
			var used int64
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM hosts WHERE revoked_at IS NULL").Scan(&used); err != nil {
				return err
			}
			if d := license.SeatLimit(st, used); d != nil {
				return d
			}
		}
		r, err := tx.ExecContext(ctx, `UPDATE fleet_tokens SET uses = uses + 1 WHERE id = ? AND uses < max_uses AND revoked_at IS NULL
			AND expires_at > ?`, id, now)
		if err != nil {
			return err
		}
		if n, _ := r.RowsAffected(); n != 1 {
			return deny(ErrBadToken, "token used up")
		}
		if reinstall {
			if _, err := tx.ExecContext(ctx, `UPDATE hosts SET fleet_token_id = ?, hostname = ?, hostname_norm = ?, os = ?, arch = ?,
				agent_version = ?, last_ip = ?, enrolled_at = ? WHERE id = ?`, id, b.Hostname, strings.ToLower(b.Hostname), b.OS, b.Arch,
				b.AgentVersion, ipOf(ev.IP), now, hostID); err != nil {
				return err
			}
		} else {
			if hostID, err = nextHostID(ctx, tx); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO hosts(id, project_id, principal_id, fleet_token_id, hostname, hostname_norm,
				machine_hash, os, arch, agent_version, last_ip, enrolled_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, hostID, pjID, pid, id,
				b.Hostname, strings.ToLower(b.Hostname), mh, b.OS, b.Arch, b.AgentVersion, ipOf(ev.IP), now); err != nil {
				return err
			}
		}
		cr, certID, err := h.certs.IssueHostTx(ctx, tx, csr.PublicKey, certs.HostIssue{HostID: hostID, Project: project, Env: env,
			PrincipalID: pid, Service: svc, Profile: profile, CreatedBy: "fleet:" + id})
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE hosts SET cert_id = ?, serial = ?, not_after = ? WHERE id = ?",
			certID, strings.ToLower(cr.Serial), cr.NotAfter, hostID); err != nil {
			return err
		}
		e := ev
		e.Action, e.Resource, e.ActorName, e.ActorKind, e.ActorID, e.AuthMethod = "fleet.enroll", hostResource(hostID), svc,
			"service", pid, "fleet-token"
		e.Detail = mergeDetail(e.Detail, map[string]any{"token_id": id, "host_id": hostID, "hostname": b.Hostname, "serial": cr.Serial,
			"not_after": time.UnixMilli(cr.NotAfter).UTC().Format(time.RFC3339), "reinstall": reinstall})
		if err := h.audit.LogTx(ctx, tx, e); err != nil {
			return err
		}
		res = &EnrollResult{EnrollResult: cr, HostID: hostID, Reinstall: reinstall}
		return nil
	})
	if err != nil {
		var d *denyErr
		if errors.As(err, &d) {
			return nil, h.enrollDenied(ctx, ev, id, d)
		}
		return nil, err
	}
	h.InvalidateSeats()
	return res, nil
}

// nextHostID never hands out an id twice, even after a host record was
// deleted: ceci://host/<id> names one machine for good, and downstream
// services may remember that it was revoked.
func nextHostID(ctx context.Context, tx *store.Tx) (int64, error) {
	var maxID int64
	if err := tx.QueryRowContext(ctx, "SELECT IFNULL(MAX(id), 0) FROM hosts").Scan(&maxID); err != nil {
		return 0, err
	}
	if v, err := store.GetSetting(ctx, tx, "fleet_host_seq"); err == nil {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > maxID {
			maxID = n
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return 0, err
	}
	next := maxID + 1
	return next, store.SetSetting(ctx, tx, "fleet_host_seq", strconv.FormatInt(next, 10))
}

func hostResource(id int64) string { return "host/" + strconv.FormatInt(id, 10) }

func ipOf(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return ""
}

// enrollDenied audits a refused enrollment and returns the client's error.
func (h *Hosts) enrollDenied(ctx context.Context, ev audit.Event, id string, d *denyErr) error {
	if id == "" {
		id = "invalid"
	}
	ev.Action, ev.Resource, ev.Outcome, ev.Reason, ev.AuthMethod = "fleet.enroll", "fleet/"+id, audit.OutcomeDeny, d.Reason, "fleet-token"
	h.audit.Log(ctx, ev)
	return d.error
}
