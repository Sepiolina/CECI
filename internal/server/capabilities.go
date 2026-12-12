package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"ceci/internal/auth"
	"ceci/internal/license"
	"ceci/internal/pki"
	"ceci/internal/tokens"
)

// serviceCapabilities computes what a service's capability certificate
// asserts (RFC-005 section 6.1), at issue or renewal time:
//   - roles and scopes: the service's role bindings, as "glob:perm"
//   - project / environment: when every project binding sits inside one
//   - entitlements: licensed features the service may use (frozen at expiry)
//   - license: the license status, informational (C3: never gates)
func (s *Server) serviceCapabilities(ctx context.Context, service string) (*pki.Capabilities, error) {
	var id int64
	err := s.st.R.QueryRowContext(ctx, "SELECT id FROM principals WHERE name = ? AND kind = 'service'", service).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errStatus(400, "no service named %q", service)
	} else if err != nil {
		return nil, err
	}
	p, err := s.auth.PrincipalByID(ctx, id)
	if err != nil {
		return nil, errStatus(403, "service %q is disabled", service)
	}
	return capabilitiesOf(p, s.licenseStatus()), nil
}

func capabilitiesOf(p *auth.Principal, lic license.Status) *pki.Capabilities {
	c := &pki.Capabilities{Subject: pki.ServiceURI(p.Name).String()}
	var places []string
	for _, b := range p.Bindings {
		perms := p.RolePerms(b.Role)
		if len(perms) == 0 {
			continue
		}
		scope := auth.NormalizeScope(b.Scope)
		c.Roles = append(c.Roles, b.Role)
		for _, perm := range perms {
			c.Scopes = append(c.Scopes, scope+":"+string(perm))
		}
		if !strings.HasPrefix(scope, "feature/") {
			places = append(places, scope)
		}
	}
	c.Project, c.Environment = commonPlace(places)
	switch lic.State {
	case license.Active, license.Grace, license.Expired:
		for _, f := range lic.Features {
			if tokens.ValidFeature(f) && p.Can(auth.PermUse, tokens.FeatureResource(f)) {
				c.Entitlements = append(c.Entitlements, f)
			}
		}
	}
	c.License = licenseClaimOf(lic)
	return c
}

// licenseClaimOf is the license as the capabilities extension records it:
// nil unless a license is loaded and active, in grace or expired.
func licenseClaimOf(lic license.Status) *pki.LicenseClaim {
	switch lic.State {
	case license.Active, license.Grace, license.Expired:
		if lic.LicenseID != "" {
			return &pki.LicenseClaim{ID: lic.LicenseID, State: string(lic.State),
				NotAfter: time.UnixMilli(lic.NotAfter), GraceUntil: time.UnixMilli(lic.GraceEnd)}
		}
	}
	return nil
}

// commonPlace returns the project (and environment) that every scope is
// inside, or "" when they are not all inside one (or one has a wildcard
// there).
func commonPlace(scopes []string) (project, env string) {
	literal := func(seg string) bool { return seg != "" && seg != "*" && seg != "**" }
	for i, sc := range scopes {
		seg := strings.Split(sc, "/")
		pj, e := "", ""
		if len(seg) >= 3 && seg[0] == "proj" && literal(seg[1]) {
			pj = seg[1]
			if len(seg) >= 5 && seg[2] == "env" && literal(seg[3]) {
				e = seg[3]
			}
		}
		if pj == "" {
			return "", ""
		}
		if i == 0 {
			project, env = pj, e
			continue
		}
		if pj != project {
			return "", ""
		}
		if e != env {
			env = ""
		}
	}
	return project, env
}

// GET /v1/cert-profiles: any signed-in principal. Profile definitions
// hold no secrets; the issue form lists them.
func (s *Server) handleListCertProfiles(w http.ResponseWriter, r *http.Request) {
	if s.certs == nil {
		writeJSON(w, 200, map[string]any{"profiles": []any{}})
		return
	}
	writeJSON(w, 200, map[string]any{"profiles": s.certs.Profiles()})
}
