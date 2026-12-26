package server

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/store"
)

// Custom roles (RFC-005 section 10.2). Every route needs admin on
// "principals", like managing principals. Creating, changing or deleting a
// role that grants admin or sign (before or after the change) needs an owner:
// such a role widens every binding that uses it at once.

func (s *Server) roleRoutes(r chi.Router) {
	r.Get("/roles", s.handleListRoles)
	r.Post("/roles", s.handleCreateRole)
	r.Patch("/roles/{name}", s.handleUpdateRole)
	r.Delete("/roles/{name}", s.handleDeleteRole)
}

// roleView is one entry of GET /v1/roles: built-in roles first, in a fixed
// order, then custom roles by name.
type roleView struct {
	auth.CustomRole
	Builtin  bool `json:"builtin"`
	Bindings int  `json:"bindings"` // stored bindings that use it
}

// errOwnerOnly is returned inside a transaction when the caller is not an
// owner; the handler audits the denial after the rollback.
var errOwnerOnly = errors.New("owner only")

// ownerSensitive reports whether perms make a role owner-only.
func ownerSensitive(perms []auth.Perm) bool {
	return auth.GrantsAny(perms, auth.PermAdmin, auth.PermSign)
}

func (s *Server) denyOwnerOnly(w http.ResponseWriter, r *http.Request, action, name string) {
	s.metrics.deny("permission")
	e := s.ev(r, "authz.owner", "role/"+name, "")
	e.Outcome, e.Reason = audit.OutcomeDeny, "only an owner of * may "+action+" a role that grants admin or sign"
	s.audit.Log(r.Context(), e)
	problem(w, 403, "only an owner may "+action+" a role that grants admin or sign")
}

func (s *Server) handleListRoles(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "principals", "") {
		return
	}
	custom, err := auth.ListRoles(r.Context(), s.st.R)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	uses, err := auth.RoleUseCounts(r.Context(), s.st.R)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := []roleView{}
	for _, n := range auth.BuiltinRoleNames {
		out = append(out, roleView{CustomRole: auth.CustomRole{Name: n, Perms: auth.Roles[n]}, Builtin: true, Bindings: uses[n]})
	}
	for _, c := range custom {
		out = append(out, roleView{CustomRole: c, Bindings: uses[c.Name]})
	}
	writeJSON(w, 200, map[string]any{"roles": out, "perms": auth.AllPerms})
}

type roleInput struct {
	Name        string    `json:"name"`
	Description *string   `json:"description"`
	Perms       *[]string `json:"perms"`
}

func cleanDescription(d string) (string, error) {
	d = strings.TrimSpace(d)
	if utf8.RuneCountInString(d) > auth.MaxRoleDescription || strings.ContainsAny(d, "\r\n\x00") {
		return "", errStatus(400, "the description is one line of at most %d characters", auth.MaxRoleDescription)
	}
	return d, nil
}

func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "principals", "") {
		return
	}
	var in roleInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := auth.ValidRoleName(in.Name); err != nil {
		if auth.IsBuiltinRole(strings.ToLower(in.Name)) {
			problem(w, 409, err.Error())
			return
		}
		problem(w, 400, err.Error())
		return
	}
	if in.Perms == nil {
		problem(w, 400, "perms is required")
		return
	}
	perms, err := auth.ParsePerms(*in.Perms)
	if err != nil {
		problem(w, 400, err.Error())
		return
	}
	desc := ""
	if in.Description != nil {
		if desc, err = cleanDescription(*in.Description); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if ownerSensitive(perms) && !principal(r).IsOwner() {
		s.denyOwnerOnly(w, r, "create", in.Name)
		return
	}
	me := principal(r).Name
	now := store.Now()
	role := auth.CustomRole{Name: in.Name, Description: desc, Perms: perms, CreatedBy: me, CreatedAt: now, UpdatedBy: me, UpdatedAt: now}
	err = s.st.Tx(r.Context(), func(tx *store.Tx) error {
		if _, err := auth.GetRole(r.Context(), tx, in.Name); err == nil {
			return errStatus(409, "a role named %q already exists", in.Name)
		} else if !errors.Is(err, auth.ErrNotFound) {
			return err
		}
		if err := auth.InsertRole(r.Context(), tx, role); err != nil {
			return err
		}
		e := s.ev(r, "role.create", "role/"+in.Name, "")
		e.Detail = map[string]any{"perms": perms, "description": desc}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, roleView{CustomRole: role})
}

func (s *Server) handleUpdateRole(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "principals", "") {
		return
	}
	name := chi.URLParam(r, "name")
	if auth.IsBuiltinRole(name) {
		problem(w, 400, "built-in roles cannot be changed")
		return
	}
	var in roleInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if in.Name != "" && in.Name != name {
		problem(w, 400, "roles cannot be renamed: create a new role, move the bindings, then delete this one")
		return
	}
	var perms []auth.Perm
	if in.Perms != nil {
		var err error
		if perms, err = auth.ParsePerms(*in.Perms); err != nil {
			problem(w, 400, err.Error())
			return
		}
	}
	var desc string
	if in.Description != nil {
		var err error
		if desc, err = cleanDescription(*in.Description); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	isOwner := principal(r).IsOwner()
	var out *auth.CustomRole
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		cur, err := auth.GetRole(r.Context(), tx, name)
		if err != nil {
			return err
		}
		next := *cur
		if in.Perms != nil {
			next.Perms = perms
		}
		if in.Description != nil {
			next.Description = desc
		}
		if (ownerSensitive(cur.Perms) || ownerSensitive(next.Perms)) && !isOwner {
			return errOwnerOnly
		}
		if slices.Contains(next.Perms, auth.PermAdmin) && !slices.Contains(cur.Perms, auth.PermAdmin) {
			if err := refuseFleetAdmin(r, tx, name); err != nil {
				return err
			}
		}
		if err := s.mayWidenRole(r, tx, name, cur.Perms, next.Perms); err != nil {
			return err
		}
		next.UpdatedBy, next.UpdatedAt = principal(r).Name, store.Now()
		if err := auth.UpdateRole(r.Context(), tx, next); err != nil {
			return err
		}
		e := s.ev(r, "role.update", "role/"+name, "")
		e.Detail = map[string]any{"old_perms": cur.Perms, "perms": next.Perms,
			"old_description": cur.Description, "description": next.Description}
		out = &next
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if errors.Is(err, errOwnerOnly) {
		s.denyOwnerOnly(w, r, "change", name)
		return
	}
	if errors.Is(err, auth.ErrNotFound) {
		problem(w, 404, "no role named "+name)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, roleView{CustomRole: *out})
}

// mayWidenRole refuses to add perms to a role that somebody holds where the
// caller does not have them: it would grant them, like a new binding.
func (s *Server) mayWidenRole(r *http.Request, tx *store.Tx, role string, cur, next []auth.Perm) error {
	added := slices.DeleteFunc(slices.Clone(next), func(p auth.Perm) bool { return slices.Contains(cur, p) })
	if len(added) == 0 {
		return nil
	}
	bound, err := auth.BindingsOfRole(r.Context(), tx, role)
	if err != nil {
		return err
	}
	scopes := []string{}
	for _, b := range bound {
		scopes = append(scopes, b.Scope)
	}
	for _, list := range s.cfg.Auth.OIDC.GroupBindings {
		for _, b := range list {
			if b.Role == role {
				scopes = append(scopes, auth.NormalizeScope(cmp.Or(b.Scope, "*")))
			}
		}
	}
	for _, scope := range scopes {
		if !principal(r).Covers(added, scope) {
			return errStatus(403, "you cannot add these perms to %s: it is bound on %s, where you do not have them yourself", role, scope)
		}
	}
	return nil
}

// refuseFleetAdmin keeps fleet services contained (RFC-005 section 9.6): a
// role may not start granting admin while a service that fleet hosts act as
// holds it, since those hosts would gain admin at once.
func refuseFleetAdmin(r *http.Request, tx *store.Tx, role string) error {
	rows, err := tx.QueryContext(r.Context(), `SELECT DISTINCT p.name FROM role_bindings b JOIN principals p ON p.id = b.principal_id
		WHERE b.role = ? AND (EXISTS(SELECT 1 FROM fleet_tokens t WHERE t.principal_id = p.id AND t.revoked_at IS NULL)
			OR EXISTS(SELECT 1 FROM hosts h WHERE h.principal_id = p.id AND h.revoked_at IS NULL))
		ORDER BY p.name`, role)
	if err != nil {
		return err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return err
		}
		names = append(names, n)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(names) > 0 {
		return errStatus(409, "role %s is held by fleet service(s) %s; fleet hosts may not act with admin. "+
			"Revoke their fleet tokens and hosts, or bind them to another role first", role, strings.Join(names, ", "))
	}
	return nil
}

// roleInUse is the 409 body of a delete that is refused.
type roleInUse struct {
	Bindings      []auth.RoleBinding `json:"bindings"`
	GroupBindings []string           `json:"group_bindings"` // auth.oidc.group_bindings groups that name the role
}

func (e *roleInUse) Error() string { return "role in use" }

func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "principals", "") {
		return
	}
	name := chi.URLParam(r, "name")
	if auth.IsBuiltinRole(name) {
		problem(w, 400, "built-in roles cannot be deleted")
		return
	}
	isOwner := principal(r).IsOwner()
	var groups []string
	for g, list := range s.cfg.Auth.OIDC.GroupBindings {
		for _, b := range list {
			if b.Role == name {
				groups = append(groups, g)
				break
			}
		}
	}
	slices.Sort(groups)
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		cur, err := auth.GetRole(r.Context(), tx, name)
		if err != nil {
			return err
		}
		if ownerSensitive(cur.Perms) && !isOwner {
			return errOwnerOnly
		}
		bound, err := auth.BindingsOfRole(r.Context(), tx, name)
		if err != nil {
			return err
		}
		if len(bound) > 0 || len(groups) > 0 {
			if groups == nil {
				groups = []string{}
			}
			return &roleInUse{Bindings: bound, GroupBindings: groups}
		}
		if err := auth.DeleteRole(r.Context(), tx, name); err != nil {
			return err
		}
		e := s.ev(r, "role.delete", "role/"+name, "")
		e.Detail = map[string]any{"perms": cur.Perms, "description": cur.Description}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	var inUse *roleInUse
	switch {
	case errors.Is(err, errOwnerOnly):
		s.denyOwnerOnly(w, r, "delete", name)
	case errors.Is(err, auth.ErrNotFound):
		problem(w, 404, "no role named "+name)
	case errors.As(err, &inUse):
		w.Header().Set("Content-Type", "application/problem+json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(409)
		detail := "role " + name + " is still bound; remove these bindings first"
		if len(inUse.GroupBindings) > 0 {
			detail += " (and the auth.oidc.group_bindings entries in the config file)"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:ceci:problem:role-in-use", "title": "Conflict", "status": 409,
			"detail": detail, "bindings": inUse.Bindings, "group_bindings": inUse.GroupBindings})
	case err != nil:
		s.fail(w, r, err)
	default:
		w.WriteHeader(204)
	}
}
