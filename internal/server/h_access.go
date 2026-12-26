package server

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/config"
	"ceci/internal/pki"
	"ceci/internal/store"
	"ceci/internal/trust"
)

func (s *Server) handleListPrincipals(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "principals", "") {
		return
	}
	list, err := auth.ListPrincipals(r.Context(), s.st.R)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, list)
}

type principalInput struct {
	Kind        string          `json:"kind"`
	Name        string          `json:"name"`
	DisplayName *string         `json:"display_name"`
	Password    string          `json:"password"`
	Disabled    *bool           `json:"disabled"`
	Bindings    *[]auth.Binding `json:"bindings"`
	// ResetTOTP turns off a user's two-factor sign-in (lost phone). Owners only.
	ResetTOTP bool `json:"reset_totp"`
}

// canGrant prevents privilege escalation: nobody gives a role on more than
// they have themselves (through the token they use, if any).
func canGrant(r *http.Request, q store.Querier, bindings []auth.Binding) error {
	b, err := principal(r).Beyond(r.Context(), q, bindings)
	switch {
	case err != nil:
		return err
	case b == nil:
		return nil
	case b.Role == "owner":
		return errStatus(403, "only an owner can grant the owner role")
	}
	return errStatus(403, "you cannot grant %s on %s: it is more than your own access", b.Role, b.Scope)
}

// newBindings returns those of next that are not in cur: a binding that
// stays is not granted again.
func newBindings(cur, next []auth.Binding) []auth.Binding {
	var out []auth.Binding
	for _, b := range next {
		if !slices.Contains(cur, b) {
			out = append(out, b)
		}
	}
	return out
}

// ownerTarget refuses a non-owner who wants to change an owner, whether the
// role was given by hand or comes from a group.
func ownerTarget(r *http.Request, q store.Querier, me *auth.Principal, id int64, msg string) error {
	if me.IsOwner() {
		return nil
	}
	if owner, err := auth.HoldsOwner(r.Context(), q, id, ""); err != nil {
		return err
	} else if owner {
		return errStatus(403, "%s", msg)
	}
	return nil
}

// mayGetCredentials refuses a caller who wants a token, a certificate or a key
// that acts as somebody (named by id, or by service name) with more access than
// they have: that would give it to them. It answers the request itself when it
// returns false.
func (s *Server) mayGetCredentials(w http.ResponseWriter, r *http.Request, id int64, service string) bool {
	if id == 0 && service == "" {
		return true
	}
	bindings, err := auth.BindingsOf(r.Context(), s.st.R, id, service)
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	return s.mayActWith(w, r, id, service, bindings)
}

// mayActWith is mayGetCredentials for credentials that carry bindings.
func (s *Server) mayActWith(w http.ResponseWriter, r *http.Request, id int64, service string, bindings []auth.Binding) bool {
	b, err := principal(r).Beyond(r.Context(), s.st.R, bindings)
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	if b == nil {
		return true
	}
	resource := "principal/" + service
	if service == "" {
		resource = "principal/" + strconv.FormatInt(id, 10)
	}
	action, reason, msg := "authz.credentials", fmt.Sprintf("it has %s on %s, more than the caller", b.Role, b.Scope),
		fmt.Sprintf("you cannot get credentials with more access than your own: this one has %s on %s", b.Role, b.Scope)
	if b.Role == "owner" {
		action, reason, msg = "authz.owner", "owner only", "only an owner can get credentials that act as an owner"
	}
	s.metrics.deny("permission")
	e := s.ev(r, action, resource, "")
	e.Outcome, e.Reason = audit.OutcomeDeny, reason
	s.audit.Log(r.Context(), e)
	problem(w, 403, msg)
	return false
}

func (s *Server) handleCreatePrincipal(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "principals", "") {
		return
	}
	var in principalInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if in.Kind == "" {
		in.Kind = "service"
	}
	if in.Kind == "service" && in.Password != "" {
		problem(w, 400, "services authenticate with tokens, not passwords")
		return
	}
	if in.Kind == "user" && in.Password == "" {
		problem(w, 400, "users need a password")
		return
	}
	bindings := []auth.Binding{}
	if in.Bindings != nil {
		bindings = *in.Bindings
	}
	if err := canGrant(r, s.st.R, bindings); err != nil {
		s.fail(w, r, err)
		return
	}
	display := ""
	if in.DisplayName != nil {
		display = *in.DisplayName
	}
	var id int64
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		var err error
		if id, err = auth.CreatePrincipal(r.Context(), tx, in.Kind, in.Name, display, in.Password, bindings); err != nil {
			return errStatus(400, "%s", err.Error())
		}
		e := s.ev(r, "principal.create", "principal/"+in.Name, "")
		e.Detail = map[string]any{"kind": in.Kind, "bindings": bindings}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

func (s *Server) loadPrincipalInfo(r *http.Request, q store.Querier, id int64) (*auth.PrincipalInfo, error) {
	list, err := auth.ListPrincipals(r.Context(), q)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, errStatus(404, "principal not found")
}

func (s *Server) handleUpdatePrincipal(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "principals", "") {
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	var in principalInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if in.Kind != "" || in.Name != "" {
		problem(w, 400, "kind and name cannot be changed")
		return
	}
	me := principal(r)
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		cur, err := s.loadPrincipalInfo(r, tx, id)
		if err != nil {
			return err
		}
		changes := map[string]any{}
		if err := ownerTarget(r, tx, me, id, "only an owner can change another owner"); err != nil {
			return err
		}
		if in.DisplayName != nil {
			if _, err := tx.ExecContext(r.Context(), "UPDATE principals SET display_name = ? WHERE id = ?", *in.DisplayName, id); err != nil {
				return err
			}
			changes["display_name"] = *in.DisplayName
		}
		if in.Disabled != nil {
			if *in.Disabled && id == me.ID {
				return errStatus(400, "you cannot disable yourself")
			}
			if _, err := tx.ExecContext(r.Context(), "UPDATE principals SET disabled = ? WHERE id = ?", *in.Disabled, id); err != nil {
				return err
			}
			if *in.Disabled {
				if _, err := tx.ExecContext(r.Context(), "DELETE FROM sessions WHERE principal_id = ?", id); err != nil {
					return err
				}
				if err := s.Emit(r.Context(), tx, trust.PrincipalDisabled, principalSub(cur.Kind, cur.Name, "disabled")); err != nil {
					return err
				}
			}
			changes["disabled"] = *in.Disabled
		}
		if in.Bindings != nil {
			if err := canGrant(r, tx, newBindings(cur.Bindings, *in.Bindings)); err != nil {
				return err
			}
			if err := auth.SetBindings(r.Context(), tx, id, *in.Bindings); err != nil {
				return errStatus(400, "%s", err.Error())
			}
			changes["bindings"] = *in.Bindings
		}
		if in.Password != "" {
			if cur.Kind != "user" {
				return errStatus(400, "services do not have passwords")
			}
			// Whoever sets the password can sign in as them.
			if b, err := me.Beyond(r.Context(), tx, append(slices.Clone(cur.Bindings), cur.GroupBindings...)); err != nil {
				return err
			} else if b != nil {
				return errStatus(403, "you cannot set the password of someone with more access than your own (%s on %s)", b.Role, b.Scope)
			}
			if err := auth.SetPassword(r.Context(), tx, id, cur.Name, in.Password); err != nil {
				return errStatus(400, "%s", err.Error())
			}
			changes["password"] = "reset"
		}
		if in.ResetTOTP {
			if !me.IsOwner() {
				return errStatus(403, "only an owner can reset someone's two-factor sign-in")
			}
			if id == me.ID {
				return errStatus(400, "turn off your own two-factor sign-in under Account (it needs a code)")
			}
			if _, err := tx.ExecContext(r.Context(), "DELETE FROM totp WHERE principal_id = ?", id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(r.Context(), "DELETE FROM sessions WHERE principal_id = ?", id); err != nil {
				return err
			}
			changes["totp"] = "reset"
		}
		if n, err := auth.CountOwners(r.Context(), tx); err != nil {
			return err
		} else if n == 0 {
			return errStatus(400, "there must be at least one enabled owner")
		}
		e := s.ev(r, "principal.update", "principal/"+cur.Name, "")
		e.Detail = map[string]any{"changes": changes}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) handleDeletePrincipal(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, "principals", "") {
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	me := principal(r)
	if id == me.ID {
		problem(w, 400, "you cannot delete yourself")
		return
	}
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		cur, err := s.loadPrincipalInfo(r, tx, id)
		if err != nil {
			return err
		}
		if err := ownerTarget(r, tx, me, id, "only an owner can delete another owner"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(r.Context(), "DELETE FROM principals WHERE id = ?", id); err != nil {
			return err
		}
		if err := s.Emit(r.Context(), tx, trust.PrincipalDisabled, principalSub(cur.Kind, cur.Name, "deleted")); err != nil {
			return err
		}
		if n, err := auth.CountOwners(r.Context(), tx); err != nil {
			return err
		} else if n == 0 {
			return errStatus(400, "there must be at least one enabled owner")
		}
		e := s.ev(r, "principal.delete", "principal/"+cur.Name, "")
		e.Detail = map[string]any{"kind": cur.Kind}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	var pid int64
	if !p.Can(auth.PermAdmin, "principals") || r.URL.Query().Get("mine") == "1" {
		pid = p.ID
	}
	list, err := auth.ListTokens(r.Context(), s.st.R, pid)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string   `json:"name"`
		PrincipalID int64    `json:"principal_id"`
		Scopes      []string `json:"scopes"`
		TTL         string   `json:"ttl"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	p := principal(r)
	if in.PrincipalID == 0 {
		in.PrincipalID = p.ID
	}
	if in.PrincipalID != p.ID && !s.authorize(w, r, auth.PermAdmin, "principals", "") {
		return
	}
	if p.Method == "token" && len(p.TokenScopes) > 0 {
		problem(w, 403, "scoped tokens cannot create tokens")
		return
	}
	if in.PrincipalID != p.ID && !s.mayGetCredentials(w, r, in.PrincipalID, "") {
		return
	}
	ttl, err := config.ParseDuration(in.TTL)
	if err != nil {
		problem(w, 400, "ttl: "+err.Error())
		return
	}
	if in.Name == "" {
		in.Name = "token"
	}
	var secret string
	var ti auth.TokenInfo
	err = s.st.Tx(r.Context(), func(tx *store.Tx) error {
		var target string
		err := tx.QueryRowContext(r.Context(), "SELECT name FROM principals WHERE id = ? AND disabled = 0", in.PrincipalID).Scan(&target)
		if errors.Is(err, sql.ErrNoRows) {
			return errStatus(404, "principal not found")
		} else if err != nil {
			return err
		}
		if secret, ti, err = auth.CreateToken(r.Context(), tx, in.PrincipalID, in.Name, in.Scopes, time.Duration(ttl)); err != nil {
			return errStatus(400, "%s", err.Error())
		}
		ti.PrincipalName = target
		e := s.ev(r, "token.create", "principal/"+target, "")
		e.Detail = map[string]any{"token_id": ti.ID, "name": in.Name, "scopes": ti.Scopes, "ttl": in.TTL}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"token": secret, "info": ti})
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	p := principal(r)
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		var owner int64
		var pname string
		err := tx.QueryRowContext(r.Context(), `SELECT c.principal_id, p.name FROM credentials c JOIN principals p ON p.id = c.principal_id
			WHERE c.kind = 'token' AND c.lookup = ?`, id).Scan(&owner, &pname)
		if errors.Is(err, sql.ErrNoRows) {
			return errStatus(404, "token not found")
		} else if err != nil {
			return err
		}
		if owner != p.ID && !p.Can(auth.PermAdmin, "principals") {
			return errStatus(403, "not your token")
		}
		if _, err := tx.ExecContext(r.Context(), "DELETE FROM credentials WHERE kind = 'token' AND lookup = ?", id); err != nil {
			return err
		}
		e := s.ev(r, "token.revoke", "principal/"+pname, "")
		if e.Detail == nil {
			e.Detail = map[string]any{}
		}
		e.Detail["revoked_token_id"] = id
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}

// principalSub is the trust-event data for a principal that can no longer
// act: services by their certificate identity, users by name.
func principalSub(kind, name, why string) map[string]any {
	sub := "user:" + name
	if kind == "service" {
		sub = pki.ServiceURI(name).String()
	}
	return map[string]any{"sub": sub, "kind": kind, "name": name, "why": why}
}
