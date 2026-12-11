package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"

	"ceci/internal/auth"
	"ceci/internal/store"
)

var envNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
var colorRe = regexp.MustCompile(`^(#[0-9a-fA-F]{6})?$`)

type Env struct {
	ID          int64  `json:"id"`
	Project     string `json:"project"`
	Name        string `json:"name"`
	Color       string `json:"color"`
	Protected   bool   `json:"protected"`
	Position    int    `json:"position"`
	CreatedAt   int64  `json:"created_at"`
	Configs     int    `json:"configs"`
	Collections int    `json:"collections"`

	NetworkPolicy *NetPolicy `json:"network_policy"`
	// FourEyes: config changes wait for a second person's approval.
	FourEyes bool `json:"four_eyes"`
}

func envResource(pj, name string) string { return projectResource(pj) + "/env/" + name }

func getEnv(ctx context.Context, q store.Querier, pj, name string) (*Env, error) {
	e := &Env{Project: pj}
	var pol string
	err := q.QueryRowContext(ctx, `SELECT e.id, e.name, e.color, e.protected, e.position, e.created_at, e.network_policy, e.four_eyes
		FROM environments e JOIN projects p ON p.id = e.project_id WHERE p.name = ? AND e.name = ?`, pj, name).
		Scan(&e.ID, &e.Name, &e.Color, &e.Protected, &e.Position, &e.CreatedAt, &pol, &e.FourEyes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errStatus(404, "environment %q not found in project %q", name, pj)
	}
	e.NetworkPolicy = parseNetPolicy(pol)
	return e, err
}

func (s *Server) handleListEnvs(w http.ResponseWriter, r *http.Request) {
	pj := project(r)
	rows, err := s.st.R.QueryContext(r.Context(), `SELECT e.id, e.name, e.color, e.protected, e.position, e.created_at, e.network_policy, e.four_eyes,
		(SELECT COUNT(*) FROM config_files c WHERE c.env_id = e.id),
		(SELECT COUNT(*) FROM collections c WHERE c.env_id = e.id)
		FROM environments e JOIN projects p ON p.id = e.project_id WHERE p.name = ? ORDER BY e.position, e.id`, pj)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer rows.Close()
	p := principal(r)
	out := []Env{}
	for rows.Next() {
		e := Env{Project: pj}
		var pol string
		if err := rows.Scan(&e.ID, &e.Name, &e.Color, &e.Protected, &e.Position, &e.CreatedAt, &pol, &e.FourEyes, &e.Configs, &e.Collections); err != nil {
			s.fail(w, r, err)
			return
		}
		e.NetworkPolicy = parseNetPolicy(pol)
		if p.Sees(envResource(pj, e.Name)) {
			out = append(out, e)
		}
	}
	writeJSON(w, 200, out)
}

type envInput struct {
	Name      *string `json:"name"`
	Color     *string `json:"color"`
	Protected *bool   `json:"protected"`
	Position  *int    `json:"position"`
	Reason    string  `json:"reason"`

	NetworkPolicy *NetPolicy `json:"network_policy"`
	FourEyes      *bool      `json:"four_eyes"`
}

func (in *envInput) validate() error {
	if in.Name != nil && !envNameRe.MatchString(*in.Name) {
		return errStatus(400, "environment name must be lowercase letters, digits and dashes (max 32)")
	}
	if in.Color != nil && !colorRe.MatchString(*in.Color) {
		return errStatus(400, "color must be #rrggbb")
	}
	if in.NetworkPolicy != nil {
		return in.NetworkPolicy.normalize()
	}
	return nil
}

func (s *Server) handleCreateEnv(w http.ResponseWriter, r *http.Request) {
	var in envInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if in.Name == nil {
		problem(w, 400, "name is required")
		return
	}
	if err := in.validate(); err != nil {
		s.fail(w, r, err)
		return
	}
	pj := project(r)
	if !s.authorize(w, r, auth.PermAdmin, envResource(pj, *in.Name), *in.Name) {
		return
	}
	var env *Env
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		proj, err := getProject(r.Context(), tx, pj)
		if err != nil {
			return err
		}
		pos := 0
		_ = tx.QueryRowContext(r.Context(), "SELECT COALESCE(MAX(position), 0) + 1 FROM environments WHERE project_id = ?", proj.ID).Scan(&pos)
		if in.Position != nil {
			pos = *in.Position
		}
		color, prot := "", false
		if in.Color != nil {
			color = *in.Color
		}
		if in.Protected != nil {
			prot = *in.Protected
		}
		_, err = tx.ExecContext(r.Context(), `INSERT INTO environments(project_id, name, color, protected, position, created_at)
			VALUES(?,?,?,?,?,?)`, proj.ID, *in.Name, color, prot, pos, store.Now())
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return errStatus(409, "environment %q already exists", *in.Name)
			}
			return err
		}
		if env, err = getEnv(r.Context(), tx, pj, *in.Name); err != nil {
			return err
		}
		e := s.ev(r, "env.create", envResource(pj, env.Name), env.Name)
		e.Detail = map[string]any{"color": color, "protected": prot}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, env)
}

func (s *Server) handleUpdateEnv(w http.ResponseWriter, r *http.Request) {
	pj, name := project(r), chi.URLParam(r, "env")
	var in envInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := in.validate(); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.authorize(w, r, auth.PermAdmin, envResource(pj, name), name) {
		return
	}
	var env *Env
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		cur, err := getEnv(r.Context(), tx, pj, name)
		if err != nil {
			return err
		}
		changes := map[string]any{}
		if in.Name != nil && *in.Name != cur.Name {
			if !principal(r).Can(auth.PermAdmin, envResource(pj, *in.Name)) {
				return errStatus(403, "no admin permission on %s", envResource(pj, *in.Name))
			}
			changes["name"] = []string{cur.Name, *in.Name}
			cur.Name = *in.Name
		}
		if in.Color != nil {
			changes["color"] = *in.Color
			cur.Color = *in.Color
		}
		if in.Protected != nil && *in.Protected != cur.Protected {
			if cur.Protected && in.Reason == "" {
				return errStatus(400, "a reason is required to unprotect an environment")
			}
			changes["protected"] = *in.Protected
			cur.Protected = *in.Protected
		}
		if in.Position != nil {
			cur.Position = *in.Position
		}
		if in.NetworkPolicy != nil {
			before, _ := json.Marshal(cur.NetworkPolicy)
			after, _ := json.Marshal(in.NetworkPolicy)
			if string(before) != string(after) {
				var projectID int64
				_ = tx.QueryRowContext(r.Context(), "SELECT project_id FROM environments WHERE id = ?", cur.ID).Scan(&projectID)
				if err := checkAutoMapUnique(r.Context(), tx, projectID, cur.ID, in.NetworkPolicy); err != nil {
					return err
				}
				// Loosening a protected environment's policy needs a reason, like unprotecting it.
				if cur.Protected && in.Reason == "" {
					return errStatus(400, "%s is protected: a reason is required to change its network policy", cur.Name)
				}
				changes["network_policy"] = in.NetworkPolicy
				cur.NetworkPolicy = in.NetworkPolicy
			}
		}
		if in.FourEyes != nil && *in.FourEyes != cur.FourEyes {
			if *in.FourEyes {
				if n := s.writersOf(r.Context(), tx, pj, cur.Name); n < 2 {
					return errStatus(400, "four-eyes needs at least two people who can change configs in %s (there %s %d): add another user first",
						cur.Name, map[bool]string{true: "is", false: "are"}[n == 1], n)
				}
			} else if in.Reason == "" {
				return errStatus(400, "a reason is required to turn off four-eyes approval")
			}
			changes["four_eyes"] = *in.FourEyes
			cur.FourEyes = *in.FourEyes
		}
		pol, _ := json.Marshal(cur.NetworkPolicy)
		if cur.NetworkPolicy == nil || cur.NetworkPolicy.empty() {
			pol = []byte("{}")
		}
		_, err = tx.ExecContext(r.Context(), "UPDATE environments SET name = ?, color = ?, protected = ?, position = ?, network_policy = ?, four_eyes = ? WHERE id = ?",
			cur.Name, cur.Color, cur.Protected, cur.Position, string(pol), cur.FourEyes, cur.ID)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return errStatus(409, "environment %q already exists", cur.Name)
			}
			return err
		}
		env = cur
		if len(changes) == 0 {
			return nil
		}
		e := s.ev(r, "env.update", envResource(pj, name), name)
		e.Reason, e.Detail = in.Reason, map[string]any{"changes": changes}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, env)
}

func (s *Server) handleDeleteEnv(w http.ResponseWriter, r *http.Request) {
	pj, name := project(r), chi.URLParam(r, "env")
	if !s.authorize(w, r, auth.PermAdmin, envResource(pj, name), name) {
		return
	}
	if r.URL.Query().Get("confirm") != name {
		problem(w, 400, "deleting an environment removes all its configs and collections; pass ?confirm=<name>")
		return
	}
	reason := r.URL.Query().Get("reason")
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		env, err := getEnv(r.Context(), tx, pj, name)
		if err != nil {
			return err
		}
		if env.Protected && reason == "" {
			return errStatus(400, "%s is protected: a reason is required", name)
		}
		if _, err := tx.ExecContext(r.Context(), "DELETE FROM environments WHERE id = ?", env.ID); err != nil {
			return err
		}
		e := s.ev(r, "env.delete", envResource(pj, name), name)
		e.Reason = reason
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}
