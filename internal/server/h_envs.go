package server

import (
	"context"
	"database/sql"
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
	Name        string `json:"name"`
	Color       string `json:"color"`
	Protected   bool   `json:"protected"`
	Position    int    `json:"position"`
	CreatedAt   int64  `json:"created_at"`
	Configs     int    `json:"configs"`
	Collections int    `json:"collections"`
}

func envResource(name string) string { return "env/" + name }

func getEnv(ctx context.Context, q store.Querier, name string) (*Env, error) {
	e := &Env{}
	err := q.QueryRowContext(ctx, "SELECT id, name, color, protected, position, created_at FROM environments WHERE name = ?", name).
		Scan(&e.ID, &e.Name, &e.Color, &e.Protected, &e.Position, &e.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errStatus(404, "environment %q not found", name)
	}
	return e, err
}

func (s *Server) handleListEnvs(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.R.QueryContext(r.Context(), `SELECT e.id, e.name, e.color, e.protected, e.position, e.created_at,
		(SELECT COUNT(*) FROM config_files c WHERE c.env_id = e.id),
		(SELECT COUNT(*) FROM collections c WHERE c.env_id = e.id)
		FROM environments e ORDER BY e.position, e.id`)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer rows.Close()
	p := principal(r)
	out := []Env{}
	for rows.Next() {
		var e Env
		if err := rows.Scan(&e.ID, &e.Name, &e.Color, &e.Protected, &e.Position, &e.CreatedAt, &e.Configs, &e.Collections); err != nil {
			s.fail(w, r, err)
			return
		}
		if p.Can(auth.PermRead, envResource(e.Name)) || p.CanAny(auth.PermAdmin) {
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
}

func (in *envInput) validate() error {
	if in.Name != nil && !envNameRe.MatchString(*in.Name) {
		return errStatus(400, "environment name must be lowercase letters, digits and dashes (max 32)")
	}
	if in.Color != nil && !colorRe.MatchString(*in.Color) {
		return errStatus(400, "color must be #rrggbb")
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
	if !s.authorize(w, r, auth.PermAdmin, envResource(*in.Name), *in.Name) {
		return
	}
	var env *Env
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		pos := 0
		_ = tx.QueryRowContext(r.Context(), "SELECT COALESCE(MAX(position), 0) + 1 FROM environments").Scan(&pos)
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
		_, err := tx.ExecContext(r.Context(), "INSERT INTO environments(name, color, protected, position, created_at) VALUES(?,?,?,?,?)",
			*in.Name, color, prot, pos, store.Now())
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return errStatus(409, "environment %q already exists", *in.Name)
			}
			return err
		}
		if env, err = getEnv(r.Context(), tx, *in.Name); err != nil {
			return err
		}
		e := s.ev(r, "env.create", envResource(env.Name), env.Name)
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
	name := chi.URLParam(r, "env")
	var in envInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := in.validate(); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.authorize(w, r, auth.PermAdmin, envResource(name), name) {
		return
	}
	var env *Env
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		cur, err := getEnv(r.Context(), tx, name)
		if err != nil {
			return err
		}
		changes := map[string]any{}
		if in.Name != nil && *in.Name != cur.Name {
			if !principal(r).Can(auth.PermAdmin, envResource(*in.Name)) {
				return errStatus(403, "no admin permission on %s", envResource(*in.Name))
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
		_, err = tx.ExecContext(r.Context(), "UPDATE environments SET name = ?, color = ?, protected = ?, position = ? WHERE id = ?",
			cur.Name, cur.Color, cur.Protected, cur.Position, cur.ID)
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
		e := s.ev(r, "env.update", envResource(name), name)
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
	name := chi.URLParam(r, "env")
	if !s.authorize(w, r, auth.PermAdmin, envResource(name), name) {
		return
	}
	if r.URL.Query().Get("confirm") != name {
		problem(w, 400, "deleting an environment removes all its configs and collections; pass ?confirm=<name>")
		return
	}
	reason := r.URL.Query().Get("reason")
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		env, err := getEnv(r.Context(), tx, name)
		if err != nil {
			return err
		}
		if env.Protected && reason == "" {
			return errStatus(400, "%s is protected: a reason is required", name)
		}
		if _, err := tx.ExecContext(r.Context(), "DELETE FROM environments WHERE id = ?", env.ID); err != nil {
			return err
		}
		e := s.ev(r, "env.delete", envResource(name), name)
		e.Reason = reason
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}
