package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/store"
)

var projectNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)

// defaultEnvs are created with every new project unless the caller picks others.
var defaultEnvs = []struct{ Name, Color string }{
	{"dev", "#3b82f6"}, {"staging", "#f59e0b"}, {"prod", "#ef4444"},
}

type Project struct {
	ID          int64        `json:"id"`
	Name        string       `json:"name"`
	Title       string       `json:"title"`
	Description string       `json:"description"`
	Color       string       `json:"color"`
	Position    int          `json:"position"`
	CreatedAt   int64        `json:"created_at"`
	Envs        []ProjectEnv `json:"envs"`
	Configs     int          `json:"configs"`
	Collections int          `json:"collections"`
	Services    []string     `json:"services"`
}

type ProjectEnv struct {
	Name      string `json:"name"`
	Color     string `json:"color"`
	Protected bool   `json:"protected"`
}

func projectResource(name string) string { return "proj/" + name }

func getProject(ctx context.Context, q store.Querier, name string) (*Project, error) {
	p := &Project{}
	err := q.QueryRowContext(ctx, `SELECT id, name, title, description, color, position, created_at FROM projects WHERE name = ?`, name).
		Scan(&p.ID, &p.Name, &p.Title, &p.Description, &p.Color, &p.Position, &p.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errStatus(404, "project %q not found", name)
	}
	return p, err
}

// fillProject loads the project's environments the caller can see, their
// config and collection counts, and the services that can reach the project.
func (s *Server) fillProject(ctx context.Context, q store.Querier, me *auth.Principal, p *Project) error {
	p.Envs, p.Services = []ProjectEnv{}, []string{}
	rows, err := q.QueryContext(ctx, `SELECT e.name, e.color, e.protected,
		(SELECT COUNT(*) FROM config_files f WHERE f.env_id = e.id),
		(SELECT COUNT(*) FROM collections c WHERE c.env_id = e.id)
		FROM environments e WHERE e.project_id = ? ORDER BY e.position, e.id`, p.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var e ProjectEnv
		var nc, nk int
		if err := rows.Scan(&e.Name, &e.Color, &e.Protected, &nc, &nk); err != nil {
			rows.Close()
			return err
		}
		if !me.Sees(envResource(p.Name, e.Name)) {
			continue
		}
		p.Envs = append(p.Envs, e)
		p.Configs += nc
		p.Collections += nk
	}
	rows.Close()
	rows, err = q.QueryContext(ctx, `SELECT DISTINCT pr.name FROM principals pr JOIN role_bindings b ON b.principal_id = pr.id
		WHERE pr.kind = 'service' AND b.scope LIKE ? ORDER BY pr.name`, projectResource(p.Name)+"/%")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return err
		}
		p.Services = append(p.Services, n)
	}
	return rows.Err()
}

// canSeeProject reports whether any of the principal's bindings (and, for a
// scoped token, its scopes) reach into the project.
func canSeeProject(p *auth.Principal, name string) bool { return p.Sees(projectResource(name)) }

type projectKey struct{}

type projectCtx struct {
	name   string
	scoped bool // the URL named the project (not a legacy /v1/envs route)
}

// withProject puts the request's project in the context: the {project} URL
// parameter, or the default project for the legacy routes.
func (s *Server) withProject(legacy bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pc := projectCtx{name: auth.DefaultProject}
			if !legacy {
				pc = projectCtx{name: chi.URLParam(r, "project"), scoped: true}
				if _, err := getProject(r.Context(), s.st.R, pc.name); err != nil {
					s.fail(w, r, err)
					return
				}
			}
			// A project the caller has no access to looks the same as one that
			// does not exist, so other projects' names and environments stay hidden.
			if !canSeeProject(principal(r), pc.name) {
				e := s.ev(r, "authz.read", projectResource(pc.name), "")
				e.Outcome, e.Reason = audit.OutcomeDeny, "no access to this project"
				s.audit.Log(r.Context(), e)
				problem(w, 404, fmt.Sprintf("project %q not found", pc.name))
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), projectKey{}, pc)))
		})
	}
}

// project is the name of the project the request is about.
func project(r *http.Request) string {
	if pc, ok := r.Context().Value(projectKey{}).(projectCtx); ok {
		return pc.name
	}
	return auth.DefaultProject
}

// projectFilter limits the cross-environment lists to the URL's project;
// the legacy routes (/v1/configs, /v1/collections) list every project.
func projectFilter(r *http.Request) (string, []any) {
	if pc, ok := r.Context().Value(projectKey{}).(projectCtx); ok && pc.scoped {
		return " WHERE p.name = ?", []any{pc.name}
	}
	return "", nil
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.R.QueryContext(r.Context(), `SELECT id, name, title, description, color, position, created_at
		FROM projects ORDER BY position, id`)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	list := []*Project{}
	for rows.Next() {
		p := &Project{}
		if err := rows.Scan(&p.ID, &p.Name, &p.Title, &p.Description, &p.Color, &p.Position, &p.CreatedAt); err != nil {
			rows.Close()
			s.fail(w, r, err)
			return
		}
		list = append(list, p)
	}
	rows.Close()
	me := principal(r)
	out := []*Project{}
	for _, p := range list {
		if !canSeeProject(me, p.Name) {
			continue
		}
		if err := s.fillProject(r.Context(), s.st.R, principal(r), p); err != nil {
			s.fail(w, r, err)
			return
		}
		out = append(out, p)
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	name := project(r)
	if !canSeeProject(principal(r), name) {
		s.authorize(w, r, auth.PermRead, projectResource(name), "")
		return
	}
	p, err := getProject(r.Context(), s.st.R, name)
	if err == nil {
		err = s.fillProject(r.Context(), s.st.R, principal(r), p)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, p)
}

type projectInput struct {
	Name        *string   `json:"name"`
	Title       *string   `json:"title"`
	Description *string   `json:"description"`
	Color       *string   `json:"color"`
	Position    *int      `json:"position"`
	Envs        *[]string `json:"envs"` // create only; default dev, staging, prod
}

func (in *projectInput) validate() error {
	if in.Title != nil && len(*in.Title) > 80 {
		return errStatus(400, "title is too long (max 80)")
	}
	if in.Description != nil && len(*in.Description) > 500 {
		return errStatus(400, "description is too long (max 500)")
	}
	if in.Color != nil && !colorRe.MatchString(*in.Color) {
		return errStatus(400, "color must be #rrggbb")
	}
	return nil
}

// slugify turns "My Shop API" into "my-shop-api".
func slugify(t string) string {
	var b strings.Builder
	dash := false
	for _, c := range strings.ToLower(strings.TrimSpace(t)) {
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			b.WriteRune(c)
			dash = false
		case b.Len() > 0 && !dash:
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.TrimSuffix(b.String(), "-")
	if len(out) > 48 {
		out = strings.TrimSuffix(out[:48], "-")
	}
	return out
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	var in projectInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := in.validate(); err != nil {
		s.fail(w, r, err)
		return
	}
	title := ""
	if in.Title != nil {
		title = strings.TrimSpace(*in.Title)
	}
	name := ""
	if in.Name != nil {
		name = *in.Name
	} else {
		name = slugify(title)
	}
	if title == "" {
		title = name
	}
	if !projectNameRe.MatchString(name) {
		problem(w, 400, "project name must be lowercase letters, digits and dashes (max 48)")
		return
	}
	envs := []struct{ Name, Color string }{}
	if in.Envs != nil {
		for _, e := range *in.Envs {
			if !envNameRe.MatchString(e) {
				problem(w, 400, "environment name must be lowercase letters, digits and dashes (max 32)")
				return
			}
			color := ""
			for _, d := range defaultEnvs {
				if d.Name == e {
					color = d.Color
				}
			}
			envs = append(envs, struct{ Name, Color string }{e, color})
		}
	} else {
		envs = append(envs, defaultEnvs...)
	}
	if !s.authorize(w, r, auth.PermAdmin, projectResource(name), "") {
		return
	}
	var out *Project
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		pos := 0
		_ = tx.QueryRowContext(r.Context(), "SELECT COALESCE(MAX(position), 0) + 1 FROM projects").Scan(&pos)
		desc, color := "", ""
		if in.Description != nil {
			desc = *in.Description
		}
		if in.Color != nil {
			color = *in.Color
		}
		now := store.Now()
		res, err := tx.ExecContext(r.Context(), `INSERT INTO projects(name, title, description, color, position, created_at)
			VALUES(?,?,?,?,?,?)`, name, title, desc, color, pos, now)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return errStatus(409, "a project called %q already exists", name)
			}
			return err
		}
		id, _ := res.LastInsertId()
		names := []string{}
		for i, e := range envs {
			if _, err := tx.ExecContext(r.Context(), `INSERT INTO environments(project_id, name, color, protected, position, created_at)
				VALUES(?,?,?,?,?,?)`, id, e.Name, e.Color, e.Name == "prod", i+1, now); err != nil {
				if strings.Contains(err.Error(), "UNIQUE") {
					return errStatus(400, "environment %q is listed twice", e.Name)
				}
				return err
			}
			names = append(names, e.Name)
		}
		e := s.ev(r, "project.create", projectResource(name), "")
		e.Detail = map[string]any{"title": title, "environments": names}
		if err := s.audit.LogTx(r.Context(), tx, e); err != nil {
			return err
		}
		if out, err = getProject(r.Context(), tx, name); err != nil {
			return err
		}
		return s.fillProject(r.Context(), tx, principal(r), out)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, out)
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	name := project(r)
	var in projectInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if in.Name != nil && *in.Name != name {
		problem(w, 400, "a project's short name cannot change (it is part of URLs and access rules); change its title instead")
		return
	}
	if err := in.validate(); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.authorize(w, r, auth.PermAdmin, projectResource(name), "") {
		return
	}
	var out *Project
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		p, err := getProject(r.Context(), tx, name)
		if err != nil {
			return err
		}
		changes := map[string]any{}
		if in.Title != nil && strings.TrimSpace(*in.Title) != p.Title {
			p.Title = strings.TrimSpace(*in.Title)
			if p.Title == "" {
				p.Title = p.Name
			}
			changes["title"] = p.Title
		}
		if in.Description != nil && *in.Description != p.Description {
			p.Description, changes["description"] = *in.Description, true
		}
		if in.Color != nil && *in.Color != p.Color {
			p.Color, changes["color"] = *in.Color, *in.Color
		}
		if in.Position != nil {
			p.Position = *in.Position
		}
		if _, err := tx.ExecContext(r.Context(), "UPDATE projects SET title = ?, description = ?, color = ?, position = ? WHERE id = ?",
			p.Title, p.Description, p.Color, p.Position, p.ID); err != nil {
			return err
		}
		out = p
		if err := s.fillProject(r.Context(), tx, principal(r), p); err != nil {
			return err
		}
		if len(changes) == 0 {
			return nil
		}
		e := s.ev(r, "project.update", projectResource(name), "")
		e.Detail = map[string]any{"changes": changes}
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	name := project(r)
	if !s.authorize(w, r, auth.PermAdmin, projectResource(name), "") {
		return
	}
	if r.URL.Query().Get("confirm") != name {
		problem(w, 400, "deleting a project removes all its environments, configs and collections; pass ?confirm=<name>")
		return
	}
	err := s.st.Tx(r.Context(), func(tx *store.Tx) error {
		p, err := getProject(r.Context(), tx, name)
		if err != nil {
			return err
		}
		var n int
		_ = tx.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM projects").Scan(&n)
		if n <= 1 {
			return errStatus(400, "this is the only project; create another one first")
		}
		var prot int
		_ = tx.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM environments WHERE project_id = ? AND protected = 1", p.ID).Scan(&prot)
		reason := r.URL.Query().Get("reason")
		if prot > 0 && reason == "" {
			return errStatus(400, "%s has protected environments: a reason is required", name)
		}
		if _, err := tx.ExecContext(r.Context(), "DELETE FROM projects WHERE id = ?", p.ID); err != nil {
			return err
		}
		e := s.ev(r, "project.delete", projectResource(name), "")
		e.Reason = reason
		return s.audit.LogTx(r.Context(), tx, e)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(204)
}
