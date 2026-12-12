package tokens

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"ceci/internal/auth"
	"ceci/internal/config"
	"ceci/internal/store"
)

// Audience is a downstream service tokens can be minted for, with the
// ceiling of what such a token can carry (RFC-005 section 3.3).
type Audience struct {
	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	Project        string   `json:"project"` // "" = any project
	MaxTTL         string   `json:"max_ttl"`
	ScopeCeiling   []string `json:"scope_ceiling"`
	FeatureCeiling []string `json:"feature_ceiling"`
	RequireMTLS    bool     `json:"require_mtls"`
	CreatedBy      string   `json:"created_by"`
	CreatedAt      int64    `json:"created_at"`

	maxTTL    time.Duration
	projectID *int64
}

// MaxTTLDuration is the audience's token lifetime cap.
func (a *Audience) MaxTTLDuration() time.Duration { return a.maxTTL }

// Limits on audiences and on what a mint request may name.
const (
	MaxListEntries = 64
	MinAudienceTTL = time.Minute
)

var (
	audienceNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	featureRe      = regexp.MustCompile(`^feature(:[a-z0-9][a-z0-9._-]{0,62}){1,4}$`)
)

// ValidAudienceName reports whether s can name an audience (and so be a
// URL path segment and an aud claim).
func ValidAudienceName(s string) bool { return audienceNameRe.MatchString(s) }

// ValidFeature reports whether s is an entitlement like "feature:gigi:runtime".
func ValidFeature(s string) bool { return featureRe.MatchString(s) }

// FeatureResource maps "feature:gigi:runtime" to the RBAC resource
// "feature/gigi/runtime" (RFC-005 section 6.3).
func FeatureResource(f string) string {
	b := []byte(f)
	for i := range b {
		if b[i] == ':' {
			b[i] = '/'
		}
	}
	return string(b)
}

// ceilingPerms are the permissions a token scope may carry downstream.
var ceilingPerms = map[auth.Perm]bool{auth.PermRead: true, auth.PermReveal: true, auth.PermWrite: true, auth.PermAdmin: true}

// Normalize validates a and fills defaults. It does not check that the
// project exists.
func (a *Audience) Normalize() error {
	if !ValidAudienceName(a.Name) {
		return errors.New("name: 1-63 characters a-z 0-9 . _ - starting with a letter or digit")
	}
	if a.MaxTTL == "" {
		a.MaxTTL = "15m"
	}
	d, err := config.ParseDuration(a.MaxTTL)
	if err != nil {
		return fmt.Errorf("max_ttl: %v", err)
	}
	a.maxTTL = time.Duration(d)
	if a.maxTTL < MinAudienceTTL || a.maxTTL > MaxTTL {
		return fmt.Errorf("max_ttl must be between %s and %s", MinAudienceTTL, MaxTTL)
	}
	if a.ScopeCeiling == nil {
		a.ScopeCeiling = []string{"**:read"}
	}
	if len(a.ScopeCeiling) > MaxListEntries || len(a.FeatureCeiling) > MaxListEntries {
		return fmt.Errorf("at most %d entries per ceiling", MaxListEntries)
	}
	for i, s := range a.ScopeCeiling {
		s = auth.NormalizeScope(s)
		sc, ok := auth.ParseScope(s)
		if !ok || !ceilingPerms[sc.Perm] || len(s) > 256 {
			return fmt.Errorf("scope_ceiling: %q is not glob:perm with perm read, reveal, write or admin", s)
		}
		a.ScopeCeiling[i] = s
	}
	if a.FeatureCeiling == nil {
		a.FeatureCeiling = []string{}
	}
	for _, f := range a.FeatureCeiling {
		if !ValidFeature(f) {
			return fmt.Errorf("feature_ceiling: %q is not like feature:gigi:runtime", f)
		}
	}
	return nil
}

// Ceiling returns the parsed scope ceiling.
func (a *Audience) Ceiling() []auth.Scope {
	out := []auth.Scope{}
	for _, s := range a.ScopeCeiling {
		if sc, ok := auth.ParseScope(s); ok {
			out = append(out, sc)
		}
	}
	return out
}

const audienceCols = `a.id, a.name, COALESCE(p.name, ''), a.max_ttl_ms, a.scope_ceiling, a.feature_ceiling, a.require_mtls,
	a.created_by, a.created_at, a.project_id FROM token_audiences a LEFT JOIN projects p ON p.id = a.project_id`

func scanAudience(sc interface{ Scan(...any) error }) (Audience, error) {
	var a Audience
	var ttl int64
	var sj, fj string
	var mtls int
	err := sc.Scan(&a.ID, &a.Name, &a.Project, &ttl, &sj, &fj, &mtls, &a.CreatedBy, &a.CreatedAt, &a.projectID)
	if err != nil {
		return a, err
	}
	a.maxTTL = time.Duration(ttl) * time.Millisecond
	a.MaxTTL = config.FormatDuration(a.maxTTL)
	a.RequireMTLS = mtls != 0
	if json.Unmarshal([]byte(sj), &a.ScopeCeiling) != nil || a.ScopeCeiling == nil {
		a.ScopeCeiling = []string{}
	}
	if json.Unmarshal([]byte(fj), &a.FeatureCeiling) != nil || a.FeatureCeiling == nil {
		a.FeatureCeiling = []string{}
	}
	return a, nil
}

// ListAudiences returns every audience by name.
func ListAudiences(ctx context.Context, q store.Querier) ([]Audience, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+audienceCols+" ORDER BY a.name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Audience{}
	for rows.Next() {
		a, err := scanAudience(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetAudience returns one audience, or store.ErrNotFound.
func GetAudience(ctx context.Context, q store.Querier, name string) (Audience, error) {
	a, err := scanAudience(q.QueryRowContext(ctx, "SELECT "+audienceCols+" WHERE a.name = ?", name))
	if errors.Is(err, sql.ErrNoRows) {
		return a, store.ErrNotFound
	}
	return a, err
}

// ErrNoProject means the audience names a project that does not exist.
var ErrNoProject = errors.New("no such project")

func projectID(ctx context.Context, q store.Querier, name string) (*int64, error) {
	if name == "" {
		return nil, nil
	}
	var id int64
	err := q.QueryRowContext(ctx, "SELECT id FROM projects WHERE name = ?", name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoProject
	}
	return &id, err
}

// SaveAudience inserts a (create) or replaces the row named a.Name (update).
// a must be normalized.
func SaveAudience(ctx context.Context, tx *store.Tx, a *Audience, create bool) error {
	pid, err := projectID(ctx, tx, a.Project)
	if err != nil {
		return err
	}
	sj, _ := json.Marshal(a.ScopeCeiling)
	fj, _ := json.Marshal(a.FeatureCeiling)
	mtls := 0
	if a.RequireMTLS {
		mtls = 1
	}
	if create {
		a.CreatedAt = store.Now()
		res, err := tx.ExecContext(ctx, `INSERT INTO token_audiences(name, project_id, max_ttl_ms, scope_ceiling, feature_ceiling,
			require_mtls, created_by, created_at) VALUES(?,?,?,?,?,?,?,?)`, a.Name, pid, a.maxTTL.Milliseconds(), string(sj), string(fj),
			mtls, a.CreatedBy, a.CreatedAt)
		if err != nil {
			return err
		}
		a.ID, err = res.LastInsertId()
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE token_audiences SET project_id = ?, max_ttl_ms = ?, scope_ceiling = ?, feature_ceiling = ?,
		require_mtls = ? WHERE name = ?`, pid, a.maxTTL.Milliseconds(), string(sj), string(fj), mtls, a.Name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// DeleteAudience removes an audience. Tokens already minted for it stay
// valid until they expire.
func DeleteAudience(ctx context.Context, tx *store.Tx, name string) error {
	res, err := tx.ExecContext(ctx, "DELETE FROM token_audiences WHERE name = ?", name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}
