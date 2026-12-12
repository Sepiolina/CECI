package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"ceci/internal/store"
)

// Custom roles (RFC-005 section 10.2). The built-in roles stay in the Go map
// Roles and always win; a custom role is a row in the roles table that names a
// subset of the seven perms. A principal's custom roles are resolved when the
// principal is loaded (loadPrincipal), in the same query snapshot as its
// bindings, so a change takes effect with the next request and needs no cache.

// AllPerms lists every perm in canonical order.
var AllPerms = []Perm{PermRead, PermReveal, PermWrite, PermAdmin, PermAudit, PermUse, PermSign}

var roleNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)

// MaxRoleDescription is the longest description a custom role may have.
const MaxRoleDescription = 200

// IsBuiltinRole reports whether name is one of the roles defined in code.
func IsBuiltinRole(name string) bool { _, ok := Roles[name]; return ok }

// BuiltinRoleNames lists the built-in roles in a fixed, readable order.
var BuiltinRoleNames = []string{"owner", "admin", "editor", "viewer", "service", "auditor", "signer"}

// CustomRole is a row of the roles table.
type CustomRole struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Perms       []Perm `json:"perms"`
	CreatedBy   string `json:"created_by"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedBy   string `json:"updated_by"`
	UpdatedAt   int64  `json:"updated_at"`
}

// ValidRoleName checks the name of a new custom role: the pattern, and that it
// is not (in any case) a built-in role.
func ValidRoleName(name string) error {
	if IsBuiltinRole(strings.ToLower(name)) {
		return fmt.Errorf("%q is a built-in role", name)
	}
	if !roleNameRe.MatchString(name) {
		return errors.New("role names are 2-32 characters: a lower-case letter, then lower-case letters, digits, '_' or '-'")
	}
	return nil
}

// ParsePerms validates a perm list for a custom role: not empty, only known
// perms. It returns the perms without duplicates, in canonical order.
func ParsePerms(in []string) ([]Perm, error) {
	if len(in) == 0 {
		return nil, errors.New("a role needs at least one perm")
	}
	set := map[Perm]bool{}
	for _, s := range in {
		p := Perm(s)
		if !slices.Contains(AllPerms, p) {
			return nil, fmt.Errorf("unknown perm %q (known: read, reveal, write, admin, audit, use, sign)", s)
		}
		set[p] = true
	}
	out := []Perm{}
	for _, p := range AllPerms {
		if set[p] {
			out = append(out, p)
		}
	}
	return out, nil
}

// GrantsAny reports whether perms contains any of want.
func GrantsAny(perms []Perm, want ...Perm) bool {
	for _, p := range perms {
		if slices.Contains(want, p) {
			return true
		}
	}
	return false
}

// decodePerms reads the stored perm list. Anything unexpected grants nothing
// (fail closed): an unknown perm is dropped, a broken list is empty.
func decodePerms(raw string) []Perm {
	var in []string
	if json.Unmarshal([]byte(raw), &in) != nil {
		return nil
	}
	out := []Perm{}
	for _, s := range in {
		if slices.Contains(AllPerms, Perm(s)) {
			out = append(out, Perm(s))
		}
	}
	return out
}

func encodePerms(perms []Perm) string {
	b, _ := json.Marshal(perms)
	return string(b)
}

// LoadRolePerms returns the perms of the custom roles among names. Built-in
// names and names without a row are left out (a binding to an unknown role
// grants nothing).
func LoadRolePerms(ctx context.Context, q store.Querier, names []string) (map[string][]Perm, error) {
	var custom []string
	for _, n := range names {
		if !IsBuiltinRole(n) && !slices.Contains(custom, n) {
			custom = append(custom, n)
		}
	}
	out := map[string][]Perm{}
	if len(custom) == 0 {
		return out, nil
	}
	list, _ := json.Marshal(custom)
	rows, err := q.QueryContext(ctx, "SELECT name, perms FROM roles WHERE name IN (SELECT value FROM json_each(?))", string(list))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, perms string
		if err := rows.Scan(&name, &perms); err != nil {
			return nil, err
		}
		if !IsBuiltinRole(name) {
			out[name] = decodePerms(perms)
		}
	}
	return out, rows.Err()
}

// PermsOfRole returns the perms of a built-in or custom role, read through q
// (e.g. inside a transaction). ok is false for an unknown role.
func PermsOfRole(ctx context.Context, q store.Querier, name string) (perms []Perm, ok bool, err error) {
	if p, ok := Roles[name]; ok {
		return p, true, nil
	}
	m, err := LoadRolePerms(ctx, q, []string{name})
	if err != nil {
		return nil, false, err
	}
	p, ok := m[name]
	return p, ok, nil
}

// GetRole reads one custom role.
func GetRole(ctx context.Context, q store.Querier, name string) (*CustomRole, error) {
	var r CustomRole
	var perms string
	err := q.QueryRowContext(ctx, `SELECT name, description, perms, created_by, created_at, updated_by, updated_at
		FROM roles WHERE name = ?`, name).Scan(&r.Name, &r.Description, &perms, &r.CreatedBy, &r.CreatedAt, &r.UpdatedBy, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Perms = decodePerms(perms)
	return &r, nil
}

// ListRoles returns the custom roles by name.
func ListRoles(ctx context.Context, q store.Querier) ([]CustomRole, error) {
	rows, err := q.QueryContext(ctx, `SELECT name, description, perms, created_by, created_at, updated_by, updated_at
		FROM roles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CustomRole{}
	for rows.Next() {
		var r CustomRole
		var perms string
		if err := rows.Scan(&r.Name, &r.Description, &perms, &r.CreatedBy, &r.CreatedAt, &r.UpdatedBy, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Perms = decodePerms(perms)
		out = append(out, r)
	}
	return out, rows.Err()
}

// InsertRole stores a new custom role. The caller validated name and perms.
func InsertRole(ctx context.Context, tx *store.Tx, r CustomRole) error {
	if err := ValidRoleName(r.Name); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO roles(name, description, perms, created_by, created_at, updated_by, updated_at)
		VALUES(?,?,?,?,?,?,?)`, r.Name, r.Description, encodePerms(r.Perms), r.CreatedBy, r.CreatedAt, r.UpdatedBy, r.UpdatedAt)
	return err
}

// UpdateRole changes a custom role's description and perms.
func UpdateRole(ctx context.Context, tx *store.Tx, r CustomRole) error {
	res, err := tx.ExecContext(ctx, "UPDATE roles SET description = ?, perms = ?, updated_by = ?, updated_at = ? WHERE name = ?",
		r.Description, encodePerms(r.Perms), r.UpdatedBy, r.UpdatedAt, r.Name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteRole removes a custom role. The caller checked that nothing binds it.
func DeleteRole(ctx context.Context, tx *store.Tx, name string) error {
	res, err := tx.ExecContext(ctx, "DELETE FROM roles WHERE name = ?", name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RoleBinding is a stored binding of a role, with the principal that holds it.
type RoleBinding struct {
	Principal string `json:"principal"`
	Kind      string `json:"kind"`
	Scope     string `json:"scope"`
	Source    string `json:"source"` // "" (own) or "group"
}

// BindingsOfRole lists the stored bindings of role.
func BindingsOfRole(ctx context.Context, q store.Querier, role string) ([]RoleBinding, error) {
	rows, err := q.QueryContext(ctx, `SELECT p.name, p.kind, b.scope, b.source FROM role_bindings b
		JOIN principals p ON p.id = b.principal_id WHERE b.role = ? ORDER BY p.name, b.scope`, role)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RoleBinding{}
	for rows.Next() {
		var b RoleBinding
		if err := rows.Scan(&b.Principal, &b.Kind, &b.Scope, &b.Source); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// RoleUseCounts returns how many stored bindings each role has.
func RoleUseCounts(ctx context.Context, q store.Querier) (map[string]int, error) {
	rows, err := q.QueryContext(ctx, "SELECT role, COUNT(*) FROM role_bindings GROUP BY role")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var r string
		var n int
		if err := rows.Scan(&r, &n); err != nil {
			return nil, err
		}
		out[r] = n
	}
	return out, rows.Err()
}
