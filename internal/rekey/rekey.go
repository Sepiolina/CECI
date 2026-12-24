// Package rekey moves a database from one master key to another. Only the
// wrapped data keys change: the records they encrypt stay as they are.
package rekey

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strings"

	"ceci/internal/crypto"
	"ceci/internal/store"
)

// PendingSuffix marks a new master key file that is not in use yet, next to
// the one it is about to replace.
const PendingSuffix = ".new"

// sealed is a column of wrapped data keys. aad formats the key columns into
// the path the record was sealed with; it has to match the code that seals
// (a mismatch makes Rewrap fail, it cannot lose data).
type sealed struct {
	table, dek string
	key        []string
	aad        string
}

var sealedColumns = []sealed{
	{"config_versions", "dek", []string{"file_id", "version"}, "config/%d/%d"},
	{"kv", "dek", []string{"coll_id", "key"}, "kv/%d/%s"},
	{"change_requests", "dek", []string{"id"}, "change-request/%d"},
	{"totp", "dek", []string{"principal_id"}, "totp/%d"},
	{"certificates", "dek", []string{"name"}, "certkey/%s"},
	{"acme_accounts", "dek", []string{"name"}, "acmeacct/%s"},
	{"acme_solvers", "secret_dek", []string{"name"}, "acmesolver/%s"},
	{"signing_keys", "dek", []string{"kid"}, "signing_keys/%s"},
}

// sealedSettings are the settings stored as "hex(ciphertext):hex(data key)",
// sealed with their own name as the path.
var sealedSettings = []string{"master_key_check", "notify_settings"}

var sealedValue = regexp.MustCompile(`^[0-9a-f]{32,}:[0-9a-f]{32,}$`)

// Opens reports whether kr is the master key of the database.
func Opens(ctx context.Context, q store.Querier, kr *crypto.Keyring) (bool, error) {
	const k = "master_key_check"
	_, dek, err := loadSetting(ctx, q, k)
	if err != nil {
		return false, err
	}
	return kr.Unwraps(dek, []byte(k)), nil
}

// Rewrap wraps every data key in the database with to instead of from, and
// returns how many there were. It checks each one again before returning. On
// any error the caller must roll tx back: a record that from does not open,
// or encrypted data this package does not know about, is never skipped.
func Rewrap(ctx context.Context, tx *store.Tx, from, to *crypto.Keyring) (int, error) {
	if err := checkKnown(ctx, tx); err != nil {
		return 0, err
	}
	n := 0
	for _, c := range sealedColumns {
		rows, err := c.load(ctx, tx)
		if err != nil {
			return 0, err
		}
		q := fmt.Sprintf("UPDATE %s SET %s = ? WHERE %s = ?", c.table, c.dek, strings.Join(c.key, " = ? AND "))
		for _, r := range rows {
			w, err := from.Rewrap(to, r.dek, r.aad)
			if err != nil {
				return 0, fmt.Errorf("%s: this record does not open with the current master key (%s)", r.aad, from.ID())
			}
			if _, err := tx.ExecContext(ctx, q, append([]any{w}, r.key...)...); err != nil {
				return 0, err
			}
		}
		n += len(rows)
	}
	for _, k := range sealedSettings {
		ct, dek, err := loadSetting(ctx, tx, k)
		if err == store.ErrNotFound {
			continue
		}
		if err != nil {
			return 0, err
		}
		w, err := from.Rewrap(to, dek, []byte(k))
		if err != nil {
			return 0, fmt.Errorf("settings/%s: this record does not open with the current master key (%s)", k, from.ID())
		}
		if err := store.SetSetting(ctx, tx, k, fmt.Sprintf("%x:%x", ct, w)); err != nil {
			return 0, err
		}
		n++
	}
	got, err := verify(ctx, tx, to)
	if err != nil {
		return 0, err
	}
	if got != n {
		return 0, fmt.Errorf("internal error: changed %d records but found %d", n, got)
	}
	return n, nil
}

// verify reads every data key back and opens it with kr.
func verify(ctx context.Context, q store.Querier, kr *crypto.Keyring) (int, error) {
	n := 0
	for _, c := range sealedColumns {
		rows, err := c.load(ctx, q)
		if err != nil {
			return 0, err
		}
		for _, r := range rows {
			if !kr.Unwraps(r.dek, r.aad) {
				return 0, fmt.Errorf("%s: does not open with master key %s", r.aad, kr.ID())
			}
		}
		n += len(rows)
	}
	for _, k := range sealedSettings {
		_, dek, err := loadSetting(ctx, q, k)
		if err == store.ErrNotFound {
			continue
		}
		if err != nil {
			return 0, err
		}
		if !kr.Unwraps(dek, []byte(k)) {
			return 0, fmt.Errorf("settings/%s: does not open with master key %s", k, kr.ID())
		}
		n++
	}
	return n, nil
}

type row struct {
	key      []any
	dek, aad []byte
}

// load reads the wrapped data keys, without the records. Rows without one
// (plain collections, certificates without a stored key, retired signing
// keys) are left out.
func (c sealed) load(ctx context.Context, q store.Querier) ([]row, error) {
	rs, err := q.QueryContext(ctx, fmt.Sprintf("SELECT %s, %s FROM %s WHERE length(%[2]s) > 0", strings.Join(c.key, ", "), c.dek, c.table))
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []row
	for rs.Next() {
		r := row{key: make([]any, len(c.key))}
		dst := make([]any, 0, len(c.key)+1)
		for i := range r.key {
			dst = append(dst, &r.key[i])
		}
		if err := rs.Scan(append(dst, &r.dek)...); err != nil {
			return nil, err
		}
		r.aad = fmt.Appendf(nil, c.aad, r.key...)
		out = append(out, r)
	}
	return out, rs.Err()
}

func loadSetting(ctx context.Context, q store.Querier, k string) (ct, dek []byte, err error) {
	v, err := store.GetSetting(ctx, q, k)
	if err != nil {
		return nil, nil, err
	}
	if _, err := fmt.Sscanf(v, "%x:%x", &ct, &dek); err != nil {
		return nil, nil, fmt.Errorf("settings/%s is damaged: %w", k, err)
	}
	return ct, dek, nil
}

// checkKnown refuses a database with encrypted data that sealedColumns and
// sealedSettings do not list: it would be unreadable under the new key.
func checkKnown(ctx context.Context, q store.Querier) error {
	known := map[string]bool{}
	for _, c := range sealedColumns {
		known[c.table+"."+c.dek] = true
	}
	for _, k := range sealedSettings {
		known["settings/"+k] = true
	}
	var unknown []string
	rs, err := q.QueryContext(ctx, `SELECT m.name || '.' || c.name FROM sqlite_master m, pragma_table_info(m.name) c
		WHERE m.type = 'table' AND c.name LIKE '%dek'`)
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		var name string
		if err := rs.Scan(&name); err != nil {
			return err
		}
		if !known[name] {
			unknown = append(unknown, name)
		}
	}
	if err := rs.Err(); err != nil {
		return err
	}
	ss, err := q.QueryContext(ctx, "SELECT k, v FROM settings")
	if err != nil {
		return err
	}
	defer ss.Close()
	for ss.Next() {
		var k string
		var v []byte
		if err := ss.Scan(&k, &v); err != nil {
			return err
		}
		if !known["settings/"+k] && sealedValue.Match(bytes.TrimSpace(v)) {
			unknown = append(unknown, "settings/"+k)
		}
	}
	if err := ss.Err(); err != nil {
		return err
	}
	if len(unknown) > 0 {
		return fmt.Errorf("internal error: encrypted data this command does not know about (%s), so nothing was changed", strings.Join(unknown, ", "))
	}
	return nil
}
