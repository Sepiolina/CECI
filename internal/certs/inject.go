package certs

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"ceci/internal/audit"
	"ceci/internal/store"
)

// BindingConfig says where and how a certificate is written for a local service.
type BindingConfig struct {
	Dir     string `json:"dir"`
	Owner   string `json:"owner,omitempty"`    // user name or uid (needs CECI to run as root)
	Group   string `json:"group,omitempty"`    // group name or gid
	KeyMode string `json:"key_mode,omitempty"` // default 0600; set 0640 to let a group read the key
	Reload  string `json:"reload,omitempty"`   // shell command run after files change
}

// Binding is a stored file sink.
type Binding struct {
	ID            int64  `json:"id"`
	CertID        int64  `json:"cert_id"`
	Kind          string `json:"kind"`
	BindingConfig        // inline
	AppliedSerial string `json:"applied_serial"`
	AppliedAt     *int64 `json:"applied_at"`
	LastError     string `json:"last_error"`
	LastOutput    string `json:"last_output"`
	CreatedAt     int64  `json:"created_at"`
}

func (m *Manager) validateBinding(c *Cert, bc *BindingConfig) error {
	bc.Dir = strings.TrimSpace(bc.Dir)
	if bc.Dir == "" {
		return errf(400, "choose a directory")
	}
	if !filepath.IsAbs(bc.Dir) {
		return errf(400, "the directory must be an absolute path")
	}
	bc.Dir = filepath.Clean(bc.Dir)
	if !m.dirAllowed(bc.Dir) {
		return errf(400, "%s is outside the allowed directories (%s); add it to inject.allowed_dirs in ceci.yaml",
			bc.Dir, strings.Join(m.cfg.Inject.AllowedDirs, ", "))
	}
	if bc.KeyMode == "" {
		bc.KeyMode = "0600"
	}
	if mode, err := strconv.ParseUint(bc.KeyMode, 8, 32); err != nil || mode&^0o660 != 0 {
		return errf(400, "key_mode must be 0600, 0640 or 0660")
	}
	bc.Reload = strings.TrimSpace(bc.Reload)
	if bc.Reload != "" && !m.cfg.Inject.AllowHooks {
		return errf(400, "reload commands are disabled (inject.allow_hooks: false)")
	}
	if !c.HasKey {
		return errf(409, "the private key of %s is not stored on CECI, so it cannot be written to files", c.Name)
	}
	return nil
}

// dirAllowed reports whether dir is inside one of inject.allowed_dirs,
// resolving symlinks of the parts that already exist.
func (m *Manager) dirAllowed(dir string) bool {
	real := resolveExisting(dir)
	for _, base := range m.cfg.Inject.AllowedDirs {
		if within(base, dir) && within(resolveExisting(base), real) {
			return true
		}
	}
	return false
}

func within(base, p string) bool {
	rel, err := filepath.Rel(base, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// resolveExisting evaluates symlinks for the longest existing prefix of p.
func resolveExisting(p string) string {
	rest := ""
	for cur := p; ; cur = filepath.Dir(cur) {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
	}
}

func scanBinding(sc interface{ Scan(...any) error }) (*Binding, error) {
	b := &Binding{}
	var cfg string
	var at sql.NullInt64
	if err := sc.Scan(&b.ID, &b.CertID, &b.Kind, &cfg, &b.AppliedSerial, &at, &b.LastError, &b.LastOutput, &b.CreatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(cfg), &b.BindingConfig)
	if at.Valid {
		b.AppliedAt = &at.Int64
	}
	return b, nil
}

const bindingCols = "id, cert_id, kind, config, applied_serial, applied_at, last_error, last_output, created_at"

func (m *Manager) Bindings(ctx context.Context, certID int64) ([]*Binding, error) {
	rows, err := m.st.R.QueryContext(ctx, "SELECT "+bindingCols+" FROM cert_bindings WHERE cert_id = ? ORDER BY id", certID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Binding{}
	for rows.Next() {
		b, err := scanBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (m *Manager) binding(ctx context.Context, certID, id int64) (*Binding, error) {
	b, err := scanBinding(m.st.R.QueryRowContext(ctx, "SELECT "+bindingCols+" FROM cert_bindings WHERE id = ? AND cert_id = ?", id, certID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return b, err
}

// SaveBinding creates (id 0) or updates a binding, then writes the files.
func (m *Manager) SaveBinding(ctx context.Context, ev audit.Event, ref string, id int64, bc BindingConfig) (*Binding, error) {
	c, err := m.Get(ctx, ref)
	if err != nil {
		return nil, err
	}
	if err := m.validateBinding(c, &bc); err != nil {
		return nil, err
	}
	cj, _ := json.Marshal(bc)
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		if id == 0 {
			res, err := tx.ExecContext(ctx, "INSERT INTO cert_bindings(cert_id, kind, config, created_at) VALUES(?, 'file', ?, ?)",
				c.ID, string(cj), store.Now())
			if err != nil {
				return err
			}
			id, _ = res.LastInsertId()
			ev.Action = "cert.binding.create"
		} else {
			res, err := tx.ExecContext(ctx, "UPDATE cert_bindings SET config = ?, applied_serial = '' WHERE id = ? AND cert_id = ?",
				string(cj), id, c.ID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return store.ErrNotFound
			}
			ev.Action = "cert.binding.update"
		}
		ev.Resource = c.Resource()
		ev.Detail = merge(ev.Detail, map[string]any{"binding_id": id, "dir": bc.Dir, "reload": bc.Reload, "owner": bc.Owner,
			"group": bc.Group, "key_mode": bc.KeyMode})
		return m.audit.LogTx(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	b, err := m.binding(ctx, c.ID, id)
	if err != nil {
		return nil, err
	}
	m.apply(ctx, c, b, true)
	return m.binding(ctx, c.ID, id)
}

func (m *Manager) DeleteBinding(ctx context.Context, ev audit.Event, ref string, id int64) error {
	c, err := m.Get(ctx, ref)
	if err != nil {
		return err
	}
	return m.st.Tx(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM cert_bindings WHERE id = ? AND cert_id = ?", id, c.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return store.ErrNotFound
		}
		ev.Action, ev.Resource = "cert.binding.delete", c.Resource()
		ev.Detail = merge(ev.Detail, map[string]any{"binding_id": id, "note": "files on disk are left in place"})
		if err := m.audit.LogTx(ctx, tx, ev); err != nil {
			return err
		}
		return dropKeyIfDone(ctx, tx, c.ID)
	})
}

// ApplyBinding rewrites one binding's files now (and runs its reload command).
func (m *Manager) ApplyBinding(ctx context.Context, ref string, id int64) (*Binding, error) {
	c, err := m.Get(ctx, ref)
	if err != nil {
		return nil, err
	}
	b, err := m.binding(ctx, c.ID, id)
	if err != nil {
		return nil, err
	}
	m.apply(ctx, c, b, true)
	return m.binding(ctx, c.ID, id)
}

// ApplyCert brings every binding of a certificate up to date.
func (m *Manager) ApplyCert(ctx context.Context, certID int64) {
	c, err := m.Get(ctx, fmt.Sprint(certID))
	if err != nil {
		return
	}
	bs, err := m.Bindings(ctx, certID)
	if err != nil {
		return
	}
	for _, b := range bs {
		m.apply(ctx, c, b, false)
	}
}

// reconcile checks every binding: files missing or different from the
// current certificate are rewritten.
func (m *Manager) reconcile(ctx context.Context) {
	rows, err := m.st.R.QueryContext(ctx, "SELECT DISTINCT cert_id FROM cert_bindings")
	if err != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		m.ApplyCert(ctx, id)
	}
}

type outFile struct {
	name string
	body []byte
	key  bool
}

func (m *Manager) apply(ctx context.Context, c *Cert, b *Binding, force bool) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	files, err := m.bindingFiles(c)
	changed := false
	output := ""
	if err == nil {
		changed, err = writeFiles(b.BindingConfig, files, force)
	}
	if err == nil && changed && b.Reload != "" {
		output, err = runHook(ctx, b, c)
	}
	if !changed && err == nil && b.AppliedSerial == c.Serial && b.LastError == "" {
		return // nothing to do, nothing to record
	}
	errText := ""
	if err != nil {
		errText = err.Error()
	}
	now := store.Now()
	ev := audit.Event{Action: "cert.binding.apply", Resource: c.Resource(), ActorName: "system", ActorKind: "system",
		Detail: map[string]any{"binding_id": b.ID, "dir": b.Dir, "serial": c.Serial, "changed": changed}}
	if err != nil {
		ev.Outcome, ev.Reason = audit.OutcomeError, truncate(errText, 300)
	}
	_ = m.st.Tx(ctx, func(tx *store.Tx) error {
		q := "UPDATE cert_bindings SET last_error = ?, applied_at = ?"
		args := []any{errText, now}
		if err == nil {
			q += ", applied_serial = ?"
			args = append(args, c.Serial)
		}
		if changed {
			q += ", last_output = ?"
			args = append(args, output)
		}
		if _, e := tx.ExecContext(ctx, q+" WHERE id = ?", append(args, b.ID)...); e != nil {
			return e
		}
		if changed || err != nil {
			return m.audit.LogTx(ctx, tx, ev)
		}
		return nil
	})
	if err != nil {
		m.log.Warn("certificate binding failed", "cert", c.Name, "dir", b.Dir, "err", err)
	}
}

func (m *Manager) bindingFiles(c *Cert) ([]outFile, error) {
	f, err := m.FilesFor(c, true)
	if err != nil {
		return nil, err
	}
	out := []outFile{{"cert.pem", f.Cert, false}, {"fullchain.pem", f.FullChain, false}, {"key.pem", f.Key, true}}
	if len(f.Chain) > 0 {
		out = append(out, outFile{"chain.pem", f.Chain, false})
	}
	if len(f.CA) > 0 {
		out = append(out, outFile{"ca.pem", f.CA, false})
	}
	return out, nil
}

// CertFiles is what WriteCertFiles writes; empty parts are skipped.
type CertFiles struct {
	Cert, Key, Chain, CA, FullChain []byte
}

// WriteCertFiles writes cert.pem, key.pem, fullchain.pem, chain.pem and
// ca.pem into bc.Dir the way file sinks do: atomically, only when changed,
// with bc's owner, group and key mode. It returns whether anything changed.
func WriteCertFiles(bc BindingConfig, f CertFiles, force bool) (bool, error) {
	if bc.KeyMode == "" {
		bc.KeyMode = "0600"
	}
	out := []outFile{{"cert.pem", f.Cert, false}, {"fullchain.pem", f.FullChain, false}}
	if len(f.Key) > 0 {
		out = append(out, outFile{"key.pem", f.Key, true})
	}
	if len(f.Chain) > 0 {
		out = append(out, outFile{"chain.pem", f.Chain, false})
	}
	if len(f.CA) > 0 {
		out = append(out, outFile{"ca.pem", f.CA, false})
	}
	return writeFiles(bc, out, force)
}

// BindingFileNames lists the files a binding writes, for the UI.
func BindingFileNames() []string {
	return []string{"cert.pem", "key.pem", "fullchain.pem", "chain.pem", "ca.pem"}
}

// writeFiles writes each file atomically (temp file + rename) when its
// content differs. It returns whether anything changed.
func writeFiles(bc BindingConfig, files []outFile, force bool) (bool, error) {
	uid, gid, err := lookupOwner(bc.Owner, bc.Group)
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(bc.Dir, 0o750); err != nil {
		return false, err
	}
	if uid >= 0 || gid >= 0 {
		if err := os.Chown(bc.Dir, uid, gid); err != nil {
			return false, fmt.Errorf("chown %s: %w (CECI must run as root to change owners)", bc.Dir, err)
		}
	}
	keyMode, _ := strconv.ParseUint(bc.KeyMode, 8, 32)
	type pending struct{ tmp, dst string }
	var todo []pending
	cleanup := func() {
		for _, p := range todo {
			os.Remove(p.tmp)
		}
	}
	for _, f := range files {
		dst := filepath.Join(bc.Dir, f.name)
		mode := os.FileMode(0o644)
		if f.key {
			mode = os.FileMode(keyMode)
		}
		if !force {
			if cur, err := os.ReadFile(dst); err == nil && bytes.Equal(cur, f.body) {
				if st, err := os.Stat(dst); err == nil && st.Mode().Perm() == mode {
					continue
				}
			}
		}
		tmp, err := os.CreateTemp(bc.Dir, "."+f.name+".*")
		if err != nil {
			cleanup()
			return false, err
		}
		todo = append(todo, pending{tmp.Name(), dst})
		if err := writeTemp(tmp, f.body, mode, uid, gid); err != nil {
			cleanup()
			return false, err
		}
	}
	for i, p := range todo {
		if err := replaceFile(p.tmp, p.dst); err != nil {
			for _, q := range todo[i:] {
				os.Remove(q.tmp)
			}
			return i > 0, err
		}
	}
	return len(todo) > 0, nil
}

// replaceFile renames tmp over dst. Windows refuses that while a program has
// dst open, for example to read its certificate, so it is tried for a while.
func replaceFile(tmp, dst string) error {
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(25 * time.Millisecond) {
		err := os.Rename(tmp, dst)
		if err == nil || runtime.GOOS != "windows" || time.Now().After(deadline) {
			return err
		}
	}
}

// writeTemp fills and closes tmp. Any error, a full disk for example, must stop
// the caller from renaming the file over the one in use.
func writeTemp(tmp *os.File, body []byte, mode os.FileMode, uid, gid int) error {
	defer tmp.Close() // after an error; closing twice is harmless
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if uid >= 0 || gid >= 0 {
		if err := os.Chown(tmp.Name(), uid, gid); err != nil {
			return fmt.Errorf("chown: %w (CECI must run as root to change owners)", err)
		}
	}
	return nil
}

func lookupOwner(owner, group string) (int, int, error) {
	uid, gid := -1, -1
	if owner != "" {
		if n, err := strconv.Atoi(owner); err == nil {
			uid = n
		} else if u, err := user.Lookup(owner); err == nil {
			uid, _ = strconv.Atoi(u.Uid)
		} else {
			return 0, 0, fmt.Errorf("unknown user %q", owner)
		}
	}
	if group != "" {
		if n, err := strconv.Atoi(group); err == nil {
			gid = n
		} else if g, err := user.LookupGroup(group); err == nil {
			gid, _ = strconv.Atoi(g.Gid)
		} else {
			return 0, 0, fmt.Errorf("unknown group %q", group)
		}
	}
	return uid, gid, nil
}

// runHook runs the binding's reload command with a timeout.
func runHook(ctx context.Context, b *Binding, c *Cert) (string, error) {
	return RunReload(ctx, b.Dir, b.Reload, "CECI_CERT_NAME="+c.Name, "CECI_CERT_DIR="+b.Dir, "CECI_CERT_SERIAL="+c.Serial)
}

// RunReload runs a reload command (sh -c, or cmd /C on Windows) in dir, with
// a 60 s timeout and extra environment variables. It returns its output.
func RunReload(ctx context.Context, dir, command string, env ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "cmd", "/C", command)
	} else {
		cmd = exec.CommandContext(ctx, "/bin/sh", "-c", command)
	}
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	text := truncate(strings.TrimSpace(string(out)), 4000)
	if ctx.Err() == context.DeadlineExceeded {
		return text, errors.New("reload command timed out after 60s")
	}
	if err != nil {
		return text, fmt.Errorf("reload command failed: %v", err)
	}
	return text, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
