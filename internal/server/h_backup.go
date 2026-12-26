package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"ceci/internal/audit"
	"ceci/internal/auth"
	"ceci/internal/backup"
	"ceci/internal/store"
)

const backupResource = "settings/backup"

// handleListBackups shows the backup schedule, the last result and the copies.
func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, backupResource, "") {
		return
	}
	if s.backups == nil {
		problem(w, 404, "backups are not available in this mode")
		return
	}
	files, err := s.backups.List()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"status": s.backups.Status(r.Context()), "files": files})
}

// handleRunBackup makes a backup now.
func (s *Server) handleRunBackup(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, backupResource, "") {
		return
	}
	if s.backups == nil {
		problem(w, 404, "backups are not available in this mode")
		return
	}
	// A large database takes longer than the server's write timeout, and the
	// backup is worth finishing when the browser tab is closed meanwhile.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	f, err := s.backups.RunNow(context.WithoutCancel(r.Context()), s.ev(r, "", "", ""))
	if err != nil {
		problem(w, 500, "backup failed: "+err.Error())
		return
	}
	writeJSON(w, 201, f)
}

// backupOwner lets only owners through: a backup holds every project. It
// returns the audit event to log when the action is done.
func (s *Server) backupOwner(w http.ResponseWriter, r *http.Request, action, what string, detail map[string]any) (audit.Event, bool) {
	ev := s.ev(r, action, "database", "")
	if !s.authorize(w, r, auth.PermAdmin, backupResource, "") {
		return ev, false
	}
	ev.Detail = mergeDetail(ev.Detail, detail)
	if !principal(r).IsOwner() {
		s.metrics.deny("permission")
		ev.Outcome, ev.Reason = audit.OutcomeDeny, "not an owner"
		s.audit.Log(r.Context(), ev)
		problem(w, 403, "only an owner can "+what)
		return ev, false
	}
	if s.backups == nil {
		problem(w, 404, "backups are not available in this mode")
		return ev, false
	}
	return ev, true
}

// handleNewBackupPassword makes a password for the backups in the folder. It
// changes nothing: the client sends it back once the owner has saved it.
func (s *Server) handleNewBackupPassword(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.backupOwner(w, r, "system.backup.password", "set the backup password", nil); !ok {
		return
	}
	pw, id, err := backup.NewPassword()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"password": pw, "id": id})
}

// handleSetBackupPassword encrypts backups from now on. Only the public half
// of the password is stored.
func (s *Server) handleSetBackupPassword(w http.ResponseWriter, r *http.Request) {
	ev, ok := s.backupOwner(w, r, "system.backup.password", "set the backup password", map[string]any{"change": "set"})
	if !ok {
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	p, err := s.backups.SetPassword(r.Context(), in.Password)
	if err != nil {
		problem(w, 400, err.Error())
		return
	}
	ev.Detail["password_id"] = p.ID
	s.audit.Log(r.Context(), ev)
	writeJSON(w, 200, p)
}

// handleClearBackupPassword makes new backups without a password again.
func (s *Server) handleClearBackupPassword(w http.ResponseWriter, r *http.Request) {
	ev, ok := s.backupOwner(w, r, "system.backup.password", "remove the backup password", map[string]any{"change": "removed"})
	if !ok {
		return
	}
	if err := s.backups.ClearPassword(r.Context()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit.Log(r.Context(), ev)
	w.WriteHeader(204)
}

// handleDownloadBackup sends one backup, encrypted with the password in the
// body. One that already has the backup password is sent as it is. It is a
// POST so that the password stays out of URLs and logs.
func (s *Server) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	ev, ok := s.backupOwner(w, r, "system.backup.download", "download a backup", map[string]any{"file": name})
	if !ok {
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	f, info, err := s.backups.Open(name)
	if errors.Is(err, store.ErrNotFound) {
		problem(w, 404, "this backup is not in the folder any more")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer f.Close()
	if !info.Protected && len(in.Password) < backup.MinPassword {
		problem(w, 400, fmt.Sprintf("the password must be at least %d characters", backup.MinPassword))
		return
	}
	file := info.Name
	if !info.Protected {
		file += backup.ProtectedExt
	}

	// Recorded before the first byte leaves, so no copy goes out unrecorded.
	ev.Detail["bytes"] = info.Bytes
	s.audit.Log(r.Context(), ev)
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, file))
	h.Set("Cache-Control", "no-store")
	err = func() error {
		out := &slowWriter{w: w, rc: http.NewResponseController(w)}
		if info.Protected { // it already opens only with the backup password
			_, err := io.Copy(out, f)
			return err
		}
		enc, err := backup.Protect(out, in.Password)
		if err != nil {
			return err
		}
		if _, err := io.Copy(enc, f); err != nil {
			return err
		}
		return enc.Close()
	}()
	if err != nil {
		s.log.Warn("backup download did not finish", "file", info.Name, "err", err)
		panic(http.ErrAbortHandler) // cut the connection, so the browser reports a failed download
	}
}

// slowWriter gives every write its own deadline: a large download may take
// longer than the server's write timeout, but not stand still for that long.
type slowWriter struct {
	w  io.Writer
	rc *http.ResponseController
}

func (s *slowWriter) Write(b []byte) (int, error) {
	_ = s.rc.SetWriteDeadline(time.Now().Add(time.Minute))
	return s.w.Write(b)
}
