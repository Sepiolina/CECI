package server

import (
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
	f, err := s.backups.RunNow(r.Context(), s.ev(r, "", "", ""))
	if err != nil {
		problem(w, 500, "backup failed: "+err.Error())
		return
	}
	writeJSON(w, 201, f)
}

// handleDownloadBackup sends one backup, encrypted with the password in the
// body. Owners only: a backup holds every project. It is a POST so that the
// password stays out of URLs and logs.
func (s *Server) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, auth.PermAdmin, backupResource, "") {
		return
	}
	name := chi.URLParam(r, "name")
	ev := s.ev(r, "system.backup.download", "database", "")
	ev.Detail = mergeDetail(ev.Detail, map[string]any{"file": name})
	if !principal(r).IsOwner() {
		s.metrics.deny("permission")
		ev.Outcome, ev.Reason = audit.OutcomeDeny, "not an owner"
		s.audit.Log(r.Context(), ev)
		problem(w, 403, "only an owner can download a backup")
		return
	}
	if s.backups == nil {
		problem(w, 404, "backups are not available in this mode")
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	if len(in.Password) < backup.MinPassword {
		problem(w, 400, fmt.Sprintf("the password must be at least %d characters", backup.MinPassword))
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

	// Recorded before the first byte leaves, so no copy goes out unrecorded.
	ev.Detail["bytes"] = info.Bytes
	s.audit.Log(r.Context(), ev)
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, info.Name+backup.ProtectedExt))
	h.Set("Cache-Control", "no-store")
	err = func() error {
		enc, err := backup.Protect(&slowWriter{w: w, rc: http.NewResponseController(w)}, in.Password)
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
