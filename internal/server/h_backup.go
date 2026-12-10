package server

import (
	"net/http"

	"ceci/internal/auth"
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
