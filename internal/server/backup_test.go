package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ceci/internal/backup"
	"ceci/internal/crypto"
)

func TestBackups(t *testing.T) {
	c, a, env := setupFull(t)
	c.must(201, "PUT", "/v1/envs/dev/configs/app.env", map[string]any{"content": "A=1\n"})

	// Make four backups; keep is 3, so the oldest goes.
	for i := 0; i < 4; i++ {
		f := c.must(201, "POST", "/v1/backups", nil)
		if f["bytes"].(float64) <= 0 {
			t.Fatalf("empty backup: %v", f)
		}
		time.Sleep(1100 * time.Millisecond) // file names hold the second
	}
	res := c.must(200, "GET", "/v1/backups", nil)
	files := res["files"].([]any)
	if len(files) != 3 {
		t.Fatalf("keep 3: got %d files", len(files))
	}
	st := res["status"].(map[string]any)
	if st["last_ok"] != true || st["schedule"] != "" || st["last_file"] != files[0].(map[string]any)["name"] {
		t.Fatalf("status: %v", st)
	}
	// Each copy is a sound database made with this master key.
	newest := filepath.Join(env.cfg.Backup.Dir, files[0].(map[string]any)["name"].(string))
	if err := backup.Verify(context.Background(), newest); err != nil {
		t.Fatal(err)
	}
	if err := backup.CheckKey(context.Background(), newest, a.Keyring); err != nil {
		t.Fatal(err)
	}
	other, _ := crypto.NewKeyring(crypto.RandomBytes(32))
	if err := backup.CheckKey(context.Background(), newest, other); err == nil {
		t.Fatal("a backup passed the check with another master key")
	}
	// Not a database at all.
	junk := filepath.Join(t.TempDir(), "junk.db")
	os.WriteFile(junk, []byte("not sqlite"), 0o600)
	if err := backup.Verify(context.Background(), junk); err == nil {
		t.Fatal("junk passed the check")
	}

	// Only instance admins.
	pr := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "proj-admin",
		"bindings": []map[string]string{{"role": "admin", "scope": "proj/default/**"}}})
	tok := c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": pr["id"], "name": "t"})
	pa := &client{t: t, base: c.base, hc: &http.Client{}, token: tok["token"].(string)}
	pa.must(403, "GET", "/v1/backups", nil)
	pa.must(403, "POST", "/v1/backups", nil)

	// Downloads are encrypted with the chosen password, for owners only.
	const pw = "a-long-backup-password"
	name := files[0].(map[string]any)["name"].(string)
	dl := "/v1/backups/" + name + "/download"
	code, hdr, body := c.do("POST", dl, map[string]any{"password": pw}, nil)
	if code != 200 || !strings.Contains(hdr.Get("Content-Disposition"), name+".age") {
		t.Fatalf("download: %d %v", code, hdr)
	}
	enc, dec := filepath.Join(t.TempDir(), "dl.db.age"), filepath.Join(t.TempDir(), "dl.db")
	os.WriteFile(enc, body, 0o600)
	if err := backup.Unprotect(enc, dec, pw); err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile(newest)
	if got, _ := os.ReadFile(dec); len(want) == 0 || !bytes.Equal(got, want) {
		t.Fatal("the downloaded backup differs from the one in the folder")
	}
	c.must(400, "POST", dl, map[string]any{"password": "short"})
	c.must(400, "POST", dl, map[string]any{})
	os.WriteFile(filepath.Join(env.cfg.Backup.Dir, "secret.txt"), []byte("x"), 0o600)
	for _, n := range []string{"ceci-none.db", "secret.txt", "..%2Fmaster.key", "..%2Fceci.db"} {
		c.must(404, "POST", "/v1/backups/"+n+"/download", map[string]any{"password": pw})
	}
	pa.must(403, "POST", dl, map[string]any{"password": pw})
	// An admin of the whole instance can list backups but is not an owner.
	ad := c.must(201, "POST", "/v1/principals", map[string]any{"kind": "service", "name": "all-admin",
		"bindings": []map[string]string{{"role": "admin", "scope": "**"}}})
	tok = c.must(201, "POST", "/v1/tokens", map[string]any{"principal_id": ad["id"], "name": "t"})
	aa := &client{t: t, base: c.base, hc: &http.Client{}, token: tok["token"].(string)}
	aa.must(200, "GET", "/v1/backups", nil)
	aa.must(403, "POST", dl, map[string]any{"password": pw})
	dls := c.must(200, "GET", "/v1/audit?action=system.backup.download", nil)["items"].([]any)
	if len(dls) != 2 { // the download and the refused admin
		t.Fatalf("downloads in the audit log: %v", dls)
	}
	if b, _ := json.Marshal(dls); bytes.Contains(b, []byte(pw)) || !bytes.Contains(b, []byte(name)) {
		t.Fatalf("audit detail: %s", b)
	}

	// A failing backup is recorded and shows on the dashboard numbers.
	os.RemoveAll(env.cfg.Backup.Dir)
	os.WriteFile(env.cfg.Backup.Dir, []byte("a file where the folder should be"), 0o600)
	c.must(500, "POST", "/v1/backups", nil)
	stats := c.must(200, "GET", "/v1/stats", nil)
	if b := stats["backup"].(map[string]any); b["last_ok"] != false || b["last_error"] == "" {
		t.Fatalf("failed backup not reported: %v", b)
	}
	au := c.must(200, "GET", "/v1/audit?action=system.backup", nil)
	if n := len(au["items"].([]any)); n != 7 { // the filter is a prefix: 5 backups and the 2 download events above
		t.Fatalf("backups in the audit log: %d, want 7", n)
	}
}
