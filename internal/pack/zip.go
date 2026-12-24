package pack

import (
	"archive/zip"
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// releaseInfo is CECI/release.json: what the release was made for (read by cecipack test).
type releaseInfo struct {
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Runner     string `json:"runner"`
	Version    string `json:"version"`
	URL        string `json:"url"`
	MTLSURL    string `json:"mtls_url,omitempty"`
	Listen     string `json:"listen"`
	MTLSListen string `json:"mtls_listen"`
	Prefilled  bool   `json:"prefilled"`
	Admin      string `json:"admin"`
	Made       string `json:"made"`
}

func (r releaseInfo) write(dir string) error {
	r.Made = time.Now().UTC().Format(time.RFC3339)
	b, _ := json.MarshalIndent(r, "", "  ")
	return os.WriteFile(filepath.Join(dir, "release.json"), append(b, '\n'), 0o644)
}

// releaseMode is the Unix permission of a file or folder in a release; rel is
// its path inside the CECI folder. It goes by name, not by the mode on disk:
// Windows has no executable bit, and the staging folder is private to the
// person who builds, so the 'ceci' service user could not open it.
func releaseMode(rel string, dir bool) os.FileMode {
	base := path.Base(rel)
	private := rel == "data" || strings.HasPrefix(rel, "data/")
	switch {
	case dir && private:
		return os.ModeDir | 0o700
	case dir:
		return os.ModeDir | 0o755
	case private, rel == ".env", base == "key.pem":
		return 0o600
	case rel == "ceci", path.Ext(rel) == ".sh":
		return 0o755
	}
	return 0o644
}

// zipDir writes base/name (a folder) to out as a zip whose root is name/,
// with the permissions of releaseMode.
func zipDir(base, name, out string) ([]string, error) {
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return nil, err
	}
	tmp := out + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return nil, err
	}
	zw := zip.NewWriter(f)
	var names []string
	err = filepath.WalkDir(filepath.Join(base, name), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(base, p)
		rel = filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		h, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		h.Name = rel
		h.SetMode(releaseMode(strings.TrimPrefix(strings.TrimPrefix(rel, name), "/"), d.IsDir()))
		h.Modified = time.Now()
		if d.IsDir() {
			h.Name += "/"
			_, err = zw.CreateHeader(h)
			return err
		}
		h.Method = zip.Deflate
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		src, err := os.Open(p)
		if err != nil {
			return err
		}
		defer src.Close()
		if _, err := io.Copy(w, src); err != nil {
			return err
		}
		names = append(names, rel)
		return nil
	})
	if err == nil {
		err = zw.Close()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return nil, err
	}
	return names, os.Rename(tmp, out)
}

// Unzip extracts a release into dir, refusing paths that escape it.
func Unzip(zipPath, dir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, f := range zr.File {
		p := filepath.Join(dir, filepath.FromSlash(f.Name))
		if !strings.HasPrefix(p, filepath.Clean(dir)+string(os.PathSeparator)) {
			return os.ErrPermission
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(p, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		mode := f.Mode().Perm()
		if mode == 0 {
			mode = 0o644
		}
		w, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err == nil {
			_, err = io.Copy(w, rc)
			if cerr := w.Close(); err == nil {
				err = cerr
			}
		}
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// ReadInfo reads CECI/release.json from a release zip.
func ReadInfo(zipPath string) (*releaseInfo, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name == "CECI/release.json" {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			var ri releaseInfo
			return &ri, json.NewDecoder(rc).Decode(&ri)
		}
	}
	return nil, os.ErrNotExist
}
