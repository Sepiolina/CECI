package pack

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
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

// isTarGz tells the two archive formats apart by file name.
func isTarGz(name string) bool {
	name = strings.ToLower(name)
	return strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tgz")
}

// ArchiveStem is an archive's path without .zip, .tar.gz or .tgz.
func ArchiveStem(p string) string {
	if strings.HasSuffix(strings.ToLower(p), ".tar.gz") {
		return p[:len(p)-len(".tar.gz")]
	}
	return strings.TrimSuffix(p, filepath.Ext(p))
}

// archiveWriter adds entries to a zip or a tar.gz. The writer that add returns
// is valid until the next add.
type archiveWriter interface {
	add(name string, mode os.FileMode, size int64) (io.Writer, error)
	Close() error
}

type zipArchive struct{ *zip.Writer }

func (z zipArchive) add(name string, mode os.FileMode, _ int64) (io.Writer, error) {
	h := &zip.FileHeader{Name: name, Modified: time.Now()}
	if !mode.IsDir() {
		h.Method = zip.Deflate
	}
	h.SetMode(mode)
	return z.CreateHeader(h)
}

type tarArchive struct {
	*tar.Writer
	gz *gzip.Writer
}

func (t tarArchive) add(name string, mode os.FileMode, size int64) (io.Writer, error) {
	h := &tar.Header{Typeflag: tar.TypeReg, Name: name, Size: size, Mode: int64(mode.Perm()), ModTime: time.Now().Truncate(time.Second),
		Uname: "root", Gname: "root"}
	if mode.IsDir() {
		h.Typeflag, h.Size = tar.TypeDir, 0
	}
	return t.Writer, t.WriteHeader(h)
}

func (t tarArchive) Close() error { return errors.Join(t.Writer.Close(), t.gz.Close()) }

// packDir writes base/name (a folder) to out as an archive whose root is
// name/, with the permissions of releaseMode. The name of out picks the
// format: .tar.gz or .tgz, otherwise zip.
func packDir(base, name, out string) ([]string, error) {
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return nil, err
	}
	tmp := out + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return nil, err
	}
	var aw archiveWriter = zipArchive{zip.NewWriter(f)}
	if isTarGz(out) {
		gz := gzip.NewWriter(f)
		aw = tarArchive{tar.NewWriter(gz), gz}
	}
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
		mode := releaseMode(strings.TrimPrefix(strings.TrimPrefix(rel, name), "/"), d.IsDir())
		if d.IsDir() {
			_, err = aw.add(rel+"/", mode, 0)
			return err
		}
		w, err := aw.add(rel, mode, info.Size())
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
		err = aw.Close()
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

// readArchive calls fn for every file and folder in a zip or tar.gz.
// Returning io.EOF from fn stops early without an error.
func readArchive(p string, fn func(name string, mode os.FileMode, r io.Reader) error) error {
	err := func() error {
		if isTarGz(p) {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			gz, err := gzip.NewReader(f)
			if err != nil {
				return err
			}
			tr := tar.NewReader(gz)
			for {
				h, err := tr.Next()
				if err != nil {
					return err // io.EOF at the end
				}
				if err := fn(h.Name, h.FileInfo().Mode(), tr); err != nil {
					return err
				}
			}
		}
		zr, err := zip.OpenReader(p)
		if err != nil {
			return err
		}
		defer zr.Close()
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			err = fn(f.Name, f.Mode(), rc)
			rc.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}()
	if err == io.EOF {
		return nil
	}
	return err
}

// Unpack extracts a release into dir, refusing paths that escape it and
// anything that is not a plain file or folder.
func Unpack(archive, dir string) error {
	return readArchive(archive, func(name string, mode os.FileMode, r io.Reader) error {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if !strings.HasPrefix(p, filepath.Clean(dir)+string(os.PathSeparator)) || !(mode.IsDir() || mode.IsRegular()) {
			return fmt.Errorf("%s: %w", name, os.ErrPermission)
		}
		if mode.IsDir() {
			return os.MkdirAll(p, 0o755)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		perm := mode.Perm()
		if perm == 0 {
			perm = 0o644
		}
		w, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
		if err != nil {
			return err
		}
		_, err = io.Copy(w, r)
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		if err == io.EOF { // io.EOF means "stop" to readArchive
			err = io.ErrUnexpectedEOF
		}
		return err
	})
}

// ReadInfo reads CECI/release.json from a release.
func ReadInfo(archive string) (*releaseInfo, error) {
	var ri *releaseInfo
	err := readArchive(archive, func(name string, _ os.FileMode, r io.Reader) error {
		if name != "CECI/release.json" {
			return nil
		}
		b, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		ri = &releaseInfo{}
		if err := json.Unmarshal(b, ri); err != nil {
			return err
		}
		return io.EOF
	})
	if err == nil && ri == nil {
		err = errors.New("this is not a CECI release (it has no CECI/release.json)")
	}
	return ri, err
}
