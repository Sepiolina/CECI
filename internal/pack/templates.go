package pack

import (
	"bytes"
	"embed"
	"os"
	"path/filepath"
	"strings"
	"text/template"
)

//go:embed templates/*.tmpl
var tmplFS embed.FS

// tmplData is what the templates see.
type tmplData struct {
	*Options
	Listen, MTLSListen, URL, MTLSURL, Exe, TargetLabel, Sep string
	LowPort                                                 bool
}

type outFile struct {
	tmpl, name string
	mode       os.FileMode
	crlf       bool
}

// files lists what a release contains for the options.
func files(o *Options) []outFile {
	win := o.OS == "windows"
	out := []outFile{
		{"ceci.yaml.tmpl", "ceci.yaml", 0o644, win},
		{"env.tmpl", ".env", 0o600, win},
		{"START-HERE.txt.tmpl", "START-HERE.txt", 0o644, win},
	}
	if win {
		out = append(out, outFile{"start.bat.tmpl", "start.bat", 0o644, true}, outFile{"start.ps1.tmpl", "start.ps1", 0o644, true},
			outFile{"check.bat.tmpl", "check.bat", 0o644, true})
	} else {
		out = append(out, outFile{"start.sh.tmpl", "start.sh", 0o755, false}, outFile{"check.sh.tmpl", "check.sh", 0o755, false})
	}
	switch o.Runner {
	case RunPM2:
		out = append(out, outFile{"ecosystem.config.js.tmpl", "ecosystem.config.js", 0o644, win})
	case RunSystemd:
		out = append(out, outFile{"ceci.service.tmpl", "ceci.service", 0o644, false},
			outFile{"install-service.sh.tmpl", "install-service.sh", 0o755, false})
	case RunWinService:
		out = append(out, outFile{"install-service.bat.tmpl", "install-service.bat", 0o644, true},
			outFile{"remove-service.bat.tmpl", "remove-service.bat", 0o644, true})
	}
	return out
}

func targetLabel(o *Options) string {
	for _, t := range Targets {
		if t.OS == o.OS && t.Arch == o.Arch {
			return t.Label
		}
	}
	return o.OS + "/" + o.Arch
}

// Render returns the content of every generated file (used by writeTemplates and tests).
func Render(o *Options) (map[string][]byte, error) {
	t, err := template.ParseFS(tmplFS, "templates/*.tmpl")
	if err != nil {
		return nil, err
	}
	d := tmplData{Options: o, Listen: o.Listen(), MTLSListen: o.MTLSListen(), URL: o.URL(), MTLSURL: o.MTLSURL(),
		Exe: o.Exe(), TargetLabel: targetLabel(o), Sep: "/", LowPort: o.Port < 1024 || (o.MTLSPort > 0 && o.MTLSPort < 1024)}
	if o.OS == "windows" {
		d.Sep = `\`
	}
	out := map[string][]byte{}
	for _, f := range files(o) {
		var b bytes.Buffer
		if err := t.ExecuteTemplate(&b, f.tmpl, d); err != nil {
			return nil, err
		}
		s := b.String()
		if f.crlf {
			s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
		}
		out[f.name] = []byte(s)
	}
	return out, nil
}

func writeTemplates(dir string, o Options) (int, error) {
	content, err := Render(&o)
	if err != nil {
		return 0, err
	}
	for _, f := range files(&o) {
		if err := os.WriteFile(filepath.Join(dir, f.name), content[f.name], f.mode); err != nil {
			return 0, err
		}
		// WriteFile does not change the mode of an existing file; be explicit.
		if err := os.Chmod(filepath.Join(dir, f.name), f.mode); err != nil {
			return 0, err
		}
	}
	info := releaseInfo{OS: o.OS, Arch: o.Arch, Runner: o.Runner, Version: o.Version, URL: o.URL(), MTLSURL: o.MTLSURL(),
		Listen: o.Listen(), MTLSListen: o.MTLSListen(), Prefilled: o.Seed, Admin: o.Admin}
	if err := info.write(dir); err != nil {
		return 0, err
	}
	return len(files(&o)) + 1, nil
}
