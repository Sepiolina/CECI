package pack

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"

	"ceci/internal/app"
	"ceci/internal/config"
	"ceci/internal/crypto"
	"ceci/internal/server"
)

// Secrets are what a pre-filled release needs to hand over outside the zip.
type Secrets struct {
	Admin, Password string
	CAFingerprint   string
	Projects        []string
	Apps            []AppSecret
}

type AppSecret struct {
	App
	Token   string
	CertDir string // inside CECI/, e.g. certs/shop
}

// Text is the content of CECI-secrets.txt.
func (s *Secrets) Text(o *Options) string {
	var b strings.Builder
	fmt.Fprintf(&b, "CECI secrets for the release %s\n", filepath.Base(o.Out))
	fmt.Fprintf(&b, "Keep this file private and away from the zip. Delete it once you have stored these somewhere safe.\n\n")
	fmt.Fprintf(&b, "Web app:   %s\n", o.URL())
	fmt.Fprintf(&b, "User:      %s\nPassword:  %s\n", s.Admin, s.Password)
	fmt.Fprintf(&b, "CA fingerprint (for `ceci enroll --ca-fingerprint`):\n  %s\n", s.CAFingerprint)
	for _, a := range s.Apps {
		fmt.Fprintf(&b, "\nApp %s (project %s, environment %s)\n", a.Name, a.Project, a.Env)
		fmt.Fprintf(&b, "  Token:        %s\n", a.Token)
		fmt.Fprintf(&b, "  Certificate:  CECI/%s/ (cert.pem, key.pem, ca.pem)\n", a.CertDir)
	}
	return b.String()
}

// seed creates the data folder in dir/data the way `ceci init` would, then
// uses CECI's own API (in-process) to add projects and connect apps.
func seed(ctx context.Context, dir string, o *Options) (*Secrets, error) {
	data := filepath.Join(dir, "data")
	cfg := config.Default()
	cfg.DataDir = data
	cfg.MasterKey = "file:" + filepath.Join(data, "master.key")
	cfg.Inject.AllowedDirs = []string{filepath.Join(data, "out")}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := crypto.GenerateKEKFile(filepath.Join(data, "master.key")); err != nil {
		return nil, err
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := app.Open(ctx, cfg, log)
	if err != nil {
		return nil, err
	}
	defer a.Close()
	if o.Password != "" && len(o.Password) < 10 {
		return nil, fmt.Errorf("the admin password must be at least 10 characters")
	}
	_, pw, err := a.Bootstrap(ctx, o.Admin, o.Password)
	if err != nil {
		return nil, err
	}
	sec := &Secrets{Admin: o.Admin, Password: pw}
	cm, err := a.Certs(ctx)
	if err != nil {
		return nil, err
	}
	sec.CAFingerprint = cm.CAInfo().Fingerprint
	srv, err := server.New(server.Deps{Config: cfg, Store: a.Store, Keyring: a.Keyring, Audit: a.Audit, Certs: cm, Log: log, Version: "cecipack"})
	if err != nil {
		return nil, err
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	c := &apiClient{base: ts.URL}
	c.hc.Jar, _ = cookiejar.New(nil)
	var me struct {
		CSRF string `json:"csrf"`
	}
	if err := c.call("POST", "/v1/auth/login", map[string]string{"username": o.Admin, "password": pw}, &me); err != nil {
		return nil, fmt.Errorf("sign in: %w", err)
	}
	c.csrf = me.CSRF

	for _, p := range o.Projects {
		if p == "default" {
			continue
		}
		if err := c.call("POST", "/v1/projects", map[string]any{"name": p, "title": p}, nil); err != nil {
			return nil, fmt.Errorf("project %s: %w", p, err)
		}
		sec.Projects = append(sec.Projects, p)
	}

	ca, err := c.raw("GET", "/pki/ca.pem")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "certs", "ca.pem"), ca, 0o644); err != nil {
		return nil, err
	}

	for _, ap := range o.Apps {
		scope := fmt.Sprintf("proj/%s/env/%s/**", ap.Project, ap.Env)
		var pr struct {
			ID int64 `json:"id"`
		}
		if err := c.call("POST", "/v1/principals", map[string]any{"kind": "service", "name": ap.Name,
			"bindings": []map[string]string{{"role": "service", "scope": scope}}}, &pr); err != nil {
			return nil, fmt.Errorf("app %s: %w", ap.Name, err)
		}
		var tok struct {
			Token string `json:"token"`
		}
		if err := c.call("POST", "/v1/tokens", map[string]any{"principal_id": pr.ID, "name": ap.Project + "/" + ap.Env,
			"scopes": []string{scope + ":read", scope + ":reveal"}}, &tok); err != nil {
			return nil, fmt.Errorf("token for %s: %w", ap.Name, err)
		}
		if err := c.call("POST", "/v1/certs/issue", map[string]any{"name": ap.Name, "profile": "client", "service": ap.Name}, nil); err != nil {
			return nil, fmt.Errorf("certificate for %s: %w", ap.Name, err)
		}
		cert, err := cm.Get(ctx, ap.Name)
		if err != nil {
			return nil, err
		}
		f, err := cm.FilesFor(cert, true)
		if err != nil {
			return nil, err
		}
		rel := filepath.ToSlash(filepath.Join("certs", ap.Name))
		cd := filepath.Join(dir, "certs", ap.Name)
		if err := os.MkdirAll(cd, 0o755); err != nil {
			return nil, err
		}
		for name, content := range map[string][]byte{"cert.pem": f.Cert, "fullchain.pem": f.FullChain, "chain.pem": f.Chain, "ca.pem": f.CA} {
			if err := os.WriteFile(filepath.Join(cd, name), content, 0o644); err != nil {
				return nil, err
			}
		}
		if err := os.WriteFile(filepath.Join(cd, "key.pem"), f.Key, 0o600); err != nil {
			return nil, err
		}
		sec.Apps = append(sec.Apps, AppSecret{App: ap, Token: tok.Token, CertDir: rel})
	}
	return sec, nil
}

// apiClient is a tiny JSON client for CECI's API.
type apiClient struct {
	base, csrf, token string
	hc                http.Client
}

func (c *apiClient) do(method, path string, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	return c.hc.Do(req)
}

func (c *apiClient) call(method, path string, body, out any) error {
	resp, err := c.do(method, path, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		var p struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(b, &p)
		if p.Detail == "" {
			p.Detail = strings.TrimSpace(string(b))
		}
		return fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, p.Detail)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func (c *apiClient) raw(method, path string) ([]byte, error) {
	resp, err := c.do(method, path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s %s: %d", method, path, resp.StatusCode)
	}
	return b, nil
}
