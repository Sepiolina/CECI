package certs

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"io/fs"
	"net"
	"strings"
	"text/template"
	"time"

	"ceci/internal/audit"
	ccrypto "ceci/internal/crypto"
	"ceci/internal/pki"
	"ceci/internal/store"
)

// Files is a certificate laid out as the files a service needs.
type Files struct {
	Cert      []byte // leaf
	Key       []byte // may be nil
	Chain     []byte // intermediates
	CA        []byte // root (may be nil for imported certs without a root)
	FullChain []byte // leaf + intermediates
}

// FilesFor lays out c; withKey decrypts the stored key.
func (m *Manager) FilesFor(c *Cert, withKey bool) (*Files, error) {
	leaf, err := c.Leaf()
	if err != nil {
		return nil, err
	}
	f := &Files{Cert: pki.EncodeCerts(leaf)}
	var inters, roots []*x509.Certificate
	for _, cc := range c.Chain() {
		if bytes.Equal(cc.RawIssuer, cc.RawSubject) {
			roots = append(roots, cc)
		} else {
			inters = append(inters, cc)
		}
	}
	if len(roots) == 0 && c.Source == "issued" {
		root, _ := m.issuer()
		roots = append(roots, root.Cert)
	}
	f.Chain = pki.EncodeCerts(inters...)
	f.CA = pki.EncodeCerts(roots...)
	f.FullChain = pki.EncodeCerts(append([]*x509.Certificate{leaf}, inters...)...)
	if withKey {
		if f.Key, err = m.KeyPEM(c); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// ServiceURL is the address services should use to reach CECI over mTLS.
func (m *Manager) ServiceURL() string {
	if m.cfg.MTLSListen != "" {
		host, port, err := net.SplitHostPort(m.cfg.MTLSListen)
		if err == nil {
			if host == "" || host == "0.0.0.0" || host == "::" {
				host = "localhost"
				if len(m.cfg.TLS.Hosts) > 0 {
					host = m.cfg.TLS.Hosts[0]
				}
			}
			return "https://" + net.JoinHostPort(host, port)
		}
	}
	if m.cfg.PublicURL != "" {
		return strings.TrimRight(m.cfg.PublicURL, "/")
	}
	scheme := "http"
	if m.cfg.TLS.CertFile != "" || m.cfg.TLS.Internal {
		scheme = "https"
	}
	return scheme + "://" + m.cfg.Listen
}

// Zip builds the downloadable bundle: PEM files, a PKCS#12 file, a README
// and connection examples.
func (m *Manager) Zip(c *Cert) ([]byte, string, error) {
	f, err := m.FilesFor(c, true)
	if err != nil {
		return nil, "", err
	}
	leaf, _ := c.Leaf()
	key, err := pki.ParseKey(f.Key)
	if err != nil {
		return nil, "", err
	}
	chainCerts, _ := pki.ParseCerts(append(append([]byte{}, f.Chain...), f.CA...))
	p12pw := ccrypto.RandomToken(12)
	p12, err := pki.PKCS12(key, leaf, chainCerts, p12pw)
	if err != nil {
		return nil, "", err
	}
	data := map[string]any{
		"Name": c.Name, "Service": c.Service, "Profile": c.Profile, "Server": m.ServiceURL(),
		"NotAfter": time.UnixMilli(c.NotAfter).UTC().Format("2006-01-02 15:04 UTC"), "Serial": c.Serial,
		"P12Password": p12pw, "Fingerprint": pki.FormatFingerprint(pki.Fingerprint(m.mustRoot())),
		"Client": c.Profile != pki.ProfileServer, "ServerCert": c.Profile != pki.ProfileClient,
		"Names":  strings.Join(append(append([]string{}, c.Info.DNS...), c.Info.IPs...), ", "),
		"Issued": c.Source == "issued",
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, body []byte, mode uint32) error {
		h := &zip.FileHeader{Name: c.Name + "/" + name, Method: zip.Deflate, Modified: time.Now()}
		h.SetMode(fs.FileMode(mode))
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		_, err = w.Write(body)
		return err
	}
	files := []struct {
		name string
		body []byte
		mode uint32
	}{
		{"cert.pem", f.Cert, 0o644}, {"key.pem", f.Key, 0o600}, {"chain.pem", f.Chain, 0o644},
		{"fullchain.pem", f.FullChain, 0o644}, {"ca.pem", f.CA, 0o644}, {"bundle.p12", p12, 0o600},
	}
	for _, fl := range files {
		if len(fl.body) == 0 {
			continue
		}
		if err := add(fl.name, fl.body, fl.mode); err != nil {
			return nil, "", err
		}
	}
	for _, t := range bundleTemplates {
		if t.when != nil && !t.when(data) {
			continue
		}
		var out bytes.Buffer
		if err := t.tpl.Execute(&out, data); err != nil {
			return nil, "", err
		}
		mode := uint32(0o644)
		if strings.HasSuffix(t.name, ".sh") {
			mode = 0o755
		}
		if err := add(t.name, out.Bytes(), mode); err != nil {
			return nil, "", err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), c.Name + ".zip", nil
}

func (m *Manager) mustRoot() *x509.Certificate {
	root, _ := m.issuer()
	return root.Cert
}

// ---- one-time download links ----

const downloadTTL = 10 * time.Minute

// CreateDownload returns a single-use link token for the bundle (valid 10 minutes).
func (m *Manager) CreateDownload(ctx context.Context, ev audit.Event, ref string) (string, int64, error) {
	c, err := m.Get(ctx, ref)
	if err != nil {
		return "", 0, err
	}
	if !c.HasKey {
		return "", 0, errf(409, "the private key of %s is not stored on CECI, so there is no bundle to download; renew or re-issue it", c.Name)
	}
	tok := ccrypto.RandomToken(24)
	now := store.Now()
	exp := now + downloadTTL.Milliseconds()
	err = m.st.Tx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO cert_downloads(token_hash, cert_id, serial, expires_at, created_by, created_at)
			VALUES(?,?,?,?,?,?)`, ccrypto.SHA256Hex([]byte(tok)), c.ID, c.Serial, exp, ev.ActorName, now); err != nil {
			return err
		}
		ev.Action, ev.Resource = "cert.download_link", c.Resource()
		ev.Detail = merge(ev.Detail, map[string]any{"serial": c.Serial, "expires_in": "10m"})
		return m.audit.LogTx(ctx, tx, ev)
	})
	return tok, exp, err
}

// Download redeems a link token and returns the zip. The link works once.
func (m *Manager) Download(ctx context.Context, ev audit.Event, tok string) ([]byte, string, error) {
	var body []byte
	var fname string
	err := m.st.Tx(ctx, func(tx *store.Tx) error {
		var certID, exp int64
		var serial, by string
		var used *int64
		err := tx.QueryRowContext(ctx, "SELECT cert_id, serial, expires_at, used_at, created_by FROM cert_downloads WHERE token_hash = ?",
			ccrypto.SHA256Hex([]byte(tok))).Scan(&certID, &serial, &exp, &used, &by)
		if err != nil || used != nil || exp < store.Now() {
			return errf(410, "this download link is invalid, expired or was already used; create a new one in CECI")
		}
		c, err := m.get(ctx, tx, fmt.Sprint(certID))
		if err != nil {
			return err
		}
		if c.Serial != serial {
			return errf(410, "the certificate was renewed after this link was created; create a new link")
		}
		if body, fname, err = m.Zip(c); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE cert_downloads SET used_at = ?, used_ip = ? WHERE token_hash = ?",
			store.Now(), ev.IP, ccrypto.SHA256Hex([]byte(tok))); err != nil {
			return err
		}
		ev.Action, ev.Resource, ev.ActorName, ev.ActorKind, ev.AuthMethod = "cert.download", c.Resource(), "link:"+by, "link", "download_link"
		ev.Detail = merge(ev.Detail, map[string]any{"serial": c.Serial})
		if err := m.audit.LogTx(ctx, tx, ev); err != nil {
			return err
		}
		return dropKeyIfDone(ctx, tx, c.ID)
	})
	return body, fname, err
}

// dropKeyIfDone forgets the private key of a keep_key=false certificate once
// nothing needs it: no file bindings and no unused, unexpired download link.
func dropKeyIfDone(ctx context.Context, tx *store.Tx, certID int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE certificates SET key_enc = NULL, dek = NULL WHERE id = ? AND keep_key = 0
		AND key_enc IS NOT NULL AND source = 'issued'
		AND NOT EXISTS(SELECT 1 FROM cert_bindings b WHERE b.cert_id = certificates.id)
		AND NOT EXISTS(SELECT 1 FROM cert_downloads d WHERE d.cert_id = certificates.id AND d.used_at IS NULL AND d.expires_at > ?)`,
		certID, store.Now())
	return err
}

// sweepKeys applies dropKeyIfDone to every certificate and removes old links.
func (m *Manager) sweepKeys(ctx context.Context) {
	err := m.st.Tx(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT id FROM certificates WHERE keep_key = 0 AND key_enc IS NOT NULL")
		if err != nil {
			return err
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
			if err := dropKeyIfDone(ctx, tx, id); err != nil {
				return err
			}
		}
		cut := store.Now() - 7*day.Milliseconds()
		if _, err := tx.ExecContext(ctx, "DELETE FROM cert_downloads WHERE expires_at < ?", cut); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM enroll_tokens WHERE expires_at < ? AND used_at IS NULL", cut)
		return err
	})
	if err != nil {
		m.log.Warn("certificate key sweep failed", "err", err)
	}
}

// ---- bundle templates ----

type bundleTemplate struct {
	name string
	when func(map[string]any) bool
	tpl  *template.Template
}

func isClient(d map[string]any) bool { return d["Client"] == true }
func isServer(d map[string]any) bool { return d["ServerCert"] == true }

func tpl(name, body string) *template.Template { return template.Must(template.New(name).Parse(body)) }

var bundleTemplates = []bundleTemplate{
	{"README.md", nil, tpl("readme", `# {{.Name}}

Certificate bundle downloaded from CECI.

| | |
|---|---|
| Profile | {{.Profile}} |
{{- if .Service}}
| Service identity | ceci://svc/{{.Service}} |
{{- end}}
{{- if .Names}}
| Names | {{.Names}} |
{{- end}}
| Serial | {{.Serial}} |
| Expires | {{.NotAfter}} |
| CECI (mTLS) | {{.Server}} |
| CECI CA fingerprint | {{.Fingerprint}} |

## Files

- cert.pem: the certificate
- key.pem: the private key. Keep it secret (chmod 600). Delete this zip after installing.
- chain.pem: the intermediate CA
- fullchain.pem: cert.pem + chain.pem (what most servers want as "certificate")
- ca.pem: the root CA. Trust this to verify CECI and other services.
- bundle.p12: everything in PKCS#12 form. Password: {{.P12Password}}
{{if .Client}}
## Calling CECI with this certificate

    curl --cert cert.pem --key key.pem --cacert ca.pem {{.Server}}/v1/envs/prod/configs/app.env?format=dotenv

See examples/ for curl, Node.js, Python and Go.
{{end}}{{if .ServerCert}}
## Serving with this certificate

See examples/nginx.conf. Use fullchain.pem as the certificate and key.pem as the key.
{{end}}
## Renewing
{{if .Issued}}
Renew in the CECI web app (Certificates → {{.Name}} → Renew) and download again, or
bind the certificate to a directory on the CECI host so it is written and renewed automatically.
{{else}}
Replace it in the CECI web app when you have a new one.
{{end}}`)},
	{"examples/curl.sh", isClient, tpl("curl", `#!/bin/sh
# Read a config from CECI over mTLS. Run from the bundle directory.
set -eu
cd "$(dirname "$0")/.."
curl --fail --silent --show-error \
  --cert cert.pem --key key.pem --cacert ca.pem \
  "{{.Server}}/v1/envs/${CECI_ENV:-prod}/configs/${CECI_CONFIG:-app.env}?format=dotenv"
`)},
	{"examples/node.js", isClient, tpl("node", `// Read a config from CECI over mTLS (Node 18+). Run: node examples/node.js
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const dir = path.join(__dirname, '..');

const agent = new https.Agent({
  cert: fs.readFileSync(path.join(dir, 'cert.pem')),
  key: fs.readFileSync(path.join(dir, 'key.pem')),
  ca: fs.readFileSync(path.join(dir, 'ca.pem')),
});

const env = process.env.CECI_ENV || 'prod';
const name = process.env.CECI_CONFIG || 'app.env';
https.get('{{.Server}}/v1/envs/' + env + '/configs/' + encodeURIComponent(name) + '?format=json', { agent }, (res) => {
  let body = '';
  res.on('data', (c) => (body += c));
  res.on('end', () => {
    if (res.statusCode !== 200) throw new Error('CECI ' + res.statusCode + ': ' + body);
    console.log(JSON.parse(body));
  });
});
`)},
	{"examples/python.py", isClient, tpl("python", `"""Read a config from CECI over mTLS. Needs: pip install requests"""
import os
import pathlib
import requests

d = pathlib.Path(__file__).resolve().parent.parent
env = os.environ.get("CECI_ENV", "prod")
name = os.environ.get("CECI_CONFIG", "app.env")
r = requests.get(
    f"{{.Server}}/v1/envs/{env}/configs/{name}",
    params={"format": "json"},
    cert=(d / "cert.pem", d / "key.pem"),
    verify=d / "ca.pem",
    timeout=10,
)
r.raise_for_status()
print(r.json())
`)},
	{"examples/main.go", isClient, tpl("go", `// Read a config from CECI over mTLS. Run: go run examples/main.go
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io/fs"
	"io"
	"net/http"
	"os"
)

func main() {
	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		panic(err)
	}
	caPEM, err := os.ReadFile("ca.pem")
	if err != nil {
		panic(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{cert}, RootCAs: roots, MinVersion: tls.VersionTLS12}}}

	resp, err := client.Get("{{.Server}}/v1/envs/prod/configs/app.env?format=dotenv")
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(resp.Status)
	fmt.Println(string(body))
}
`)},
	{"examples/nginx.conf", isServer, tpl("nginx", `# Serve HTTPS with this certificate. Optionally require client certificates
# issued by the same CECI CA (mTLS between your services).
server {
    listen 443 ssl;
    server_name {{.Names}};

    ssl_certificate     /etc/ssl/{{.Name}}/fullchain.pem;
    ssl_certificate_key /etc/ssl/{{.Name}}/key.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    # mTLS: accept only clients with a certificate from CECI
    # ssl_client_certificate /etc/ssl/{{.Name}}/ca.pem;
    # ssl_verify_client on;

    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
`)},
}
