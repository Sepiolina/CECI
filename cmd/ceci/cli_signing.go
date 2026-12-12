package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"ceci/internal/pki"
)

// ---- ceci sign-cert ----

// cmdSignCert gets a short-lived signer certificate (RFC-005 section 7.5):
// the key is made here and never leaves this host.
func cmdSignCert(args []string) error {
	fs := flag.NewFlagSet("sign-cert", flag.ExitOnError)
	cf := addClientFlags(fs)
	proj := fs.String("project", os.Getenv("CECI_PROJECT"), "project to sign for (env CECI_PROJECT)")
	ttl := fs.String("ttl", "", "lifetime, 15m to 24h (default 1h, capped by the project's policy)")
	out := fs.String("out", "./signer", "directory for signer.pem, signer-key.pem and chain.pem")
	keyType := fs.String("key-type", pki.KeyECDSAP256, "ecdsa-p256 | ecdsa-p384")
	reason := fs.String("reason", "", "why (recorded in the audit log)")
	parseFlags(fs, args)
	if *proj == "" {
		return errors.New("usage: ceci sign-cert --project P [--ttl 1h] [--out DIR] (auth: CECI_TOKEN or CECI_CERT/CECI_KEY)")
	}
	if *keyType != pki.KeyECDSAP256 && *keyType != pki.KeyECDSAP384 {
		return errors.New("--key-type must be ecdsa-p256 or ecdsa-p384")
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	key, err := pki.GenerateKey(*keyType)
	if err != nil {
		return err
	}
	csr, err := pki.NewCSR(key, "signer")
	if err != nil {
		return err
	}
	body, err := c.do("POST", "/v1/projects/"+url.PathEscape(*proj)+"/signing/certs",
		map[string]string{"csr": string(csr), "ttl": *ttl, "reason": *reason})
	if err != nil {
		return err
	}
	var r struct {
		Serial      string `json:"serial"`
		Subject     string `json:"subject"`
		NotAfter    int64  `json:"not_after"`
		Certificate string `json:"certificate"`
		Chain       string `json:"chain"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return err
	}
	leaf, err := pki.ParseCert(r.Certificate)
	if err != nil || !pki.KeyMatches(leaf, key) {
		return errors.New("the server returned a certificate that does not match the key made here")
	}
	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		return err
	}
	if err := writeFiles(*out, []outFile{{"signer-key.pem", keyPEM, 0o600}, {"signer.pem", []byte(r.Certificate), 0o644},
		{"chain.pem", []byte(r.Chain), 0o644}}); err != nil {
		return err
	}
	abs, _ := filepath.Abs(*out)
	fmt.Printf("signer certificate %s for %s (project %s), valid until %s\nfiles written to %s (the key never left this host)\n",
		r.Serial, r.Subject, *proj, time.UnixMilli(r.NotAfter).UTC().Format("2006-01-02 15:04 UTC"), abs)
	fmt.Printf("after signing, record the artifact: POST %s/v1/projects/%s/signing/artifacts {name, version, digest_alg, digest, cert_serial: %q}\n",
		c.base, url.PathEscape(*proj), r.Serial)
	return nil
}

type outFile struct {
	name string
	body []byte
	mode os.FileMode
}

// writeFiles writes each file through a temporary name and a rename, so a
// reader never sees half a file.
func writeFiles(dir string, files []outFile) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, f := range files {
		tmp := filepath.Join(dir, "."+f.name+".tmp")
		if err := os.WriteFile(tmp, f.body, f.mode); err != nil {
			return err
		}
		if err := os.Chmod(tmp, f.mode); err != nil {
			return err
		}
		if err := os.Rename(tmp, filepath.Join(dir, f.name)); err != nil {
			return err
		}
	}
	return nil
}
