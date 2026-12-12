package main

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"ceci/internal/pki"
)

// ---- ceci sign-cert ----

// pollEvery is how often --wait asks whether a request was decided.
var pollEvery = 5 * time.Second

// signerAnswer is a signer certificate, issued now or by an approval.
type signerAnswer struct {
	Serial      string `json:"serial"`
	Subject     string `json:"subject"`
	NotAfter    int64  `json:"not_after"`
	Certificate string `json:"certificate"`
	Chain       string `json:"chain"`
}

type signingRequest struct {
	ID          int64  `json:"id"`
	Status      string `json:"status"`
	Result      string `json:"result"`
	Certificate string `json:"certificate"`
	Chain       string `json:"chain"`
	DecidedBy   string `json:"decided_by"`
	Note        string `json:"decision_note"`
	ExpiresAt   int64  `json:"expires_at"`
}

// cmdSignCert gets a short-lived signer certificate (RFC-005 section 7.5):
// the key is made here and never leaves this host. With four-eyes the
// certificate comes later: --wait polls for it, --request fetches it.
func cmdSignCert(args []string) error {
	fs := flag.NewFlagSet("sign-cert", flag.ExitOnError)
	cf := addClientFlags(fs)
	proj := fs.String("project", os.Getenv("CECI_PROJECT"), "project to sign for (env CECI_PROJECT)")
	ttl := fs.String("ttl", "", "lifetime, 15m to 24h (default 1h, capped by the project's policy)")
	out := fs.String("out", "./signer", "directory for signer.pem, signer-key.pem and chain.pem")
	keyType := fs.String("key-type", pki.KeyECDSAP256, "ecdsa-p256 | ecdsa-p384")
	reason := fs.String("reason", "", "why (recorded in the audit log)")
	wait := fs.Bool("wait", false, "with four-eyes: wait until the request is decided")
	waitFor := fs.Duration("wait-timeout", time.Hour, "how long --wait waits")
	reqID := fs.Int64("request", 0, "fetch the certificate of an approved request (key already in --out)")
	parseFlags(fs, args)
	if *proj == "" {
		return errors.New("usage: ceci sign-cert --project P [--ttl 1h] [--out DIR] [--wait] | --request ID (auth: CECI_TOKEN or CECI_CERT/CECI_KEY)")
	}
	if *keyType != pki.KeyECDSAP256 && *keyType != pki.KeyECDSAP384 {
		return errors.New("--key-type must be ecdsa-p256 or ecdsa-p384")
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	base := "/v1/projects/" + url.PathEscape(*proj) + "/signing"
	if *reqID > 0 {
		return fetchSigner(c, base, *proj, *out, *reqID, *wait, *waitFor)
	}
	key, err := pki.GenerateKey(*keyType)
	if err != nil {
		return err
	}
	csr, err := pki.NewCSR(key, "signer")
	if err != nil {
		return err
	}
	status, body, err := c.doStatus("POST", base+"/certs", map[string]string{"csr": string(csr), "ttl": *ttl, "reason": *reason})
	if err != nil {
		return err
	}
	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		return err
	}
	if status == 202 {
		var r struct {
			Request signingRequest `json:"request"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			return err
		}
		// The key is kept, so the certificate can be fetched later.
		if err := writeFiles(*out, []outFile{{"signer-key.pem", keyPEM, 0o600},
			{"request-id", []byte(strconv.FormatInt(r.Request.ID, 10) + "\n"), 0o644}}); err != nil {
			return err
		}
		fmt.Printf("request %d waits for a second person to approve it (project %s, until %s)\n", r.Request.ID, *proj,
			time.UnixMilli(r.Request.ExpiresAt).UTC().Format("2006-01-02 15:04 UTC"))
		if !*wait {
			fmt.Printf("once approved: ceci sign-cert --project %s --out %s --request %d\n", *proj, *out, r.Request.ID)
			return nil
		}
		return fetchSigner(c, base, *proj, *out, r.Request.ID, true, *waitFor)
	}
	var r signerAnswer
	if err := json.Unmarshal(body, &r); err != nil {
		return err
	}
	return writeSigner(c, *proj, *out, key, keyPEM, r)
}

// fetchSigner gets the certificate of request id, waiting for the
// decision when wait is set, and writes it next to the key made earlier.
func fetchSigner(c *client, base, proj, out string, id int64, wait bool, waitFor time.Duration) error {
	keyPEM, err := os.ReadFile(filepath.Join(out, "signer-key.pem"))
	if err != nil {
		return fmt.Errorf("the key of request %d: %w", id, err)
	}
	key, err := pki.ParseKey(keyPEM)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(waitFor)
	for {
		body, err := c.do("GET", base+"/requests/"+strconv.FormatInt(id, 10), nil)
		if err != nil {
			return err
		}
		var g struct {
			Request signingRequest `json:"request"`
		}
		if err := json.Unmarshal(body, &g); err != nil {
			return err
		}
		r := g.Request
		switch r.Status {
		case "issued":
			if r.Certificate == "" {
				return fmt.Errorf("request %d was issued, but not as a signer certificate", id)
			}
			fmt.Printf("request %d approved by %s\n", id, r.DecidedBy)
			leaf, err := pki.ParseCert(r.Certificate)
			if err != nil {
				return err
			}
			return writeSigner(c, proj, out, key, keyPEM, signerAnswer{Serial: r.Result, Subject: subjectOf(leaf),
				NotAfter: leaf.NotAfter.UnixMilli(), Certificate: r.Certificate, Chain: r.Chain})
		case "pending":
			if !wait {
				return fmt.Errorf("request %d is still waiting for approval", id)
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("request %d was not decided within %s", id, waitFor)
			}
			time.Sleep(pollEvery)
		default:
			msg := fmt.Sprintf("request %d is %s", id, r.Status)
			if r.DecidedBy != "" {
				msg += " by " + r.DecidedBy
			}
			if r.Note != "" {
				msg += ": " + r.Note
			}
			return errors.New(msg)
		}
	}
}

func subjectOf(leaf *x509.Certificate) string {
	if len(leaf.URIs) > 0 {
		return leaf.URIs[0].String()
	}
	return leaf.Subject.CommonName
}

// writeSigner checks the certificate is for key and writes the files.
func writeSigner(c *client, proj, out string, key crypto.Signer, keyPEM []byte, r signerAnswer) error {
	leaf, err := pki.ParseCert(r.Certificate)
	if err != nil || !pki.KeyMatches(leaf, key) {
		return errors.New("the server returned a certificate that does not match the key made here")
	}
	if err := writeFiles(out, []outFile{{"signer-key.pem", keyPEM, 0o600}, {"signer.pem", []byte(r.Certificate), 0o644},
		{"chain.pem", []byte(r.Chain), 0o644}}); err != nil {
		return err
	}
	abs, _ := filepath.Abs(out)
	fmt.Printf("signer certificate %s for %s (project %s), valid until %s\nfiles written to %s (the key never left this host)\n",
		r.Serial, r.Subject, proj, time.UnixMilli(r.NotAfter).UTC().Format("2006-01-02 15:04 UTC"), abs)
	fmt.Printf("after signing, record the artifact: POST %s/v1/projects/%s/signing/artifacts {name, version, digest_alg, digest, cert_serial: %q}\n",
		c.base, url.PathEscape(proj), r.Serial)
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
