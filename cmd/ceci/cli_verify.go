package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"crypto/x509"

	"ceci/internal/pki"
	"ceci/pkg/verify"
)

// ---- ceci verify-bundle ----

const verifyUsage = `usage: ceci verify-bundle --digest ALG:HEX
         --attestation FILE.ceciatt --release-keys release-keys.json          (path B: CECI signed the digest)
       | --sig FILE --cert signer.pem --ca codesign-ca.pem --root ca.pem [--crl FILE]...   (path A: a signer signed it)
       [--online URL]   also ask CECI that the receipt exists and is not revoked (auth: CECI_TOKEN or mTLS)`

// cmdVerifyBundle checks a signed digest offline (RFC-005 section 7.5).
// It never hashes the artifact: --digest is what gigic or sha256sum computed.
func cmdVerifyBundle(args []string) error {
	fs := flag.NewFlagSet("verify-bundle", flag.ExitOnError)
	cf := addClientFlags(fs)
	digest := fs.String("digest", "", "the artifact's digest: sha-256:HEX, sha-512:HEX or blake3-256:HEX")
	attFile := fs.String("attestation", "", "path B: the release attestation")
	keysFile := fs.String("release-keys", "", "path B: /pki/release-keys.json, as pinned")
	sigFile := fs.String("sig", "", "path A: the signature (DER, or base64 of it)")
	certFile := fs.String("cert", "", "path A: the signer certificate")
	caFile := fs.String("ca", "", "path A: /pki/codesign-ca.pem")
	rootFile := fs.String("root", "", "path A: /pki/ca.pem")
	var crls multiFlag
	fs.Var(&crls, "crl", "path A: a CRL (/pki/codesign-crl.pem or /pki/crl/<kid>.pem); repeatable")
	online := fs.String("online", "", "CECI URL: also check the receipt online")
	parseFlags(fs, args)
	alg, hexDigest, ok := strings.Cut(*digest, ":")
	pathB := *attFile != "" || *keysFile != ""
	pathA := *sigFile != "" || *certFile != "" || *caFile != "" || *rootFile != "" || len(crls) > 0
	if !ok || pathA == pathB {
		return errors.New(verifyUsage)
	}
	hexDigest = strings.ToLower(hexDigest)
	if pathB {
		return verifyPathB(cf, *online, *attFile, *keysFile, alg, hexDigest)
	}
	return verifyPathA(cf, *online, *sigFile, *certFile, *caFile, *rootFile, crls, alg, hexDigest)
}

func verifyPathB(cf clientFlags, online, attFile, keysFile, alg, digest string) error {
	if attFile == "" || keysFile == "" {
		return errors.New("path B needs --attestation and --release-keys")
	}
	env, err := os.ReadFile(attFile)
	if err != nil {
		return err
	}
	keys, err := os.ReadFile(keysFile)
	if err != nil {
		return err
	}
	a, set, err := verify.VerifyAttestation(env, keys, alg, digest)
	if err != nil {
		return fmt.Errorf("NOT VERIFIED: %w", err)
	}
	fmt.Printf("verified: %s %s (project %s) %s:%s\n  signed by CECI release key set %s (%s) at %s for %s", a.Name, a.Version,
		a.Project, a.Digest.Alg, a.Digest.Value, set, strings.Join(a.Algs, " and "), a.SignedAt, a.Signer)
	if a.ApprovedBy != "" {
		fmt.Printf(", approved by %s", a.ApprovedBy)
	}
	fmt.Printf("\n  receipt %d, audit hash %s\n", a.Receipt, a.AuditHash)
	if online == "" {
		return nil
	}
	return checkReceipt(cf, online, a.Project, a.Receipt, alg, digest, "")
}

// readSig reads a signature file: raw DER (or 64 raw Ed25519 bytes), or
// base64 / base64url text of it.
func readSig(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	t := strings.TrimSpace(string(b))
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if d, err := enc.DecodeString(t); err == nil && len(d) > 0 {
			return d, nil
		}
	}
	return b, nil
}

func readCerts(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cs, err := pki.ParseCerts(b)
	if err != nil || len(cs) == 0 {
		return nil, fmt.Errorf("%s: no certificates", path)
	}
	return cs, nil
}

func readCRL(path string) (*x509.RevocationList, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if blk, _ := pem.Decode(b); blk != nil {
		b = blk.Bytes
	}
	crl, err := x509.ParseRevocationList(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return crl, nil
}

func verifyPathA(cf clientFlags, online, sigFile, certFile, caFile, rootFile string, crlFiles []string, alg, digest string) error {
	if sigFile == "" || certFile == "" || caFile == "" || rootFile == "" {
		return errors.New("path A needs --sig, --cert, --ca and --root")
	}
	sig, err := readSig(sigFile)
	if err != nil {
		return err
	}
	leaves, err := readCerts(certFile)
	if err != nil {
		return err
	}
	inters, err := readCerts(caFile)
	if err != nil {
		return err
	}
	rootCerts, err := readCerts(rootFile)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	for _, r := range rootCerts {
		roots.AddCert(r)
	}
	var crls []*x509.RevocationList
	for _, f := range crlFiles {
		crl, err := readCRL(f)
		if err != nil {
			return err
		}
		crls = append(crls, crl)
	}
	leaf := leaves[0]
	if err := verify.VerifySignerSignature(verify.SignerCheck{Signature: sig, Leaf: leaf, Intermediates: inters, Roots: roots,
		CRLs: crls, DigestAlg: alg, Digest: digest}); err != nil {
		return fmt.Errorf("NOT VERIFIED: %w", err)
	}
	serial := pki.SerialHex(leaf.SerialNumber)
	project := ""
	if caps, ok, _ := pki.ParseCapabilities(leaf); ok {
		project = caps.Project
	}
	fmt.Printf("verified: %s:%s signed by %s (signer certificate %s, project %s, valid %s to %s)\n", alg, digest, subjectOf(leaf),
		serial, project, leaf.NotBefore.UTC().Format("2006-01-02 15:04"), leaf.NotAfter.UTC().Format("2006-01-02 15:04 UTC"))
	if len(crls) == 0 {
		fmt.Println("  revocation not checked: pass --crl, or --online")
	}
	if online == "" {
		return nil
	}
	if project == "" {
		return errors.New("the signer certificate names no project: cannot check the receipt online")
	}
	return checkReceipt(cf, online, project, 0, alg, digest, serial)
}

type receipt struct {
	ID         int64  `json:"id"`
	DigestAlg  string `json:"digest_alg"`
	Digest     string `json:"digest"`
	CertSerial string `json:"cert_serial"`
	RevokedAt  *int64 `json:"revoked_at"`
	Reason     string `json:"revoke_reason"`
}

// checkReceipt asks CECI for the receipt (by id for path B, by digest and
// signer serial for path A) and fails when it is missing or revoked.
func checkReceipt(cf clientFlags, server, project string, id int64, alg, digest, serial string) error {
	*cf.server = server
	c, err := cf.client()
	if err != nil {
		return err
	}
	base := "/v1/projects/" + url.PathEscape(project) + "/signing/artifacts"
	var found []receipt
	if id > 0 {
		body, err := c.do("GET", base+"/"+strconv.FormatInt(id, 10), nil)
		if err != nil {
			return fmt.Errorf("NOT VERIFIED online: %w", err)
		}
		var r receipt
		if err := json.Unmarshal(body, &r); err != nil {
			return err
		}
		if r.DigestAlg == alg && r.Digest == digest && r.CertSerial == "" {
			found = append(found, r)
		}
	} else {
		body, err := c.do("GET", base+"?digest="+url.QueryEscape(alg+":"+digest), nil)
		if err != nil {
			return fmt.Errorf("NOT VERIFIED online: %w", err)
		}
		var l struct {
			Artifacts []receipt `json:"artifacts"`
		}
		if err := json.Unmarshal(body, &l); err != nil {
			return err
		}
		for _, r := range l.Artifacts {
			if r.CertSerial == serial {
				found = append(found, r)
			}
		}
	}
	if len(found) == 0 {
		return errors.New("NOT VERIFIED online: CECI has no receipt for this signature")
	}
	for _, r := range found {
		if r.RevokedAt == nil {
			fmt.Printf("  online: receipt %d is valid\n", r.ID)
			return nil
		}
	}
	return fmt.Errorf("NOT VERIFIED online: receipt %d is revoked: %s", found[0].ID, found[0].Reason)
}
