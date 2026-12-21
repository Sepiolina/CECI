package agent

// Certificates from a public CA whose key stays on this host (RFC-007 phase
// 3a). The agent makes a key and sends a CSR; CECI answers the CA's
// challenges and returns the certificate. The new key waits in a file next to
// the live one, so a restart or a slow CA loses nothing and the live pair is
// only replaced by a matching pair.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ceci/internal/certs"
	"ceci/internal/pki"
)

const pendingKeyFile = ".key.pending.pem"

type acmeInfo struct {
	Names       []string `json:"names"`
	KeyType     string   `json:"key_type"`
	Due         bool     `json:"due"`
	NextTryAt   *int64   `json:"next_try_at"`
	OrderStatus string   `json:"order_status"`
	Problem     string   `json:"problem"`
	Serial      string   `json:"serial"`
	Certificate string   `json:"certificate"`
	Chain       string   `json:"chain"`
	CA          string   `json:"ca"`
	FullChain   string   `json:"fullchain"`
}

// syncACMECert installs the certificate an earlier CSR asked for, or sends a
// new CSR when the certificate is due or this host does not have it.
func (a *Agent) syncACMECert(ctx context.Context, s CertSink) error {
	path := "/v1/agent/acme/" + url.PathEscape(s.Name)
	var in acmeInfo
	if err := a.call(ctx, "GET", path, nil, &in); err != nil {
		return err
	}
	pending := filepath.Join(s.Dir, pendingKeyFile)
	key, err := readKey(pending)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		a.log.Warn("the waiting key is not usable; making a new one", "name", s.Name, "err", err)
		if err := os.Remove(pending); err != nil {
			return err
		}
	}
	if key != nil {
		done, err := a.finishACME(ctx, s, key, pending, in)
		if done || err != nil {
			return err
		}
	}
	if in.Serial != "" && !in.Due && a.hasCert(s.Dir, in.Serial) {
		return nil
	}
	if in.NextTryAt != nil && a.now().UnixMilli() < *in.NextTryAt {
		return fmt.Errorf("the last order failed (%s); CECI allows the next one after %s", in.Problem,
			time.UnixMilli(*in.NextTryAt).UTC().Format(time.RFC3339))
	}
	if in.Serial == "" && !in.Due {
		return fmt.Errorf("the order in CECI is %s (%s): order the certificate again there", in.OrderStatus, in.Problem)
	}

	if key, err = pki.GenerateKey(in.KeyType); err != nil {
		return err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: in.Names}, key)
	if err != nil {
		return err
	}
	// Keep the key before asking: once the CA has issued, only this key fits.
	if err := writeKey(pending, key); err != nil {
		return err
	}
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	if err := a.call(ctx, "POST", path, map[string]string{"csr": csr}, nil); err != nil {
		var he *httpError
		if errors.As(err, &he) && he.Status < 500 { // refused: this key will never get a certificate
			os.Remove(pending)
		}
		return err
	}
	a.log.Info("certificate ordered", "name", s.Name, "names", in.Names)

	// Most orders finish quickly; a slower one is picked up by the next check.
	for end := time.Now().Add(a.acmeWait); time.Now().Before(end); {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(a.acmePoll):
		}
		var now acmeInfo
		if err := a.call(ctx, "GET", path, nil, &now); err != nil {
			return err
		}
		if now.OrderStatus != "pending" {
			_, err := a.finishACME(ctx, s, key, pending, now)
			return err
		}
	}
	a.log.Info("the order is still running; the next check looks again", "name", s.Name)
	return nil
}

// finishACME installs the certificate for the waiting key when CECI has it.
// done is false when the key is of no use any more and was dropped.
func (a *Agent) finishACME(ctx context.Context, s CertSink, key crypto.Signer, pending string, in acmeInfo) (done bool, err error) {
	if in.Certificate != "" {
		leaf, err := pki.ParseCert(in.Certificate)
		if err != nil {
			return true, err
		}
		if pki.KeyMatches(leaf, key) {
			keyPEM, err := pki.EncodeKey(key)
			if err != nil {
				return true, err
			}
			// The waiting key goes last, so a failed write is tried again.
			if err := a.install(ctx, s, in.Serial, certs.CertFiles{Cert: []byte(in.Certificate), Key: keyPEM, Chain: []byte(in.Chain),
				CA: []byte(in.CA), FullChain: []byte(in.FullChain)}); err != nil {
				return true, err
			}
			return true, os.Remove(pending)
		}
	}
	if in.OrderStatus == "pending" {
		return true, nil
	}
	if err := os.Remove(pending); err != nil {
		return true, err
	}
	if in.OrderStatus == "invalid" {
		return true, fmt.Errorf("the order failed: %s", in.Problem)
	}
	return false, nil
}

// hasCert reports whether dir holds the certificate with this serial and its key.
func (a *Agent) hasCert(dir, serial string) bool {
	leaf, err := readLeaf(dir)
	if err != nil || !strings.EqualFold(pki.SerialHex(leaf.SerialNumber), serial) {
		return false
	}
	key, err := readKey(filepath.Join(dir, "key.pem"))
	return err == nil && pki.KeyMatches(leaf, key)
}

func readKey(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return pki.ParseKey(b)
}

// writeKey writes a private key only the agent's user can read, atomically.
func writeKey(path string, key crypto.Signer) error {
	b, err := pki.EncodeKey(key)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, pendingKeyFile+".*") // 0600
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
