// Command ceci-license is the vendor-side tool for CECI license files
// (RFC-005 §4.6). It is not part of the ceci binary and not shipped in
// release archives. Private keys stay on the machine that runs it. Licenses
// are signed with two keys, Ed25519 and ML-DSA-65 (post-quantum).
//
//	ceci-license keygen --out DIR
//	ceci-license sign --key FILE [--key FILE] [--context C] [--type T] [--out FILE] PAYLOAD.json
//	ceci-license inspect FILE
//	ceci-license verify --keys TRUST.json [--context C] [--type T] FILE
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"ceci/internal/sigenv"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const usage = `usage:
  ceci-license keygen --out DIR
  ceci-license sign --key FILE [--key FILE] [--context ceci-license-v1] [--type TYPE] [--out FILE] PAYLOAD.json
  ceci-license inspect FILE            (shows an envelope WITHOUT verifying it)
  ceci-license verify --keys TRUST.json [--context ceci-license-v1] [--type TYPE] FILE
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "keygen":
		err = keygen(args[1:], stdout)
	case "sign":
		err = sign(args[1:], stdout)
	case "inspect":
		err = inspect(args[1:], stdout)
	case "verify":
		err = verify(args[1:], stdout)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "ceci-license:", err)
		return 1
	}
	return 0
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

const (
	keyFile   = "vendor-ed25519.key"
	pqKeyFile = "vendor-mldsa65.key"
	trustFile = "vendor-keys.json"
)

// keygen makes one key per algorithm and a trust file that requires both.
func keygen(args []string, stdout io.Writer) error {
	fs := newFlags("keygen")
	out := fs.String("out", "", "folder for the new keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || fs.NArg() != 0 {
		return errors.New("keygen needs --out DIR")
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	keyPath, pqPath, trustPath := filepath.Join(*out, keyFile), filepath.Join(*out, pqKeyFile), filepath.Join(*out, trustFile)
	for _, p := range []string{keyPath, pqPath, trustPath} { // all or nothing: never half of a new pair
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite it", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}
	s, err := sigenv.NewEd25519Signer(priv)
	if err != nil {
		return err
	}
	pqs, err := sigenv.NewMLDSA65Signer(pq)
	if err != nil {
		return err
	}
	if err := writeKey(keyPath, priv); err != nil {
		return err
	}
	if err := writeKey(pqPath, pq); err != nil {
		return err
	}
	tf := sigenv.TrustFile{Format: sigenv.TrustFormat, Context: sigenv.ContextLicense, Keys: []sigenv.TrustFileKey{
		{Alg: s.Alg(), KeyID: s.KeyID(), PublicKey: base64.RawURLEncoding.EncodeToString(pub), Required: true},
		{Alg: pqs.Alg(), KeyID: pqs.KeyID(), PublicKey: base64.RawURLEncoding.EncodeToString(pqs.Public()), Required: true}}}
	tb, _ := json.MarshalIndent(tf, "", "  ")
	if err := writeNew(trustPath, append(tb, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "private keys: %s\n              %s\n              (keep both offline; never copy them to a CECI server)\n"+
		"trust file:   %s (public; compile into official builds)\nkey ids:      %s\n              %s\n"+
		"A license needs a signature by both keys: sign --key %s --key %s\n",
		keyPath, pqPath, trustPath, s.KeyID(), pqs.KeyID(), keyFile, pqKeyFile)
	return nil
}

func writeKey(path string, key any) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return writeNew(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
}

// writeNew creates path, refusing to overwrite an existing file.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; refusing to overwrite it", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func loadSigner(path string) (sigenv.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: not a PEM PRIVATE KEY", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	switch key := k.(type) {
	case ed25519.PrivateKey:
		return sigenv.NewEd25519Signer(key)
	case *mldsa.PrivateKey:
		s, err := sigenv.NewMLDSA65Signer(key)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return s, nil
	}
	return nil, fmt.Errorf("%s: not an Ed25519 or ML-DSA-65 key", path)
}

func defaultType(context string) string {
	if context == sigenv.ContextArtifact {
		return sigenv.TypeAttestation
	}
	return sigenv.TypeLicense
}

func sign(args []string, stdout io.Writer) error {
	fs := newFlags("sign")
	var keyPaths []string
	fs.Func("key", "private key file from keygen; give both keys", func(p string) error {
		keyPaths = append(keyPaths, p)
		return nil
	})
	context := fs.String("context", sigenv.ContextLicense, "envelope context")
	typ := fs.String("type", "", "payload type (default: the context's type)")
	out := fs.String("out", "", "write the envelope here instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(keyPaths) == 0 || fs.NArg() != 1 {
		return errors.New("sign needs --key FILE (once per key) and one payload file")
	}
	if *typ == "" {
		*typ = defaultType(*context)
	}
	payload, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	// Field rules for license payloads live in internal/license (PR 3);
	// here the payload only has to be JSON.
	if !json.Valid(payload) {
		return fmt.Errorf("%s is not valid JSON", fs.Arg(0))
	}
	var signers []sigenv.Signer
	for _, p := range keyPaths {
		s, err := loadSigner(p)
		if err != nil {
			return err
		}
		signers = append(signers, s)
	}
	env, err := sigenv.Seal(*context, *typ, payload, signers...)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = stdout.Write(env)
		return err
	}
	return writeNew(*out, env, 0o644)
}

func inspect(args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("inspect needs one envelope file")
	}
	b, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	e, payload, err := sigenv.ParseUnverified(b)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "NOT VERIFIED (use verify --keys to check signatures)\ncontext: %s\ntype:    %s\n", e.Context, e.PayloadType)
	for _, s := range e.Signatures {
		fmt.Fprintf(stdout, "signed:  %s %s\n", s.Alg, s.KeyID)
	}
	fmt.Fprintf(stdout, "payload:\n%s\n", payload)
	return nil
}

func verify(args []string, stdout io.Writer) error {
	fs := newFlags("verify")
	keys := fs.String("keys", "", "trust file (e.g. vendor-keys.json)")
	context := fs.String("context", sigenv.ContextLicense, "expected context")
	typ := fs.String("type", "", "expected payload type (default: the context's type)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keys == "" || fs.NArg() != 1 {
		return errors.New("verify needs --keys TRUST.json and one envelope file")
	}
	if *typ == "" {
		*typ = defaultType(*context)
	}
	tb, err := os.ReadFile(*keys)
	if err != nil {
		return err
	}
	ts, err := sigenv.ParseTrustSet(tb)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	payload, err := sigenv.Open(b, *context, *typ, ts)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "OK: verified (%s)\n%s\n", *context, payload)
	return nil
}
