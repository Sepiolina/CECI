package license

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"

	"ceci/internal/sigenv"
)

// vendorKeys are the license vendor's public keys compiled into this build:
// one ceci-trust/v1 object, or a JSON array of them while a key is being
// rotated (a license verifies if it satisfies any one set). An empty array
// means this build pins no vendor key; then license.trust_bundle is used.
//
//go:embed vendor_keys.json
var vendorKeys []byte

// Trust is the vendor key sets licenses are checked against.
type Trust struct {
	Sets   []sigenv.TrustSet
	Source string   // built-in | config | none
	KeyIDs []string // every key id in Sets, sorted
	Note   string   // something the operator should know, for the log
}

// LoadTrust returns the compiled-in vendor keys, or when there are none, the
// keys in bundlePath (license.trust_bundle). Official builds ignore the
// bundle so that their rules cannot be changed by a config file.
func LoadTrust(bundlePath string) (Trust, error) { return loadTrust(vendorKeys, bundlePath) }

func loadTrust(compiledIn []byte, bundlePath string) (Trust, error) {
	builtin, err := parseTrustSets(compiledIn)
	if err != nil {
		return Trust{}, fmt.Errorf("built-in vendor keys: %w", err)
	}
	if len(builtin) > 0 {
		t := newTrust(builtin, "built-in")
		if bundlePath != "" {
			t.Note = "license.trust_bundle is ignored: this build has built-in vendor keys"
		}
		return t, nil
	}
	if bundlePath == "" {
		return Trust{Source: "none", KeyIDs: []string{}}, nil
	}
	b, err := os.ReadFile(bundlePath)
	if err != nil {
		return Trust{}, fmt.Errorf("license.trust_bundle: %w", err)
	}
	sets, err := parseTrustSets(b)
	if err != nil {
		return Trust{}, fmt.Errorf("license.trust_bundle %s: %w", bundlePath, err)
	}
	if len(sets) == 0 {
		return Trust{}, fmt.Errorf("license.trust_bundle %s: no key sets", bundlePath)
	}
	return newTrust(sets, "config"), nil
}

// TrustFromFile reads a trust file (or an array of them) for an offline check
// such as `ceci license verify --keys FILE`. It never replaces the trust of
// a running CECI.
func TrustFromFile(path string) (Trust, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Trust{}, err
	}
	sets, err := parseTrustSets(b)
	if err != nil {
		return Trust{}, fmt.Errorf("%s: %w", path, err)
	}
	if len(sets) == 0 {
		return Trust{}, fmt.Errorf("%s: no key sets", path)
	}
	return newTrust(sets, "file"), nil
}

func newTrust(sets []sigenv.TrustSet, source string) Trust {
	t := Trust{Sets: sets, Source: source, KeyIDs: []string{}}
	seen := map[string]bool{}
	for _, s := range sets {
		for _, k := range s.Keys {
			if id := k.Verifier.KeyID(); !seen[id] {
				seen[id] = true
				t.KeyIDs = append(t.KeyIDs, id)
			}
		}
	}
	sort.Strings(t.KeyIDs)
	return t
}

// parseTrustSets reads one trust file object or an array of them. Each set
// must be for licenses.
func parseTrustSets(b []byte) ([]sigenv.TrustSet, error) {
	b = bytes.TrimSpace(b)
	var raws []json.RawMessage
	switch {
	case len(b) == 0:
		return nil, nil
	case b[0] == '[':
		if err := json.Unmarshal(b, &raws); err != nil {
			return nil, err
		}
	default:
		raws = []json.RawMessage{b}
	}
	var out []sigenv.TrustSet
	for i, r := range raws {
		ts, err := sigenv.ParseTrustSet(r)
		if err != nil {
			return nil, fmt.Errorf("set %d: %w", i+1, err)
		}
		if ts.Context != sigenv.ContextLicense {
			return nil, fmt.Errorf("set %d: context %q is not %q", i+1, ts.Context, sigenv.ContextLicense)
		}
		out = append(out, ts)
	}
	return out, nil
}

// errNoTrust: nothing to verify against.
var errNoTrust = errors.New("this CECI has no vendor keys to check licenses with " +
	"(official builds have them built in; other builds read license.trust_bundle in ceci.yaml)")

// Verify checks env against t and returns the validated license and the ids
// of the keys that signed it. It is the only way a license is accepted.
func (t Trust) Verify(env []byte) (*License, []string, error) {
	if len(t.Sets) == 0 {
		return nil, nil, errNoTrust
	}
	var firstErr error
	for _, s := range t.Sets {
		payload, kids, err := sigenv.OpenVerified(env, sigenv.ContextLicense, sigenv.TypeLicense, s)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		l, err := ParsePayload(payload)
		if err != nil {
			return nil, nil, err
		}
		return l, kids, nil
	}
	return nil, nil, firstErr
}
