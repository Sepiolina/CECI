package sigenv

import (
	"errors"
	"fmt"
)

// TrustedKey is one key a verifier accepts. A required key must have signed
// the envelope; an optional key's signature is checked only when present.
type TrustedKey struct {
	Verifier Verifier
	Required bool
}

// TrustSet is the keys accepted for one context.
type TrustSet struct {
	Context string
	Keys    []TrustedKey
}

// index checks the trust set and returns its keys by id. A trust set with
// no required key is refused: it would accept an envelope signed by nobody
// it knows.
func (t TrustSet) index(context string) (map[string]TrustedKey, error) {
	if t.Context != context {
		return nil, fmt.Errorf("trust set is for context %q, not %q", t.Context, context)
	}
	out := map[string]TrustedKey{}
	required := 0
	for _, k := range t.Keys {
		if k.Verifier == nil {
			return nil, errors.New("trust set has an empty key")
		}
		id := k.Verifier.KeyID()
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("trust set lists %s twice", id)
		}
		out[id] = k
		if k.Required {
			required++
		}
	}
	if required == 0 {
		return nil, errors.New("trust set has no required key")
	}
	return out, nil
}

// TrustFormat is the format of a trust file such as vendor_keys.json.
const TrustFormat = "ceci-trust/v1"

// TrustFile is the JSON form of a trust set. PublicKey is base64url without padding.
type TrustFile struct {
	Format  string         `json:"format"`
	Context string         `json:"context"`
	Keys    []TrustFileKey `json:"keys"`
}

type TrustFileKey struct {
	Alg       string `json:"alg"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Required  bool   `json:"required"`
}

// verifiers are the algorithms this build can verify, by their name in files.
var verifiers = map[string]func(pub []byte) (Verifier, error){
	AlgEd25519: func(pub []byte) (Verifier, error) { return NewEd25519Verifier(pub) },
	AlgMLDSA65: func(pub []byte) (Verifier, error) { return NewMLDSA65Verifier(pub) },
}

// ParseTrustSet reads a trust file. Each key_id is recomputed from its public
// key and must match. A required key of an algorithm this build does not
// support is an error (it could never be satisfied); such an optional key
// is skipped.
func ParseTrustSet(b []byte) (TrustSet, error) {
	if len(b) > MaxEnvelopeSize {
		return TrustSet{}, errors.New("trust file too large")
	}
	var f TrustFile
	if err := decodeStrict(b, &f); err != nil {
		return TrustSet{}, fmt.Errorf("trust file: %w", err)
	}
	if f.Format != TrustFormat {
		return TrustSet{}, fmt.Errorf("trust file format %q is not %q", f.Format, TrustFormat)
	}
	if !knownContexts[f.Context] {
		return TrustSet{}, fmt.Errorf("trust file: unknown context %q", f.Context)
	}
	ts := TrustSet{Context: f.Context}
	for _, k := range f.Keys {
		newVerifier := verifiers[k.Alg]
		if newVerifier == nil {
			if k.Required {
				return TrustSet{}, fmt.Errorf("trust file: required key %s uses %q, which this build cannot verify", k.KeyID, k.Alg)
			}
			continue
		}
		pub, err := b64(k.PublicKey)
		if err != nil {
			return TrustSet{}, fmt.Errorf("trust file: key %s: public key is not base64url", k.KeyID)
		}
		v, err := newVerifier(pub)
		if err != nil {
			return TrustSet{}, fmt.Errorf("trust file: key %s: %w", k.KeyID, err)
		}
		if v.KeyID() != k.KeyID {
			return TrustSet{}, fmt.Errorf("trust file: key_id %s does not match its public key (%s)", k.KeyID, v.KeyID())
		}
		ts.Keys = append(ts.Keys, TrustedKey{Verifier: v, Required: k.Required})
	}
	if _, err := ts.index(ts.Context); err != nil {
		return TrustSet{}, fmt.Errorf("trust file: %w", err)
	}
	return ts, nil
}
