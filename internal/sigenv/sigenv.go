// Package sigenv implements the CECI Signed Envelope v1 (RFC-005 §4): the
// exact payload bytes are signed, under an explicit domain-separation
// context, by one or more algorithms: Ed25519 and ML-DSA-65 (post-quantum).
// Another algorithm is a new Signer/Verifier implementation; the format
// stays the same.
//
// Open is the only way to verify an envelope, and it requires the expected
// context and payload type.
package sigenv

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
)

const (
	Format = "ceci-envelope/v1"

	// Contexts (domain separation). An envelope made for one is never valid for another.
	ContextLicense  = "ceci-license-v1"
	ContextArtifact = "ceci-artifact-v1"

	TypeLicense     = "application/vnd.ceci.license+json; v=1"
	TypeAttestation = "application/vnd.ceci.attestation+json; v=1"

	MaxEnvelopeSize = 64 << 10
	MaxSignatures   = 8
	maxFieldLen     = 256
)

var knownContexts = map[string]bool{ContextLicense: true, ContextArtifact: true}

// ErrInvalid is wrapped by every verification failure.
var ErrInvalid = errors.New("invalid signed envelope")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Signer produces one signature over PAE bytes. context is the envelope's
// context, for algorithms with a context parameter of their own; the PAE
// bytes already contain it.
type Signer interface {
	Alg() string
	KeyID() string
	Sign(context string, pae []byte) ([]byte, error)
}

// Verifier checks one signature over PAE bytes made for context.
type Verifier interface {
	Alg() string
	KeyID() string
	Verify(context string, pae, sig []byte) bool
}

// Signature is one entry of the envelope's signature list.
type Signature struct {
	Alg   string `json:"alg"`
	KeyID string `json:"key_id"`
	Sig   string `json:"sig"`
}

// Envelope is the JSON file. Payload and Sig are base64url without padding.
type Envelope struct {
	Format      string      `json:"format"`
	Context     string      `json:"context"`
	PayloadType string      `json:"payload_type"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// PAE is the pre-authentication encoding every signature covers:
// "CECIENV1" SP len(context) SP context SP len(type) SP type SP len(payload) SP payload.
func PAE(context, payloadType string, payload []byte) []byte {
	var b bytes.Buffer
	b.WriteString("CECIENV1")
	for _, part := range [][]byte{[]byte(context), []byte(payloadType), payload} {
		b.WriteByte(' ')
		b.WriteString(strconv.Itoa(len(part)))
		b.WriteByte(' ')
		b.Write(part)
	}
	return b.Bytes()
}

func checkHeader(context, payloadType string) error {
	if !knownContexts[context] {
		return fmt.Errorf("unknown context %q", context)
	}
	if payloadType == "" || len(payloadType) > maxFieldLen {
		return errors.New("payload type must be 1-256 bytes")
	}
	return nil
}

// Seal signs payload with every signer and returns the envelope file.
func Seal(context, payloadType string, payload []byte, signers ...Signer) ([]byte, error) {
	if err := checkHeader(context, payloadType); err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, errors.New("payload is empty")
	}
	if len(signers) == 0 || len(signers) > MaxSignatures {
		return nil, fmt.Errorf("need 1 to %d signers", MaxSignatures)
	}
	pae := PAE(context, payloadType, payload)
	env := Envelope{Format: Format, Context: context, PayloadType: payloadType,
		Payload: base64.RawURLEncoding.EncodeToString(payload)}
	seen := map[string]bool{}
	for _, s := range signers {
		if seen[s.KeyID()] {
			return nil, fmt.Errorf("signer %s given twice", s.KeyID())
		}
		seen[s.KeyID()] = true
		sig, err := s.Sign(context, pae)
		if err != nil {
			return nil, fmt.Errorf("sign with %s: %w", s.KeyID(), err)
		}
		env.Signatures = append(env.Signatures, Signature{Alg: s.Alg(), KeyID: s.KeyID(),
			Sig: base64.RawURLEncoding.EncodeToString(sig)})
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, '\n')
	if len(out) > MaxEnvelopeSize {
		return nil, fmt.Errorf("envelope is %d bytes; the limit is %d", len(out), MaxEnvelopeSize)
	}
	return out, nil
}

// b64 decodes strict, unpadded base64url (no '=', no '+' or '/', no stray bits).
func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// parse checks the envelope's structure without verifying any signature.
func parse(env []byte) (*Envelope, []byte, error) {
	if len(env) > MaxEnvelopeSize {
		return nil, nil, invalid("larger than %d bytes", MaxEnvelopeSize)
	}
	var e Envelope
	if err := decodeStrict(env, &e); err != nil {
		return nil, nil, invalid("%v", err)
	}
	if e.Format != Format {
		return nil, nil, invalid("format %q is not %q", e.Format, Format)
	}
	if err := checkHeader(e.Context, e.PayloadType); err != nil {
		return nil, nil, invalid("%v", err)
	}
	payload, err := b64(e.Payload)
	if err != nil || len(payload) == 0 {
		return nil, nil, invalid("payload is not non-empty base64url")
	}
	if len(e.Signatures) == 0 || len(e.Signatures) > MaxSignatures {
		return nil, nil, invalid("need 1 to %d signatures", MaxSignatures)
	}
	ids := map[string]bool{}
	for _, s := range e.Signatures {
		if s.Alg == "" || s.KeyID == "" || s.Sig == "" || len(s.Alg) > maxFieldLen || len(s.KeyID) > maxFieldLen {
			return nil, nil, invalid("a signature has an empty or oversized field")
		}
		if ids[s.KeyID] {
			return nil, nil, invalid("key_id %s appears twice", s.KeyID)
		}
		ids[s.KeyID] = true
		if _, err := b64(s.Sig); err != nil {
			return nil, nil, invalid("signature of %s is not base64url", s.KeyID)
		}
	}
	return &e, payload, nil
}

// ParseUnverified returns an envelope's header and payload WITHOUT checking
// any signature. For display only (`ceci-license inspect`); never trust the result.
func ParseUnverified(env []byte) (*Envelope, []byte, error) { return parse(env) }

// Open verifies env against trust and returns the payload. expectedContext
// and expectedType are required: an envelope made for another context or
// type is rejected even if its signatures are valid.
//
// Every required key of the trust set must have a valid signature. A
// signature by an optional key must be valid if present. Signatures by keys
// the trust set does not know are ignored.
func Open(env []byte, expectedContext, expectedType string, trust TrustSet) ([]byte, error) {
	payload, _, err := OpenVerified(env, expectedContext, expectedType, trust)
	return payload, err
}

// OpenVerified is Open that also returns the sorted ids of the trusted keys
// whose signatures verified, for display and audit.
func OpenVerified(env []byte, expectedContext, expectedType string, trust TrustSet) ([]byte, []string, error) {
	if err := checkHeader(expectedContext, expectedType); err != nil {
		return nil, nil, fmt.Errorf("sigenv.Open: %w", err)
	}
	keys, err := trust.index(expectedContext)
	if err != nil {
		return nil, nil, fmt.Errorf("sigenv.Open: %w", err)
	}
	e, payload, err := parse(env)
	if err != nil {
		return nil, nil, err
	}
	if e.Context != expectedContext {
		return nil, nil, invalid("context %q, expected %q", e.Context, expectedContext)
	}
	if e.PayloadType != expectedType {
		return nil, nil, invalid("payload type %q, expected %q", e.PayloadType, expectedType)
	}
	pae := PAE(e.Context, e.PayloadType, payload)
	verified := map[string]bool{}
	for _, s := range e.Signatures {
		k, ok := keys[s.KeyID]
		if !ok {
			continue // unknown key or algorithm: ignored, so new algorithms can be added
		}
		if s.Alg != k.Verifier.Alg() {
			return nil, nil, invalid("key %s is %s, the signature claims %s", s.KeyID, k.Verifier.Alg(), s.Alg)
		}
		sig, _ := b64(s.Sig) // checked in parse
		if !k.Verifier.Verify(e.Context, pae, sig) {
			return nil, nil, invalid("signature by %s does not verify", s.KeyID)
		}
		verified[s.KeyID] = true
	}
	for id, k := range keys {
		if k.Required && !verified[id] {
			return nil, nil, invalid("missing the required signature by %s", id)
		}
	}
	ids := make([]string, 0, len(verified))
	for id := range verified {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return payload, ids, nil
}
