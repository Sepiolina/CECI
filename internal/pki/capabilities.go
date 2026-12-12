package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"time"
	"unicode/utf8"
)

// Capabilities is the content of the id-ceci-ce-capabilities extension
// (docs/rfc/OID-REGISTRY.md section 3, RFC-005 section 6.1): a snapshot, at
// issue time, of what the certificate's subject may do. Empty fields are
// "not asserted", never "everything".
type Capabilities struct {
	Subject      string        `json:"subject"`                // "ceci://svc/<name>"
	Project      string        `json:"project,omitempty"`      // when every binding is inside one project
	Environment  string        `json:"environment,omitempty"`  // when every binding is inside one environment
	Roles        []string      `json:"roles,omitempty"`        // role names
	Scopes       []string      `json:"scopes,omitempty"`       // "glob:perm"
	Entitlements []string      `json:"entitlements,omitempty"` // "feature:…"
	License      *LicenseClaim `json:"license,omitempty"`      // nil when unlicensed or not yet valid
	Host         string        `json:"host,omitempty"`         // "ceci://host/<id>" (fleet hosts, later)
}

// LicenseClaim is the LicenseBinding of the extension.
type LicenseClaim struct {
	ID         string    `json:"id"`
	State      string    `json:"state"` // active | grace | expired
	NotAfter   time.Time `json:"not_after"`
	GraceUntil time.Time `json:"grace_until"`
}

// Limits of the extension (OID-REGISTRY section 3).
const (
	CapabilitiesMaxSize    = 4096
	CapabilitiesMaxEntries = 64
	capabilitiesVersion    = 1
)

var licenseStates = []string{"active", "grace", "expired"} // ENUMERATED order

// The DER layout. EXPLICIT tags, UTF8String everywhere; zero values of
// optional fields are left out by encoding/asn1.
type capabilitiesDER struct {
	Version      int
	Subject      string          `asn1:"utf8"`
	Project      string          `asn1:"optional,explicit,tag:0,utf8"`
	Environment  string          `asn1:"optional,explicit,tag:1,utf8"`
	Roles        []asn1.RawValue `asn1:"optional,explicit,tag:2"` // SEQUENCE OF UTF8String
	Scopes       []asn1.RawValue `asn1:"optional,explicit,tag:3"`
	Entitlements []asn1.RawValue `asn1:"optional,explicit,tag:4"`
	License      licenseDER      `asn1:"optional,explicit,tag:5"`
	Host         string          `asn1:"optional,explicit,tag:6,utf8"`
}

type licenseDER struct {
	LicenseID  string `asn1:"utf8"`
	State      asn1.Enumerated
	NotAfter   time.Time `asn1:"generalized"`
	GraceUntil time.Time `asn1:"generalized"`
}

// ErrCapabilitiesTooLarge means the content does not fit the limits.
var ErrCapabilitiesTooLarge = errors.New("capabilities exceed 64 entries per list or 4096 bytes")

// utf8List encodes a list as UTF8Strings: encoding/asn1 would pick
// PrintableString for some entries, and the registry says UTF8String.
func utf8List(in []string) []asn1.RawValue {
	if len(in) == 0 {
		return nil
	}
	out := make([]asn1.RawValue, len(in))
	for i, s := range in {
		out[i] = asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: []byte(s)}
	}
	return out
}

func fromUTF8List(in []asn1.RawValue) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]string, len(in))
	for i, v := range in {
		if v.Class != asn1.ClassUniversal || v.Tag != asn1.TagUTF8String || !utf8.Valid(v.Bytes) {
			return nil, errors.New("capabilities: list entry is not a UTF8String")
		}
		out[i] = string(v.Bytes)
	}
	return out, nil
}

func cleanList(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil // absent, not an empty SEQUENCE (SIZE 1..64)
	}
	out := slices.Clone(in)
	slices.Sort(out) // byte order
	out = slices.Compact(out)
	if len(out) > CapabilitiesMaxEntries {
		return nil, ErrCapabilitiesTooLarge
	}
	for _, s := range out {
		if s == "" || len(s) > 256 {
			return nil, fmt.Errorf("capabilities: entry %q is empty or longer than 256 bytes", s)
		}
	}
	return out, nil
}

// Extension encodes c as the non-critical capabilities extension.
func (c *Capabilities) Extension() (pkix.Extension, error) {
	if c.Subject == "" || len(c.Subject) > 256 || len(c.Project) > 64 || len(c.Environment) > 64 || len(c.Host) > 256 {
		return pkix.Extension{}, errors.New("capabilities: subject is required; project and environment at most 64 bytes")
	}
	d := capabilitiesDER{Version: capabilitiesVersion, Subject: c.Subject, Project: c.Project, Environment: c.Environment, Host: c.Host}
	for _, f := range []struct {
		in  []string
		out *[]asn1.RawValue
	}{{c.Roles, &d.Roles}, {c.Scopes, &d.Scopes}, {c.Entitlements, &d.Entitlements}} {
		list, err := cleanList(f.in)
		if err != nil {
			return pkix.Extension{}, err
		}
		*f.out = utf8List(list)
	}
	if l := c.License; l != nil {
		i := slices.Index(licenseStates, l.State)
		if i < 0 || l.ID == "" || len(l.ID) > 128 {
			return pkix.Extension{}, fmt.Errorf("capabilities: bad license binding %q/%q", l.ID, l.State)
		}
		d.License = licenseDER{LicenseID: l.ID, State: asn1.Enumerated(i), NotAfter: l.NotAfter.UTC().Truncate(time.Second),
			GraceUntil: l.GraceUntil.UTC().Truncate(time.Second)}
	}
	der, err := asn1.Marshal(d)
	if err != nil {
		return pkix.Extension{}, err
	}
	if len(der) > CapabilitiesMaxSize {
		return pkix.Extension{}, ErrCapabilitiesTooLarge
	}
	return pkix.Extension{Id: OIDExtCapabilities, Critical: false, Value: der}, nil
}

// ParseCapabilities reads the extension from a certificate. ok is false
// when the certificate has none, or one of a version this code does not
// know (which verifiers must treat as absent). err reports a malformed one.
func ParseCapabilities(cert *x509.Certificate) (c *Capabilities, ok bool, err error) {
	for _, e := range cert.Extensions {
		if !e.Id.Equal(OIDExtCapabilities) {
			continue
		}
		// The version decides how to read the rest: a later version may
		// change the layout, and must then be ignored, not rejected.
		var outer asn1.RawValue
		if rest, err := asn1.Unmarshal(e.Value, &outer); err != nil || len(rest) > 0 ||
			outer.Class != asn1.ClassUniversal || outer.Tag != asn1.TagSequence {
			return nil, false, errors.New("capabilities: not a DER SEQUENCE")
		}
		var version int
		if _, err := asn1.Unmarshal(outer.Bytes, &version); err != nil {
			return nil, false, fmt.Errorf("capabilities: version: %w", err)
		}
		if version != capabilitiesVersion {
			return nil, false, nil
		}
		var d capabilitiesDER
		if rest, err := asn1.Unmarshal(e.Value, &d); err != nil {
			return nil, false, fmt.Errorf("capabilities: %w", err)
		} else if len(rest) > 0 {
			return nil, false, errors.New("capabilities: trailing data")
		}
		c := &Capabilities{Subject: d.Subject, Project: d.Project, Environment: d.Environment, Host: d.Host}
		for _, f := range []struct {
			in  []asn1.RawValue
			out *[]string
		}{{d.Roles, &c.Roles}, {d.Scopes, &c.Scopes}, {d.Entitlements, &c.Entitlements}} {
			if *f.out, err = fromUTF8List(f.in); err != nil {
				return nil, false, err
			}
		}
		if d.License.LicenseID != "" {
			st := int(d.License.State)
			if st < 0 || st >= len(licenseStates) {
				return nil, false, errors.New("capabilities: unknown license state")
			}
			c.License = &LicenseClaim{ID: d.License.LicenseID, State: licenseStates[st], NotAfter: d.License.NotAfter,
				GraceUntil: d.License.GraceUntil}
		}
		return c, true, nil
	}
	return nil, false, nil
}

// policyOID converts a registry OID to the x509.OID used in Policies.
func policyOID(o asn1.ObjectIdentifier) x509.OID {
	ints := make([]uint64, len(o))
	for i, v := range o {
		ints[i] = uint64(v)
	}
	p, err := x509.OIDFromInts(ints)
	if err != nil {
		panic(err) // registry OIDs are fixed and valid (oids_test.go)
	}
	return p
}

// IsShortLived reports whether cert asserts id-ceci-cp-shortLived-v1.
func IsShortLived(cert *x509.Certificate) bool {
	want := policyOID(OIDPolicyShortLivedV1)
	return slices.ContainsFunc(cert.Policies, want.Equal)
}
