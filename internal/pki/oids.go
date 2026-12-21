package pki

import "encoding/asn1"

// Object identifiers CECI defines. docs/rfc/OID-REGISTRY.md (RFC-005) is
// normative; this file is the only place in the code that spells them.
//
// The root arc is CECI's IANA Private Enterprise Number, 68178 (RFC-005,
// decision C9). It is permanent: changing it breaks every deployed verifier.
// Builds before it was assigned used the RFC 5612 documentation number, and
// builds with the "release" tag still refuse to compile with that one; see
// oids_release.go.
const (
	PEN            = 68178
	placeholderPEN = 32473 // RFC 5612: reserved for documentation and examples
)

// PENIsPlaceholder reports whether the root arc is still the documentation PEN.
func PENIsPlaceholder() bool { return PEN == placeholderPEN }

// oidRoot is id-ceci: iso(1) org(3) dod(6) internet(1) private(4) enterprise(1) PEN.
var oidRoot = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, PEN}

func ceciOID(sub ...int) asn1.ObjectIdentifier {
	o := make(asn1.ObjectIdentifier, 0, len(oidRoot)+len(sub))
	return append(append(o, oidRoot...), sub...)
}

var (
	// id-ceci-ce-capabilities: the non-critical CeciCapabilities extension.
	OIDExtCapabilities = ceciOID(1, 1)

	// id-ceci-kp-*: extended key purposes.
	OIDKeyPurposeArtifactSigner = ceciOID(2, 1)
	OIDKeyPurposeFleetAgent     = ceciOID(2, 2)

	// id-ceci-cp-*: certificate policies.
	OIDPolicyShortLivedV1      = ceciOID(3, 1)
	OIDPolicyCodeSigningV1     = ceciOID(3, 2)
	OIDPolicyFleetEnrollmentV1 = ceciOID(3, 3)
)

// RegisteredOIDs returns every OID above by its registry name.
func RegisteredOIDs() map[string]asn1.ObjectIdentifier {
	return map[string]asn1.ObjectIdentifier{
		"id-ceci-ce-capabilities":       OIDExtCapabilities,
		"id-ceci-kp-artifactSigner":     OIDKeyPurposeArtifactSigner,
		"id-ceci-kp-fleetAgent":         OIDKeyPurposeFleetAgent,
		"id-ceci-cp-shortLived-v1":      OIDPolicyShortLivedV1,
		"id-ceci-cp-codeSigning-v1":     OIDPolicyCodeSigningV1,
		"id-ceci-cp-fleetEnrollment-v1": OIDPolicyFleetEnrollmentV1,
	}
}
