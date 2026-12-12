package verify

import (
	"crypto/x509"

	"ceci/internal/pki"
)

// Capabilities is what a CECI capability certificate asserts about its
// subject at issue time (RFC-005 section 6.1, OID-REGISTRY section 3).
type Capabilities = pki.Capabilities

// LicenseClaim is the license binding inside Capabilities.
type LicenseClaim = pki.LicenseClaim

// CertCapabilities reads the capabilities extension of a certificate that
// has already been verified (chain, validity and revocation). ok is false
// when there is none, or one of a version this package does not know,
// which must be treated as absent. A malformed extension is an error.
// Absent fields mean "not asserted", never "everything".
func CertCapabilities(cert *x509.Certificate) (c *Capabilities, ok bool, err error) {
	return pki.ParseCapabilities(cert)
}

// ShortLived reports whether cert asserts CECI's short-lived policy
// (validity of at most 24 hours, renewed at half its life).
func ShortLived(cert *x509.Certificate) bool { return pki.IsShortLived(cert) }
