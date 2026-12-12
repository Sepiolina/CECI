//go:build release

package pki

// Release guard (RFC-005, decision C9): a final release build must not ship
// the RFC 5612 documentation PEN (pre-releases build without this tag). With the placeholder still set, this constant
// divides by zero and the build fails with "division by zero". Set PEN in
// oids.go to CECI's assigned IANA number to release.
const _ = 1 / (PEN - placeholderPEN)
