//go:build release

package pki

// Release guard (RFC-005, decision C9): a final release build must not ship
// the RFC 5612 documentation PEN (pre-releases build without this tag). If
// PEN in oids.go is ever set back to it, this constant divides by zero and
// the build fails with "division by zero".
const _ = 1 / (PEN - placeholderPEN)
