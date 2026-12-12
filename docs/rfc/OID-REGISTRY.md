# CECI OID registry

| | |
|---|---|
| Status | **Draft**, allocated by [RFC-005](RFC-005-ZERO-TRUST-CONTROL-PLANE.md). Root arc: placeholder RFC 5612 PEN 32473 until the IANA PEN is assigned. Becomes frozen when the first release that emits any of these OIDs is tagged. |
| Rule | An OID listed here is never reused for another meaning, even after it is deprecated. Changes to a structure get a new version number inside the structure, not a new OID, unless the change is incompatible. |

## 1. Root arc

```
id-ceci  OBJECT IDENTIFIER ::= { iso(1) org(3) dod(6) internet(1) private(4) enterprise(1) PEN }
         -- PEN: an IANA Private Enterprise Number registered for CECI (pending; see below)
```

**Status: waiting for an IANA Private Enterprise Number.** Registration is free
(<https://www.iana.org/assignments/enterprise-numbers/>) and must be done by the project owner. Nothing in
`id-ceci` may appear in a *final* release until the number is filled in here. Development and pre-release builds
use the placeholder below (amended 2026-12-12).

Alternatives that were checked and rejected:

| Option | Why not |
|---|---|
| Someone else's PEN, or a made-up "temporary" `1.3.6.1.4.1.x` | Squatting: the arc belongs to another organization and a later change of OID breaks every deployed verifier |
| UUID arc `2.25.<uuid>` (ITU-T X.667, needs no registration) | **Go cannot parse it in extensions or EKUs.** Its 128-bit component does not fit `asn1.ObjectIdentifier` (`[]int`); a certificate whose extension OID is `2.25.<uuid>.1.1` fails `x509.ParseCertificate` with `x509: malformed extension OID field`, which would break CECI's own mTLS and every Go verifier such as GIGI. (Verified with Go 1.24 and an OpenSSL-made certificate; `certificatePolicies` alone does parse, because Go 1.22 added `x509.OID` for policies only.) |

Until the PEN is assigned (locked decision C9), code and tests use the **RFC 5612 documentation PEN 32473**
(`1.3.6.1.4.1.32473`, reserved by IANA for examples and documentation) as a compile-time placeholder. Rules:

- Every OID is defined once, in `internal/pki/oids.go`; nothing else spells an OID.
- A unit test checks that every sub-identifier fits in `int32` and that a test certificate carrying every extension,
  EKU and policy OID round-trips through `x509.ParseCertificate`.
- A release guard (`internal/pki/oids_release.go`, compiled with `-tags release` in the release workflow and in
  GoReleaser) fails while the root arc is still `1.3.6.1.4.1.32473`, so no final release can ship with the
  placeholder. Pre-release tags (`v1.2.0-rc1`) build without that tag and may carry it (Mai, 2026-12-12), so PR 6,
  the first PR that puts these OIDs into real certificates, can be built and tried before the number arrives.
  Certificates issued with the placeholder must be reissued after the swap.

Throughout this document `id-ceci` stands for the root arc above.

## 2. Allocation

| OID | Name | Kind | Status | Defined in |
|---|---|---|---|---|
| `id-ceci.1` | `id-ceci-ce` | arc: certificate extensions | allocated | — |
| `id-ceci.1.1` | `id-ceci-ce-capabilities` | X.509 extension, **non-critical** | draft | §3 |
| `id-ceci.2` | `id-ceci-kp` | arc: extended key purposes | allocated | — |
| `id-ceci.2.1` | `id-ceci-kp-artifactSigner` | EKU (role `ceci:role:artifact-signer`) | draft | §4 |
| `id-ceci.2.2` | `id-ceci-kp-fleetAgent` | EKU | draft | §4 |
| `id-ceci.3` | `id-ceci-cp` | arc: certificate policies | allocated | — |
| `id-ceci.3.1` | `id-ceci-cp-shortLived-v1` | certificate policy | draft | §5 |
| `id-ceci.3.2` | `id-ceci-cp-codeSigning-v1` | certificate policy | draft | §5 |
| `id-ceci.3.3` | `id-ceci-cp-fleetEnrollment-v1` | certificate policy | draft | §5 |
| `id-ceci.4` | `id-ceci-ct` | arc: content / payload types | reserved | — |
| `id-ceci.5` | `id-ceci-alg` | arc: algorithm identifiers | reserved (CECI uses NIST/IETF OIDs; none defined) | — |
| `id-ceci.99` | `id-ceci-test` | arc: tests and experiments | allocated | MUST NOT appear in certificates issued by a production CECI |

Dotted examples with the placeholder PEN: `id-ceci-ce-capabilities` = `1.3.6.1.4.1.32473.1.1`;
`id-ceci-kp-artifactSigner` = `1.3.6.1.4.1.32473.2.1`.

## 3. `id-ceci-ce-capabilities`

```asn1
CECI-Capabilities-2026
DEFINITIONS EXPLICIT TAGS ::= BEGIN

id-ceci OBJECT IDENTIFIER ::= { 1 3 6 1 4 1 PEN }  -- PEN to be filled in, see section 1
id-ceci-ce-capabilities OBJECT IDENTIFIER ::= { id-ceci 1 1 }

CeciCapabilities ::= SEQUENCE {
  version       INTEGER { v1(1) },
  subject       UTF8String (SIZE (1..256)),                 -- "ceci://svc/<name>" | "ceci://user/<name>"
  project       [0] UTF8String (SIZE (1..64))   OPTIONAL,   -- project slug
  environment   [1] UTF8String (SIZE (1..64))   OPTIONAL,
  roles         [2] SEQUENCE SIZE (1..64) OF UTF8String OPTIONAL,
  scopes        [3] SEQUENCE SIZE (1..64) OF UTF8String OPTIONAL,  -- "glob:perm", e.g. "proj/plant2/env/prod/**:read"
  entitlements  [4] SEQUENCE SIZE (1..64) OF UTF8String OPTIONAL,  -- "feature:gigi:runtime"
  license       [5] LicenseBinding OPTIONAL,
  host          [6] UTF8String (SIZE (1..256))  OPTIONAL    -- "ceci://host/<id>"
}

LicenseBinding ::= SEQUENCE {
  licenseId   UTF8String (SIZE (1..128)),
  state       ENUMERATED { active(0), grace(1), expired(2) },
  notAfter    GeneralizedTime,
  graceUntil  GeneralizedTime
}

END
```

Rules:

- Criticality: **MUST be non-critical.** A critical unknown extension makes Go `crypto/x509`, OpenSSL and Windows
  CryptoAPI reject the certificate.
- Placement: only in leaf certificates whose CECI profile enables capabilities, and in code-signing leaves.
- Encoding: DER; `UTF8String` everywhere; lists sorted by byte order and without duplicates; total extension value
  ≤ 4096 bytes. Absent optional fields mean "not asserted", never "all".
- Semantics: a snapshot at issue time. Verifiers MUST still check the certificate's validity period, chain and
  revocation status. `license.state` lets a verifier apply its own policy offline (for example a banner in `grace`).
- Unknown `version`: verifiers MUST ignore the extension (treat as absent), not reject the certificate.
- Go mapping: `encoding/asn1` with `asn1:"optional,explicit,tag:N,utf8"` struct tags for the strings; the lists are
  `[]asn1.RawValue` of explicit `UTF8String` elements (`encoding/asn1` does not apply `utf8` to `[]string`). As
  built in `internal/pki/capabilities.go` (PR 6).

## 4. Extended key purposes

| Name | Meaning | Appears together with |
|---|---|---|
| `id-ceci-kp-artifactSigner` | The key may sign CECI-recorded release artifacts (`.gigipkg` manifests). Verifiers of artifacts MUST require it in addition to `id-kp-codeSigning` (1.3.6.1.5.5.7.3.3). | `id-kp-codeSigning`; also present in the code-signing intermediate's EKU list so Go's EKU nesting check passes |
| `id-ceci-kp-fleetAgent` | The certificate identifies a host enrolled through a fleet token. Informational for downstream services; CECI itself identifies hosts by serial. | `id-kp-clientAuth` (1.3.6.1.5.5.7.3.2) |

## 5. Certificate policies

Asserted in the `certificatePolicies` extension (non-critical), without qualifiers.

| Name | Asserts |
|---|---|
| `id-ceci-cp-shortLived-v1` | Validity ≤ 24 h; issued from a named CECI short-lived profile; renewal expected at about half the lifetime (CECI: 50%; `ceci agent`: 50% ± 10%, fixed per serial, RFC-005 §6.5); revocation is still published (CRL and trust stream). |
| `id-ceci-cp-codeSigning-v1` | Issued by the CECI code-signing intermediate; validity 15 min–24 h; issuance subject to the project's signing policy (optionally four-eyes); every issuance and every recorded artifact is in the hash-chained audit log. |
| `id-ceci-cp-fleetEnrollment-v1` | Key generated on the host; issued against a bounded fleet bootstrap token (max uses, expiry, CIDR allowlist, fixed project/service/profile). |

## 6. Non-OID identifiers used with these OIDs

Listed here so that every identifier a verifier meets is documented in one place.

| Identifier | Where | Defined in |
|---|---|---|
| `ceci://svc/<name>`, `ceci://user/<name>`, `ceci://host/<id>` | SAN URI, JWT `sub`/`host` | RFC-005 §6, §9 |
| `ceci-envelope/v1`, `application/vnd.ceci.license+json; v=1`, `application/vnd.ceci.attestation+json; v=1` | signed envelopes | RFC-005 §4, §7.3 |
| `ceci+jwt` | JWT `typ` header | RFC-005 §6.4 |
| `urn:ceci:problem:*` | RFC 9457 `type` | RFC-005 §5.6 |
| `ceci_pat_`, `ceci_enr_`, `ceci_flt_` | token prefixes | DESIGN.md §6.1, §5.5; RFC-005 §9.1 |
