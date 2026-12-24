# RFC-005: On-prem zero-trust control plane (milestone M5)

| | |
|---|---|
| Status | Accepted; being implemented PR by PR (see [`M5-PROGRESS.md`](M5-PROGRESS.md)). Decisions C3, C5, C7, C9, C10, C13 locked by Mai on 2026-12-11 (PR #6 review). |
| Baseline | `main` at `0bf4f47` (v0.1.0-rc1, milestone M4 complete) |
| Covers | M5A license controller · M5B capability certs and scoped JWTs · M5C code-signing sub-CA · M5D fleet enrollment · M5E platform polish |
| Companion | [`OID-REGISTRY.md`](OID-REGISTRY.md) (normative for every OID used here) |

The key words MUST, SHOULD and MAY are used as in RFC 2119.

---

## 0. Summary

CECI becomes the trust, identity, licensing and code-signing backbone for an on-prem suite (GIGI runtime, an
IT asset audit agent fleet of 770 to 2,000+ hosts, an evidence vault) at sites without Active Directory. It still
runs as one process with one SQLite file. M5 adds:

1. **M5A**: a signed license file in an algorithm-agile, multi-signature envelope (Ed25519 at launch, ML-DSA-65
   added when the project moves to Go 1.27), a license state machine that degrades gradually and
   never destroys or locks data, and audit, metrics and webhooks for every state change.
2. **M5B**: downstream services verify CECI identities **offline**: a capabilities extension in X.509 leaf
   certificates, short-lived EdDSA JWTs from `POST /v1/auth/token`, a JWKS endpoint with key rotation, and
   certificate lifetimes of 4 to 24 hours.
3. **M5C**: an EKU-constrained code-signing intermediate CA, short-lived signer certificates, optional four-eyes
   approval for signing, a record of every signed artifact, per-issuer CRLs, and a persistent, resumable SSE
   trust-event stream.
4. **M5D**: reusable, bounded fleet bootstrap tokens, a host inventory with heartbeats, and paginated search plus
   bulk revocation.
5. **M5E**: `${kv:collection/key}` interpolation in configs, custom roles, and an **offline** Shamir utility for
   splitting a cold backup of the master key (never in the boot path).

Section 12 lists **where the M5 brief conflicts with existing invariants or code** and the resolution of each;
the ones marked **locked** were decided in review. Section 13 is the PR plan.

---

## 1. What exists today (grounding)

Everything below was read from the code at `0bf4f47`. Paths are relative to the repository root.

| Area | As built | M5 relevance |
|---|---|---|
| Router | `chi`, all API under **`/v1`** (not `/api/v1`), public `/pki/ca.pem`, `/pki/chain.pem`, `/pki/crl.pem`, `/healthz`, `/readyz`, `/metrics`; the SPA catches every other path (`internal/server/server.go` `Handler`) | New routes go under `/v1`; `/.well-known/jwks.json` must be registered before the SPA fallback |
| Middleware | `recoverer → requestInfo → securityHeaders → accessLog → authenticate`; `requireAuth` per group | `authenticate` treats **any** `Authorization: Bearer` value as a CECI API token (`ceci_pat_…`) and answers 401 otherwise |
| AuthN | bearer API token, then session cookie (+CSRF), then mTLS client cert mapped via `cert_serials.principal_id` (`certs.ClientPrincipal`) | The token endpoint reuses both mTLS and API-token callers |
| AuthZ | `auth.Principal.Can(perm, resource)`: role bindings with globs (`*`, `**`), five fixed perms (`read reveal write admin audit`), API-token scopes `glob:perm` intersected (`internal/auth/rbac.go`). Roles are a **static Go map** `auth.Roles` | Custom roles change the role lookup; JWT scope intersection reuses `Match` |
| Errors | RFC 9457 `application/problem+json` via `problem()` | 402 answers follow the same format, with extension members |
| PKI | ECDSA P-384 root (`MaxPathLen 1`), P-256 intermediate (`MaxPathLen 0`), rotation keeps old intermediates for verification. Leaves: `server`, `client`, `server+client`. Identity SAN URI `ceci://svc/<name>`. Minimum TTL **1h** (`certs.buildRequest`). No CRL distribution point in leaves | The root's path length allows a sibling code-signing intermediate; the 1h minimum blocks 15-minute signer certs on the existing path |
| Revocation | `cert_serials.revoked_at` loaded into an in-memory deny-list checked in `VerifyConnection`; `/pki/crl.pem` is signed by the **current** intermediate and lists revoked serials from **every** intermediate | Per-issuer CRLs are needed (section 12, item C10) |
| Enrollment | `enroll_tokens`: single use, one service, one cert name, optional single CIDR, TTL 1m to 7d; `POST /v1/enroll` with a CSR; `POST /v1/pki/renew` over mTLS | Fleet tokens generalize this; renewal stays as is |
| Agent | `ceci agent` polls every 10 min (`check_every`), renews at 30% remaining, syncs owned certs. **No heartbeat**, no SSE | Inventory needs a heartbeat; short TTLs want jitter and push-triggered renewal |
| Audit | Two SHA-256 hash chains (`event`, `read`), `LogTx` commits the audit row in the same transaction as the change; `Read` samples per `(actor, action, resource, outcome)` window | High-volume M5 operations (token mint, heartbeat) use the `read` class |
| Live updates | In-process `bus` in `internal/server/events.go`, published `AfterCommit`, SSE without event IDs, streams end after 15 min, overflow sends `reload` | Trust events need IDs and `Last-Event-ID` replay |
| Four-eyes | `change_requests`: `env_id NOT NULL`, `action CHECK IN ('put','delete','rollback')`, replays the original HTTP request | Cannot hold signing requests without a table rebuild; M5C adds its own table |
| Crypto at rest | AES-256-GCM envelope, `Keyring` from `file:` or `env:` only; `settings.master_key_check` proves the key | Unchanged: unattended key loading stays. Shamir is an offline CLI for backup copies only (C13) |
| Metrics | Hand-written Prometheus text, no client library (`internal/server/metrics.go`) | New gauges follow the same pattern |
| Migrations | Embedded `internal/store/migrations/NNNN_*.sql`, applied in order with foreign keys off, then `foreign_key_check`. Latest: `0007_totp.sql` | M5 adds `0008`–`0014` |
| Dependencies | `go 1.26.0`; `go-jose/v4` already present (OIDC); no `circl`, no BLAKE3 | **No new dependency in M5**: JWT/JWKS use `go-jose`, envelopes use stdlib `crypto/ed25519`; ML-DSA-65 arrives via stdlib `crypto/mldsa` with Go 1.27 (C7) |
| Repository licence | MIT | Licence enforcement is contractual and transparent, not DRM (section 12, C8) |

Not built, although `DESIGN.md` mentions them: the Unix socket listener, the `passphrase` KEK source, signed daily
audit anchors. M5 does not depend on any of them.

---

## 2. Cross-cutting design rules

1. **No new process, no new file.** All state is in the existing `ceci.db`. Every background job is a goroutine
   started from `Server.Run` or `certs.Manager.Run`.
2. **New tables are additive.** No M1–M4 column changes meaning. `ALTER TABLE … ADD COLUMN` with defaults that
   reproduce today's behaviour, or new tables.
3. **Every state change writes its audit row in the same transaction** (`audit.Logger.LogTx`), as M1–M4 do.
4. **High-volume, low-risk operations** (JWT minting, heartbeats, renewals by short-lived agents) are logged with
   `audit.Logger.Read` (sampled `read` chain). Denials always use the `event` chain.
5. **Secrets at rest**: private keys (JWT, release-signing, code-signing CA) use `Keyring.Seal` with AAD
   `"<table>/<id>"`, as `certkey/<name>` does today.
6. **Gating is explicit**: one helper, `license.Require(feature)`, returns either nil or a typed `*LicenseError`
   that `Server.fail` maps to 402. Nothing else in the code reads the license state.
7. **Pure Go, `CGO_ENABLED=0`**. CI adds a cross-build job for `{linux,windows}×{amd64,arm64}` (section 13).

---

## 3. SQLite schema additions and migration plan

All timestamps are Unix milliseconds, as in `0001_init.sql`. Each migration is one file and lands in the PR that
first uses it (section 13). None rewrites existing rows except `0010` (adds a defaulted column).

### 3.1 `0008_license.sql` (M5A)

```sql
-- Signed license files. The envelope is kept byte for byte, so it can be re-verified and exported.
CREATE TABLE licenses (
  id             INTEGER PRIMARY KEY,
  license_id     TEXT NOT NULL,                 -- from the payload
  customer       TEXT NOT NULL,                 -- payload customer.name, for display
  envelope       BLOB NOT NULL,                 -- the uploaded file, unchanged
  payload        TEXT NOT NULL,                 -- verified payload JSON (copy, for queries and UI)
  sha256         TEXT NOT NULL UNIQUE,          -- of envelope; the same file cannot be stored twice
  vendor_kids    TEXT NOT NULL,                 -- JSON list of the kids that verified it, e.g. ["ed25519:…"]
  issued_at      INTEGER NOT NULL,
  not_before     INTEGER NOT NULL,
  not_after      INTEGER NOT NULL,
  grace_days     INTEGER NOT NULL,
  active         INTEGER NOT NULL DEFAULT 0,
  uploaded_by    TEXT NOT NULL,
  uploaded_at    INTEGER NOT NULL,
  replaced_at    INTEGER
);
CREATE UNIQUE INDEX licenses_one_active ON licenses(active) WHERE active = 1;
```

Runtime state (computed, but persisted so restarts do not re-announce transitions) lives in `settings`:
`license.state`, `license.state_since`, `license.clock_high_water` (section 5.4), and
`license.notice.<license_id>.<first 12 hex of the envelope SHA-256>.<days>` (warnings already sent; the hash
makes a renewed file with the same `license_id` warn again before its own end; `grace.<n>` for day *n* of GRACE).

### 3.2 `0009_trust.sql` (M5B/M5C)

```sql
-- Durable, ordered trust events for SSE replay (Last-Event-ID). Pruned after 7 days.
CREATE TABLE trust_events (
  seq   INTEGER PRIMARY KEY,                    -- the SSE id
  ts    INTEGER NOT NULL,
  type  TEXT NOT NULL,                          -- see section 8.2
  data  TEXT NOT NULL                           -- JSON, never secret
);
CREATE INDEX trust_events_ts ON trust_events(ts);

-- Which CA signed a serial: per-issuer CRLs and code-signing isolation.
ALTER TABLE cert_serials ADD COLUMN issuer_fp TEXT NOT NULL DEFAULT '';   -- SHA-256 of the issuing CA cert; '' = legacy row
ALTER TABLE cert_serials ADD COLUMN purpose   TEXT NOT NULL DEFAULT 'mtls' CHECK(purpose IN ('mtls','codesign'));
CREATE INDEX cert_serials_issuer ON cert_serials(issuer_fp, revoked_at);
```

A one-time Go step after the migration fills `issuer_fp` for legacy rows by checking each stored leaf against the
known intermediates (stored PEM in `certificates`); rows whose leaf is gone keep `''` and stay on the legacy CRL
(section 7.4).

*(As built in PR 4.)* `seq` is `INTEGER PRIMARY KEY AUTOINCREMENT`, so a sequence number is never reused even after
every row was pruned (a client's `Last-Event-ID` must never name a different event). The backfill runs once and
records its result in the `pki.issuer_fp_backfill` setting. New serials get `issuer_fp` from the CA whose key
signed them (matching `AuthorityKeyId` and checking the signature).

### 3.3 `0010_tokens.sql` (M5B)

```sql
-- Instance signing keys: JWT (EdDSA) and release attestations. One row per key and algorithm; keys that sign
-- together (an algorithm set, e.g. Ed25519 now and Ed25519 + ML-DSA-65 later) share set_id.
CREATE TABLE signing_keys (
  kid          TEXT PRIMARY KEY,                -- base64url(SHA-256(public key))[:22]
  set_id       TEXT NOT NULL,                   -- keys that sign the same envelope
  purpose      TEXT NOT NULL CHECK(purpose IN ('jwt','release')),
  alg          TEXT NOT NULL,                   -- 'Ed25519' (JWT alg EdDSA) | later 'ML-DSA-65'
  public_key   BLOB NOT NULL,                   -- raw public key
  private_enc  BLOB NOT NULL,                   -- Keyring.Seal, AAD "signing_keys/<kid>"
  dek          BLOB NOT NULL,
  state        TEXT NOT NULL CHECK(state IN ('next','active','retiring','retired')),
  created_at   INTEGER NOT NULL,
  activated_at INTEGER,
  retire_at    INTEGER,                         -- stops signing
  expires_at   INTEGER                          -- leaves the JWKS
);
CREATE INDEX signing_keys_purpose ON signing_keys(purpose, state);

-- Audiences a JWT may be minted for, and the ceiling of what such a token can carry.
CREATE TABLE token_audiences (
  id                INTEGER PRIMARY KEY,
  name              TEXT NOT NULL UNIQUE,       -- the aud value, e.g. "gigi-mother"
  project_id        INTEGER REFERENCES projects(id) ON DELETE CASCADE,  -- NULL = any project
  max_ttl_ms        INTEGER NOT NULL DEFAULT 900000,                   -- 15 min
  scope_ceiling     TEXT NOT NULL DEFAULT '["**:read"]',               -- glob:perm list
  feature_ceiling   TEXT NOT NULL DEFAULT '[]',                        -- entitlements this audience may see
  require_mtls      INTEGER NOT NULL DEFAULT 1,                        -- caller must use a client cert
  created_by        TEXT NOT NULL,
  created_at        INTEGER NOT NULL
);

-- Named certificate profiles (the short-lived ones are new; the built-in names keep today's meaning).
CREATE TABLE cert_profiles (
  name        TEXT PRIMARY KEY,                 -- e.g. "agent-8h"
  params      TEXT NOT NULL,                    -- JSON: base profile, ttl, renew_at, capabilities, key types
  builtin     INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL
);
```

Issued JWTs are **not** stored (stateless, short TTL). Revocation is by subject (section 6.6).

*(As built in PR 5.)* PR 5 created `0010_tokens.sql` with `signing_keys` and `token_audiences` only. `cert_profiles`
comes with capability certificates (PR 6) in its own migration, so every later migration number in this section
is one higher than written here (see `M5-PROGRESS.md`). Two partial unique indexes allow at most one `active` and one
`next` key per `(purpose, alg)`. A retired key keeps its row (public key, dates) for the record, but its
`private_enc` and `dek` are overwritten with empty blobs.

### 3.4 `0011_codesign.sql` (M5C)

```sql
-- Per-project signing policy (four-eyes, max signer TTL). '{}' = signing disabled for the project.
ALTER TABLE projects ADD COLUMN signing_policy TEXT NOT NULL DEFAULT '{}';

-- Waiting signing requests (four-eyes). Separate from change_requests, whose env_id and action CHECK do not fit.
CREATE TABLE signing_requests (
  id                INTEGER PRIMARY KEY,
  project_id        INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  kind              TEXT NOT NULL CHECK(kind IN ('cert','digest')),
  request           TEXT NOT NULL,              -- JSON: csr PEM or {digest_alg, digest, name, version}; public data
  requested_by      INTEGER,
  requested_by_name TEXT NOT NULL,
  reason            TEXT NOT NULL DEFAULT '',
  status            TEXT NOT NULL DEFAULT 'pending'
                    CHECK(status IN ('pending','approved','rejected','cancelled','expired','issued')),
  decided_by        INTEGER,
  decided_by_name   TEXT NOT NULL DEFAULT '',
  decision_note     TEXT NOT NULL DEFAULT '',
  result            TEXT NOT NULL DEFAULT '',   -- serial or artifact id once issued
  created_at        INTEGER NOT NULL,
  expires_at        INTEGER NOT NULL,           -- default 24h
  decided_at        INTEGER
);
CREATE INDEX signing_requests_project ON signing_requests(project_id, status);

-- Every artifact digest CECI signed or recorded: the signing receipt.
CREATE TABLE signed_artifacts (
  id              INTEGER PRIMARY KEY,
  project_id      INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name            TEXT NOT NULL,                -- e.g. "payroll-sync.gigipkg"
  version         TEXT NOT NULL DEFAULT '',
  digest_alg      TEXT NOT NULL CHECK(digest_alg IN ('sha-256','sha-512','blake3-256')),
  digest          TEXT NOT NULL,                -- lowercase hex
  signer_id       INTEGER,
  signer_name     TEXT NOT NULL,
  cert_serial     TEXT NOT NULL DEFAULT '',     -- signer cert (path A) or '' (path B)
  attestation     BLOB,                         -- CECI-signed envelope (path B), section 4
  approved_by     TEXT NOT NULL DEFAULT '',
  request_id      TEXT NOT NULL DEFAULT '',
  revoked_at      INTEGER,
  created_at      INTEGER NOT NULL
);
CREATE INDEX signed_artifacts_digest ON signed_artifacts(digest_alg, digest);
CREATE INDEX signed_artifacts_project ON signed_artifacts(project_id, id);
```

*(As built.)* PR 7 shipped `0012_codesign.sql` without `signing_requests`; PR 8 added it as
`0013_signing_requests.sql` with two more columns: `requested_by_kind` (user or service, so approval can re-check
that the requester is still the same, enabled principal) and `result_data` (the issued signer certificate and chain
as JSON, so the requester can fetch it from the request).

Code-signing leaf certificates live only in `cert_serials` (`purpose = 'codesign'`, `cert_id NULL`), not in
`certificates`, so CI signing every few minutes does not flood the certificate inventory or its unique names.

*(As built in PR 7.)* The migration is `0012_codesign.sql`, numbered one higher than this section, like every
migration since PR 5. Differences from the sketch above:

- `signing_requests` is left to PR 8 (four-eyes).
- `cert_serials` gains `project_id` (NULL for mTLS serials), so a project's signers can be listed and revoked.
- `signed_artifacts` gains `revoke_reason`.

### 3.5 `0012_fleet.sql` (M5D)

```sql
CREATE TABLE fleet_tokens (
  id            TEXT PRIMARY KEY,               -- public part of ceci_flt_<id>_<secret>
  secret_hash   TEXT NOT NULL,                  -- SHA-256, as enroll_tokens
  name          TEXT NOT NULL UNIQUE,           -- e.g. "audit-agents-plant2"
  project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  principal_id  INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,  -- the service hosts act as
  env           TEXT NOT NULL DEFAULT '',       -- fixed environment claim, '' = none
  cert_profile  TEXT NOT NULL REFERENCES cert_profiles(name),
  allow_cidrs   TEXT NOT NULL DEFAULT '[]',     -- JSON list; empty = refuse (must be explicit)
  max_uses      INTEGER NOT NULL CHECK(max_uses BETWEEN 1 AND 100000),
  uses          INTEGER NOT NULL DEFAULT 0,
  expires_at    INTEGER NOT NULL,
  revoked_at    INTEGER,
  created_by    TEXT NOT NULL,
  created_at    INTEGER NOT NULL
);

CREATE TABLE hosts (
  id             INTEGER PRIMARY KEY,
  project_id     INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  principal_id   INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  fleet_token_id TEXT REFERENCES fleet_tokens(id) ON DELETE SET NULL,
  hostname       TEXT NOT NULL,
  hostname_norm  TEXT NOT NULL,                 -- lower(hostname), for search
  machine_hash   TEXT NOT NULL,                 -- SHA-256(machine-id | MachineGuid | product UUID) from the agent
  os             TEXT NOT NULL DEFAULT '',
  arch           TEXT NOT NULL DEFAULT '',
  agent_version  TEXT NOT NULL DEFAULT '',
  cert_id        INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
  serial         TEXT NOT NULL DEFAULT '',      -- current identity serial
  not_after      INTEGER NOT NULL DEFAULT 0,
  last_ip        TEXT NOT NULL DEFAULT '',
  last_seen_at   INTEGER,
  labels         TEXT NOT NULL DEFAULT '{}',
  enrolled_at    INTEGER NOT NULL,
  revoked_at     INTEGER,
  revoke_reason  TEXT NOT NULL DEFAULT '',
  UNIQUE(project_id, machine_hash)
);
CREATE INDEX hosts_name     ON hosts(project_id, hostname_norm, id);
CREATE INDEX hosts_ip       ON hosts(last_ip);
CREATE INDEX hosts_serial   ON hosts(serial);
CREATE INDEX hosts_expiry   ON hosts(project_id, not_after, id);
CREATE INDEX hosts_seen     ON hosts(project_id, last_seen_at, id);
CREATE INDEX hosts_active   ON hosts(project_id, id) WHERE revoked_at IS NULL;
```

At 2,000 rows every filter is fast even as a scan; the indexes exist for stable keyset pagination
(`ORDER BY <col>, id` with `WHERE (<col>, id) > (?, ?)`) and to stay fast at 50,000 hosts.

*(As built in PR 9.)* Both tables landed together in `0014_fleet.sql` (two higher than this section, like every
migration since PR 8), so PR 10 needs no migration and the M5E files become `0015_roles.sql` and
`0016_interpolation.sql`. Differences from the sketch above:

- `hosts` gains `check_every_s` (the agent's reported check interval, used for the stale rule) and `uptime_s`.
- An extra partial index `hosts_cert(cert_id) WHERE cert_id IS NOT NULL` lets a certificate renewal update the
  host's `serial` and `not_after` in the same transaction.

### 3.6 `0013_roles.sql` (M5E)

```sql
CREATE TABLE roles (
  name        TEXT PRIMARY KEY,                 -- must not equal a built-in role
  description TEXT NOT NULL DEFAULT '',
  perms       TEXT NOT NULL,                    -- JSON list of auth.Perm
  created_by  TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);
```

### 3.7 `0014_interpolation.sql` (M5E)

```sql
-- Opt-in per config file, so existing files that happen to contain "${kv:" render unchanged.
ALTER TABLE config_files ADD COLUMN interpolate INTEGER NOT NULL DEFAULT 0;
```

*(As built in PR 12.)* The file is `0016_interpolation.sql`, with exactly this column.

The offline Shamir utility (section 10.3) needs no schema: it never touches the database.

### 3.8 Migration safety

- Every migration runs inside the existing `applyMigration` (foreign keys off, then `foreign_key_check`).
- `ceci restore` of an M4 backup into an M5 binary works: migrations run on open.
- Downgrade gap (existing): `store.migrate` skips migrations `<= PRAGMA user_version` but does **not** refuse a
  database newer than the binary, so an M4 binary would open an M5 database and silently ignore the new tables
  (fleet hosts, code-signing serials, trust events). PR 3 adds a
  check: refuse to start when `user_version` is above the highest embedded migration, with a clear message. This is
  the only change to M1–M4 start-up behaviour, and it only affects downgrades.
- Tests: one `store` test per migration opens a database built by `0001`–`0007` with fixture rows and checks the
  rows still read the same.

---

## 4. CECI Signed Envelope v1 (license files and release attestations)

One format serves two purposes: **license files** (signed by the vendor) and **release attestations** (signed
by the CECI instance, section 7.3). Signing bytes, not a re-serialized structure, removes canonicalization from the
trust path (the DSSE approach). The envelope is **algorithm-agile and multi-signature from day one** (locked
decision C7): M5 started with Ed25519 only; ML-DSA-65 came with Go 1.27 as a second signature, without changing the
format (section 4.7).

### 4.1 Envelope

A UTF-8 JSON file, extension `.cecilic` for licenses and `.ceciatt` for attestations:

```json
{
  "format": "ceci-envelope/v1",
  "context": "ceci-license-v1",
  "payload_type": "application/vnd.ceci.license+json; v=1",
  "payload": "<base64url, no padding, of the exact payload bytes>",
  "signatures": [
    { "alg": "Ed25519", "key_id": "ed25519:<kid>", "sig": "<base64url>" }
  ]
}
```

Since Go 1.27 a license carries a second entry
`{ "alg": "ML-DSA-65", "key_id": "mldsa65:<kid>", "sig": "…" }`.

- `kid` = `base64url(SHA-256(raw public key))`, first 22 characters (132 bits).
- `context` (domain separation) is one of: `ceci-license-v1`, `ceci-artifact-v1`. A verifier states which context it
  expects; any other value is rejected, so a release attestation can never be replayed as a license or the other
  way round.
- Unknown top-level members: rejected. Maximum file size: 64 KiB. At most 8 signatures.

### 4.2 What is signed (pre-authentication encoding)

```
PAE = "CECIENV1" || SP || len(context) || SP || context
                 || SP || len(payload_type) || SP || payload_type
                 || SP || len(payload) || SP || payload
```

`len` is the ASCII decimal byte length; `SP` is one 0x20 byte. Every signature in the envelope signs the **same PAE
bytes**; the context is inside the signed bytes for every algorithm (no reliance on per-algorithm context
parameters).

| alg | Status | Operation | Sizes |
|---|---|---|---|
| `Ed25519` | **M5** | RFC 8032 pure Ed25519, stdlib `crypto/ed25519.Sign` | 32-byte public key, 64-byte signature |
| `ML-DSA-65` | **built** (4.7) | FIPS 204 ML-DSA-65, pure (not HashML-DSA), hedged; stdlib `crypto/mldsa`; FIPS 204 context string = the envelope `context` | 1,952-byte public key, 3,309-byte signature |

No separate digest is computed for signing; the schemes hash internally. The envelope's SHA-256 (of the file) is
stored and shown as its fingerprint. Digests such as `blake3:<hex>` appear only as opaque fields inside payloads
(locked decision C5).

Code: `internal/sigenv` with a small interface, so adding an algorithm is one new file:

```go
type Signer interface {
    Alg() string            // "Ed25519", later "ML-DSA-65"
    KeyID() string          // "ed25519:<kid>"
    Sign(context string, pae []byte) ([]byte, error) // context: for algorithms with their own context parameter
}
type Verifier interface {
    Alg() string
    KeyID() string
    Verify(context string, pae, sig []byte) bool
}
```

### 4.3 Verification policy

The package's only verification entry point takes the expected context as a **required** argument; there is no
variant without it, so a caller cannot forget it:

```go
// Open verifies env and returns its payload. expectedContext ("ceci-license-v1" or
// "ceci-artifact-v1") and expectedType are required; a mismatch is an error.
func Open(env []byte, expectedContext, expectedType string, trust TrustSet) (payload []byte, err error)
```

PR 2 tests that a valid license envelope fails `Open` with `ceci-artifact-v1` and the other way round.

A verifier holds a **trust set**: verifier keys, each marked `required` or `optional`, for one context.
It MUST:

1. Parse strictly, check `format`, `context` and `payload_type` are the ones it expects.
2. For every `required` key in the trust set: a signature with that `key_id` is present and verifies.
3. For every signature whose `key_id` is in the trust set but marked `optional`: it verifies (a present but invalid
   signature rejects the envelope; an absent one is fine).
4. Signatures with unknown `key_id`s or unknown `alg`s are ignored (this is what keeps old binaries working when a
   new algorithm is added).
5. Only then decode the payload.

Migration path to hybrid, as first planned (no flag day). **Superseded on 2026-12-21 (Mai):** both keys are `required`
from the first version with ML-DSA-65, see section 4.7.

| Phase | Vendor signs with | Pinned in new builds | Old builds (Ed25519 only) |
|---|---|---|---|
| M5 | Ed25519 | Ed25519 `required` | — |
| Go 1.27 release | Ed25519 + ML-DSA-65 | Ed25519 `required`, ML-DSA-65 `optional` | ignore the ML-DSA signature, still verify |
| later major release | Ed25519 + ML-DSA-65 | both `required` (hybrid AND: a forger must break both) | still verify the Ed25519 signature |

### 4.4 License payload (`application/vnd.ceci.license+json; v=1`)

```json
{
  "v": 1,
  "license_id": "LIC-2026-0042",
  "customer": { "name": "Example Manufacturing GmbH", "id": "CUST-0193" },
  "issued_at":  "2026-12-01T00:00:00Z",
  "not_before": "2026-12-01T00:00:00Z",
  "not_after":  "2027-12-01T00:00:00Z",
  "grace_period_days": 21,
  "instance": "sha256:ab12…",
  "limits": { "max_agents": 1000 },
  "features": ["feature:gigi:runtime", "feature:gigi:sap_adapter", "feature:vault:merkle",
               "feature:fleet", "feature:codesign"],
  "notes": ""
}
```

| Field | Rule |
|---|---|
| `v` | MUST be `1`. Unknown fields: rejected (strict). New fields arrive with `v: 2`. |
| `license_id` | `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` (it appears in settings keys and a metric label) |
| `customer` | `name` required, at most 200 bytes; `id` optional, at most 200 bytes |
| `notes` | optional, at most 1024 bytes |
| times | RFC 3339 UTC strings ending in `Z`, at most millisecond precision; `issued_at ≤ not_before < not_after` |
| `grace_period_days` | integer 0–30; the 14–30 days of the brief are a vendor policy, the format allows 0 |
| `instance` | optional. When present it MUST equal `sha256:<fingerprint of this CECI's root CA>` (`certs.CAInfo().Fingerprint`). Binds a license to one installation without phoning home |
| `limits` | non-negative integers; `0` or absent = unlimited. v1 defines `max_agents` only (section 12, C4) |
| `features` | strings matching `^feature(:[a-z0-9_]+){1,3}$`, at most 128, no duplicates |

### 4.5 Vendor trust set

- **Official builds**: the vendor's public keys (with their `required`/`optional` flag) are compiled in from
  `internal/license/vendor_keys.json` (checked in, public) and printed by `ceci license show` and `ceci doctor`.
- **`license.trust_bundle`** (`ceci.yaml`, a JSON file of the same shape) is honoured **only when the build has no
  compiled-in keys** (someone who builds CECI with `vendor_keys.json` set to `[]`). Other builds ignore it and say so in
  the log. This keeps official builds' rules unambiguous and lets anyone who builds from the MIT source see and change
  them.
- Vendor key rotation: a build may pin several trust sets; a license verifies if it satisfies any one of them.
  `vendor_keys.json` (and `license.trust_bundle`) is therefore one `ceci-trust/v1` object or a JSON array of them;
  `[]` pins nothing. Every set must be for context `ceci-license-v1`.
- **The vendor keys (Mai, 2026-12-24)** are in this repository, so every build from it has them. Both are required:
  `ed25519:_h3af0WwoDeOPfzNs_xLOH` and `mldsa65:8TJIQzNPigtP59A8YJiD6Z`. Mai made them with `ceci-license keygen` and
  keeps the private keys. `TestBuiltInVendorKeys` pins the ids, so a change is always on purpose.
- A stored license is verified again at every start. If this build no longer trusts its key, or the license is
  bound to another `instance`, CECI reports `UNLICENSED` with the reason.

### 4.6 Vendor tool

`cmd/ceci-license` (in this repository, **not** shipped in release archives): `keygen`, `sign payload.json`,
`inspect file.cecilic`, `verify --keys vendor_keys.json`. Private keys never touch a CECI server.

### 4.7 ML-DSA-65 (as built)

License files and release attestations are signed with Ed25519 **and** ML-DSA-65, and both must verify. A forger has to
break both.

- **Why required at once (Mai, 2026-12-21).** There was no final release and no built-in vendor key, so there were hardly
  any older verifiers to protect. While a signature is optional, whoever breaks Ed25519 leaves the other one out.
- **Signature.** Pure ML-DSA-65 over the same PAE bytes, hedged, with the envelope's `context` as the FIPS 204 context
  string. An envelope grows by about 4.5 KB. Private keys are stored as their 32-byte seed.
- **Release keys.**
  - A new set holds one key of each algorithm, and `set_id` is the key id of its Ed25519 key. `/pki/release-keys.json`
    marks both `required`.
  - A set never gains a key later, because its earlier attestations would stop verifying. A set from before ML-DSA-65
    therefore signs on with Ed25519 until an owner rotates it. `ceci doctor` says so.
  - Rotating replaces the whole set. Withdrawing any key of a set withdraws the set.
  - In `POST …/rotate` and the `release_keys.rotated` event, `active` is the set id, the same value as before.
    The audit row `codesign.digest.sign` lists `key_ids` instead of one `key_id`.
  - `pki.release_keys: ed25519` makes new sets without ML-DSA-65, for a verifier that cannot check it yet. Set it before
    the first attestation, or rotate afterwards.
- **Older CECI versions** refuse an attestation of a two-key set ("uses ML-DSA-65, which this build cannot verify").
  They still verify older sets from the same file. Run on a newer database, they sign with the Ed25519 key alone,
  and that attestation is refused everywhere.
- **Vendor keys.** `ceci-license keygen` writes `vendor-ed25519.key`, `vendor-mldsa65.key` (both PKCS#8) and a trust file
  that requires both. `sign` takes `--key` once per key.
- **`ceci verify-bundle`** prints the algorithms that verified.
- **Tests.** A golden file with both signatures (`license-v1-hybrid.cecilic`); either signature missing, swapped, changed
  or made with another context; upgrade, rotation, concurrent rotations and withdrawal of a set. A one-off check with
  an independent implementation (`dilithium-py`) accepted CECI's signature.
- **Not post-quantum yet:** certificates (C6) and service JWTs, which live for minutes.

---

## 5. M5A: license controller

### 5.1 Package and wiring

`internal/license`: `Controller{st, audit, notify, clock}` with `Apply(envelope)`, `State()`, `Require(feature)`,
`Run(ctx)` (one-minute ticker). Built in `cmd/ceci/serve.go` after `app.Open`, passed in `server.Deps`, also given to
`certs.Manager` (fleet enrollment and code signing call `Require`).

### 5.2 States

| State | Meaning |
|---|---|
| `UNLICENSED` | No license loaded. **All M1–M4 features and all ungated M5 features work.** Gated M5 features answer 402 |
| `NOT_YET_VALID` | Loaded, `now < not_before`. Treated like `UNLICENSED` for gating; banner says when it starts |
| `ACTIVE` | `not_before ≤ now < not_after` |
| `GRACE` | `not_after ≤ now < not_after + grace_period_days` |
| `EXPIRED` | `now ≥ not_after + grace` |

An envelope that fails verification is **never stored**; `apply` answers 400 with the reason. A stored license
cannot become invalid later except when a new build no longer pins its vendor key; it is then reported as
`UNLICENSED` with the reason `vendor key no longer trusted`.

### 5.3 State machine

```
              apply(valid)                         now ≥ not_before
UNLICENSED ───────────────▶ NOT_YET_VALID ─────────────────────────▶ ACTIVE
     ▲                           │ apply(valid, current)                │ now ≥ not_after
     │ remove (owner, reason)    └──────────────────────────▶ ACTIVE    ▼
     │                                                               GRACE ── now ≥ not_after+grace ──▶ EXPIRED
     └──────────── any state ◀── remove ──                            ▲                                  │
                                                                       └──── apply(newer, valid) ◀────────┘
                                                                         (from GRACE or EXPIRED → ACTIVE)
```

- The state is a pure function `Eval(license, now)`; the controller only persists the result and acts on changes.
- On each change: `license.state` audit event (old, new, license_id, not_after), trust event `license.state`
  (section 8.2), webhook through the existing `certs` notifier settings, metrics updated.
- Warnings before `not_after` at 30, 14, 7 and 1 days, and daily during `GRACE`: `license.warning` audit event and a
  webhook, sent once per threshold (`settings` `license.notice.<license_id>.<days>`, like `cert_notices`).
- Replacing a license: the new envelope must verify; `active` moves in one transaction; the old row keeps
  `replaced_at`. A license with an **earlier** `not_after` than the active one needs `"force": true` and a
  `reason` (audited), so an old file cannot be re-applied by mistake. So does a license that is still
  `NOT_YET_VALID` while the active one is `ACTIVE` or `GRACE` (it would switch licensed features off until it
  starts). A license that is already `EXPIRED` is refused. The same file twice answers 409.
- Every refused upload is audited (`license.apply`, outcome `error`, with the reason); nothing is stored.
- *(As built in PR 3.)* Warnings and state changes go to the certificate notification webhooks (Settings →
  Notifications) with `event` `license.warning` / `license.state` and `license_id` instead of `certificate`. A
  failed webhook is logged and audited (`license.notify`, outcome `error`) and not retried; the audit event is
  the record. Day 0 of GRACE is announced by the state change, so the daily GRACE warning starts on day 1.

### 5.4 Clock rollback

The controller keeps `license.clock_high_water = max(seen now)` (written at most every 10 minutes). If the wall
clock is more than 1 hour behind it, evaluation uses the high-water mark, a `license.clock_skew` audit event is
written once per process start while the skew lasts, and the UI shows the skew. Nothing is locked or deleted;
it only stops a clock rollback from extending a license. If the clock was wrongly set into the future, the
high-water mark would keep a license looking older than it is: `ceci license reset-clock --reason R` (local CLI,
audited as `license.clock_reset`) sets it back to the current time.

### 5.5 What each state allows (the degradation contract)

Never affected in any state: reading and exporting configs, KV, certificates, CRLs, the audit log and its
verification; backups and `ceci restore`; signing in; **renewing an existing identity**
(`/v1/pki/renew`, `ceci agent`); **minting JWTs for subjects that already existed** (section 12, C3); every M1–M4
write path; uploading a new license.

| Capability | Feature | UNLICENSED | ACTIVE | GRACE | EXPIRED |
|---|---|---|---|---|---|
| M1–M4 (configs, KV, certs, single-use enroll, approvals, OIDC, TOTP, backups) | — | yes | yes | yes | yes |
| JWT minting, JWKS, short-lived profiles, capability extension | — (platform) | yes | yes | yes | yes |
| `entitlements` claim / extension content | `features` | empty | licensed set | licensed set | **frozen at expiry**, marked `state: expired` |
| New fleet enrollment (`ceci_flt_` tokens) | `feature:fleet` | 402 | yes, up to `max_agents` | yes + banner | **402** |
| Creating fleet tokens | `feature:fleet` | 402 | yes | yes | 402 |
| New code-signing certificates / digest signatures | `feature:codesign` | 402 | yes | yes + banner | **402** |
| Verifying signed artifacts, CRLs, receipts | — | yes | yes | yes | yes |
| Custom roles, KV interpolation | — (platform) | yes | yes | yes | yes |
| Enabling a licensed feature for a new project (adding a `feature/…` binding) | the feature | 402 | yes | yes | **402** (existing bindings keep working) |

Seat cap: `max_agents` counts `hosts` with `revoked_at IS NULL`. Above the cap, new fleet enrollments get 402
`seat-limit`; existing hosts are never revoked or slowed. Revoking a host frees a seat.

### 5.6 402 problem format

```json
{
  "type": "urn:ceci:problem:license-expired",
  "title": "Payment Required",
  "status": 402,
  "detail": "New code-signing certificates are paused: license LIC-2026-0042 expired on 2027-12-22. Existing artifacts, certificates and data are not affected. Upload a renewed license in Settings → License or with `ceci license apply`.",
  "feature": "feature:codesign",
  "license_state": "expired",
  "license_id": "LIC-2026-0042",
  "expired_at": "2027-12-22T00:00:00Z"
}
```

Other `type`s: `urn:ceci:problem:license-missing`, `…:license-feature` (feature not in the license),
`…:seat-limit` (with `limit` and `used`). Each refusal is audited (`license.deny`, `event` chain) and counted in
`ceci_denied_total{reason="license"}`.

### 5.7 API, CLI, UI

| Route | Perm | Notes |
|---|---|---|
| `GET /v1/license` | any signed-in principal | state, license_id, customer, dates, features, limits, seats used, vendor kids. Never the envelope bytes |
| `PUT /v1/license` | `admin` on `license` | body: raw envelope (`application/json`) or multipart file; `?force=1&reason=…` |
| `DELETE /v1/license` | `owner` on `*`, `reason` required | back to `UNLICENSED` |
| `GET /v1/license/history` | `audit` on `audit` | stored rows without envelopes |

CLI: `ceci license apply FILE [--force --reason R]`, `ceci license show [--json]`, `ceci license verify FILE
[--keys vendor-keys.json]` (offline, no database), `ceci license reset-clock --reason R` (section 5.4). Like
`ceci ca`, they work on the local data directory; a running server picks a change up within a minute.
*(As built in PR 3.)* Until the trust stream (PR 4) exists, the banner polls `GET /v1/license` at sign-in and
every 5 minutes. It shows nothing without a license. UI: **Settings → License** page; a banner in `App.svelte` for `GRACE`, `EXPIRED`, `NOT_YET_VALID` and
30 days before expiry, driven by `/v1/license` and the `license.state` trust event.

### 5.8 Metrics

```
ceci_license_state{state="active"} 1                  # one-hot over unlicensed|not_yet_valid|active|grace|expired
ceci_license_expiry_seconds 2.59e+07                  # not_after - now; negative once past
ceci_license_grace_end_seconds 2.77e+07               # not_after + grace - now
ceci_license_seats{kind="used"} 771
ceci_license_seats{kind="max"} 1000                   # omitted when unlimited
ceci_license_info{license_id="LIC-2026-0042"} 1
```

---

## 6. M5B: offline-verifiable identities and scoped JWTs

### 6.1 Capabilities extension in leaf certificates

Defined normatively in `OID-REGISTRY.md` (`id-ceci-ce-capabilities`). Summary:

```asn1
CeciCapabilities ::= SEQUENCE {
  version       INTEGER (1),
  subject       UTF8String,                          -- "ceci://svc/<name>"
  project       [0] EXPLICIT UTF8String OPTIONAL,
  environment   [1] EXPLICIT UTF8String OPTIONAL,
  roles         [2] EXPLICIT SEQUENCE OF UTF8String OPTIONAL,
  scopes        [3] EXPLICIT SEQUENCE OF UTF8String OPTIONAL,   -- "glob:perm"
  entitlements  [4] EXPLICIT SEQUENCE OF UTF8String OPTIONAL,   -- "feature:…"
  license       [5] EXPLICIT LicenseBinding OPTIONAL,
  host          [6] EXPLICIT UTF8String OPTIONAL               -- "ceci://host/<id>" for fleet hosts
}
LicenseBinding ::= SEQUENCE {
  licenseId   UTF8String,
  state       ENUMERATED { active(0), grace(1), expired(2) },
  notAfter    GeneralizedTime,
  graceUntil  GeneralizedTime
}
```

- **Non-critical.** A critical unknown extension makes Go's `x509.Verify`, OpenSSL and Windows CryptoAPI reject
  the certificate, which would break every existing verifier (including CECI's own `VerifyClient`).
- Added only when the certificate's profile has `capabilities: true` (section 6.5). Existing profiles and existing
  certificates are unchanged.
- Content is computed **at issue time**: `scopes` = the service's role bindings expanded to `glob:perm` for the
  fixed project/env; `entitlements` = the license `features` ∩ features granted to the principal (section 6.3).
  Because content is frozen until renewal, capability certificates SHOULD be short-lived (4–24 h).
- Size cap 4 KiB DER; at most 64 entries per list (issue fails with 400 above that).
- Encoded with Go's `encoding/asn1` (explicit tags map directly to struct tags), no new dependency.

*(As built in PR 6.)* `internal/pki/capabilities.go` (`Capabilities`, `Extension`, `ParseCapabilities`,
`IsShortLived`); `pkg/verify` re-exports them as `CertCapabilities(cert)` and `ShortLived(cert)`. Encoding details:

- The three lists are `[]asn1.RawValue` holding explicit `UTF8String` elements: `encoding/asn1` refuses the `utf8`
  tag on a `[]string` and would otherwise pick `PrintableString` for some entries. Entries are sorted, deduplicated,
  1–256 bytes each, at most 64 per list; an empty list is left out.
- `ParseCapabilities` reads the version before anything else: an unknown version returns "absent" without an error,
  as OID-REGISTRY §3 requires; malformed DER of version 1 is an error.
- The server computes the content (`internal/server/capabilities.go`, wired with `certs.SetCapabilityResolver`):
  - `roles`: the service's role bindings. An unknown role asserts nothing.
  - `scopes`: `normalized-glob:perm` for every permission of every binding.
  - `project` / `environment`: set only when every non-feature binding sits inside one literal project (and
    environment). A wildcard there, or two projects, leaves them out.
  - `entitlements`: the license `features` that the service may `use` (the same check as `tokens.Decide`). They
    are listed in `active`, `grace` and `expired`; in `expired` the list is frozen (C3).
  - `license`: present when a license is loaded and in one of those three states.
- An unknown or disabled service gets no certificate: 400 and 403.
- Content that does not fit the limits returns 400 at issue time, before anything is signed.
- The extension is present only in certificates issued from a profile with `capabilities: true`. Every
  M1–M4 profile and every existing certificate is unchanged.

### 6.2 Token endpoint: `POST /v1/auth/token`

Registered in the `requireAuth` group. Callers: `kind = service` principals authenticated by **mTLS** or an
**API token**. Users get 403 in v1 (people use sessions; CI uses an API token of a service).

Request (JSON; `DisallowUnknownFields` like every handler):

```json
{ "audience": "gigi-mother", "project": "plant2", "env": "prod",
  "scopes": ["proj/plant2/env/prod/kv/workflows/**:read"],
  "entitlements": ["feature:gigi:runtime"], "ttl": "10m" }
```

Processing:
1. `audience` must exist in `token_audiences`; its `project_id` (if set) must equal `project`; if
   `require_mtls`, the caller must have authenticated with a client certificate.
2. The caller must `Sees("proj/<project>")` (else 404, as project isolation already does).
3. **Scope intersection.** For each requested `glob:perm`: granted iff (a) some role binding of the caller whose
   role includes `perm` has a scope that **contains** `glob`, (b) for API-token callers, some token scope with
   the same `perm` contains `glob`, and (c) some audience ceiling entry contains it. Containment
   `contains(A, B)` ("every path matching B matches A") is decided segment by segment: `**` in A absorbs any tail;
   `*` in A covers one literal or `*` segment of B; a literal covers only the same literal. Requests that are not
   contained are **dropped, not widened**. An empty result is 403. Omitted `scopes` = the audience ceiling ∩ (a,b).
4. **Entitlements** = requested (or all) ∩ license features (per section 5.5) ∩ audience `feature_ceiling` ∩
   features the caller holds (`Can("use", "feature/<a>/<b>")`, section 6.3).
5. `ttl` ≤ audience `max_ttl_ms` ≤ 1 h; default 10 min. `exp` is also capped at the client certificate's
   `NotAfter`, so a token never outlives the identity that minted it.
6. Sign with the active `jwt` key; audit with `audit.Read` (sampled), action `token.mint`, resource
   `aud/<audience>`, detail `{scopes, entitlements, ttl}`. Denials use `Log` (always).

Response: `{"access_token": "…", "token_type": "Bearer", "expires_in": 600, "scopes": […], "entitlements": […]}`.

Tokens minted here are **for downstream services only**. CECI's own API keeps accepting only `ceci_pat_` tokens,
sessions and mTLS; a JWT sent to CECI is answered 401 as today (section 12, C16).

*(As built in PR 5.)* `internal/server/h_token.go` with `tokens.Decide`:
- Containment is `auth.Contains`. It is computed over segment positions, so runs of `**` stay polynomial, and it
  errs towards "not contained". A whole glob `*` means everything, as in `auth.Match`. An exhaustive test checks
  that it is sound against `Match` for every glob of up to three segments, and a fuzz test does the same for any
  input.
- `auth.Narrow(candidates, limits...)` keeps a candidate only when every limit set covers it, then drops
  candidates that another kept candidate covers. The limit sets are: the caller's role-binding globs per
  permission (legacy `env/…` normalized), the API token's scopes when it has any, the audience ceiling, and the
  **place**, which is `proj/<p>/**`, or `proj/<p>/env/<e>/**` when `env` is given. The place limit is an addition
  to step 3, so a token never reaches past the project and environment it names. When the scopes are omitted,
  the candidates are every entry of every limit set. Token scopes can carry `read`, `reveal`, `write` and `admin`.
  Audience ceilings accept only those four.
- Network policies (not in the original text): an `env` whose policy refuses the caller's address (or requires
  mTLS) is refused with 403 and audited like `ip_denied`. Without `env`, a granted scope is dropped when it reaches
  an environment of the project whose policy refuses the caller. A caller cannot carry access it could not use
  itself.
- Statuses: `kind != service` 403; unknown audience 404; a project or environment the caller cannot see 404;
  audience limited to another project 403; `require_mtls` without mTLS 403; empty result 403; malformed scope,
  entitlement or `ttl` 400. Every 403 and 404 is written with `audit.Log` (`token.mint`, outcome deny) and
  counted in `ceci_denied_total{reason="token"}`. `public_url` unset gives 503.
- `ttl` above the audience maximum or 1 h is capped, not refused, and `expires_in` reports what was granted. Over
  mTLS, a client certificate that ends in under a second gives 403.
- Audiences: `GET /v1/audiences` (read on `audiences`), `POST /v1/audiences`, `PATCH`/`DELETE
  /v1/audiences/{name}` (admin on `audiences`). Each change is audited in the same transaction. Names are
  `^[a-z0-9][a-z0-9._-]{0,62}$` and cannot change (a name is the `aud` claim). `max_ttl` is 1 min–1 h, and
  `require_mtls` defaults to true. Deleting an audience does not invalidate tokens already minted for it.

### 6.3 New permissions

`auth.Perm` gains two values, both checked only on new resources, so built-in role semantics for M1–M4 resources
do not change:

| Perm | Resource | Built-in roles that get it |
|---|---|---|
| `use` | `feature/<…>` (feature `feature:gigi:runtime` ↔ resource `feature/gigi/runtime`) | owner, admin, service |
| `sign` | `proj/<p>/signing` | owner, admin, **signer** (as built in PR 7: a built-in role with only `sign`) |

A service still needs a **binding** on `feature/gigi/**` (for example `service @ feature/gigi/**`) to carry GIGI
entitlements; the role grant alone matches nothing.

*(As built in PR 5.)* `auth.PermUse` and `auth.PermSign`; `ParseScope` accepts both, so an API token can be limited
to `feature/gigi/**:use`. A scoped API token carries an entitlement only with such a scope. The 402 on *adding* a
`feature/…` binding while unlicensed (section 5.5) is not enforced yet: gating starts in PR 7 (section 13).

### 6.4 JWT format

Header: `{"alg":"EdDSA","typ":"ceci+jwt","kid":"<kid>"}` (RFC 8037 OKP Ed25519).

| Claim | Value |
|---|---|
| `iss` | `public_url` from `ceci.yaml` (required for M5B; `ceci doctor` warns when empty) |
| `sub` | `ceci://svc/<service>` (same as the SAN URI) |
| `aud` | the audience name (string) |
| `iat`, `nbf`, `exp` | NumericDate; `nbf = iat - 30s` |
| `jti` | 128-bit random, base64url |
| `ver` | `1` |
| `proj`, `env` | project slug; environment name or absent |
| `scopes` | array of `glob:perm` (after intersection) |
| `entitlements` | array of `feature:…` (after intersection) |
| `lic` | license status, informational: `"active"`, `"grace"` or `"expired"`; absent when unlicensed or not yet valid. Never makes CECI refuse a mint for an existing subject (C3) |
| `lic_id`, `lic_exp` | license id and `not_after` (NumericDate); absent when `lic` is absent |
| `host` | `ceci://host/<id>` for fleet hosts |
| `cnf` | `{"x5t#S256": "<base64url SHA-256 of the client cert DER>"}` when minted over mTLS (RFC 8705 certificate-bound token) |
| `sid` | caller's cert serial or API token id, for correlation with CECI's audit log |

Downstream verification (documented in the RFC appendix and in a small Go package `ceci/pkg/verify` that GIGI can
import): fetch JWKS, check `alg = EdDSA`, `typ = ceci+jwt`, `iss`, `aud`, time claims with ≤ 60 s skew, and when
`cnf` is present require the TLS peer certificate hash to match.

Signing uses `go-jose/v4` (already in `go.mod`), which supports `EdDSA` and JWKS (`jose.JSONWebKeySet`).

*(As built in PR 5.)* The verifier is `pkg/verify` (`Verifier.Verify(token, jwks, peerCert)`, `FetchJWKS`,
`CertThumbprint`). It accepts only compact JWS with exactly one EdDSA signature, `typ` `ceci+jwt`, a `kid` in the
set, and `ver` 1, `iss`, `aud`, a `ceci://` subject, and time claims within 60 s. When `cnf` is present, it
requires the TLS peer certificate's SHA-256 thumbprint, compared in constant time. `RequireCnf` refuses unbound
tokens. The claims struct is shared with the minter (`tokens.Claims = verify.Claims`). The module path is `ceci`,
so another repository imports it with a `replace` directive, or copies the one file. `lic_exp` is in seconds.
`jti` is 128 random bits, base64url. `sid` is the cert serial (mTLS) or the API token id.

### 6.5 Short-lived certificate profiles

`cert_profiles` holds named profiles. Built-in rows inserted by `0010` (as built: `0011_profiles.sql`):

| name | base | ttl | renew at | capabilities |
|---|---|---|---|---|
| `client` / `server` / `server+client` | as today | `pki.default_ttl` | 2/3 | no |
| `short-client-24h` | client | 24 h | 50% | yes |
| `short-client-8h` | client | 8 h | 50% | yes |
| `short-client-4h` | client | 4 h | 50% | yes |

`certs.buildRequest` keeps its 1 h minimum for the M1–M4 path. Profile TTLs are validated against 1 h–24 h for
`short-*`. The agent gets two changes: **renew at 50% with ±10% jitter** (avoids 2,000 hosts renewing in the same
minute after a mass enrollment), and **renew immediately** on a `cert.revoked`/`ca.rotated` trust event that names
its serial or issuer (agent subscribes to `/v1/trust/events` when `trust_stream: true` in `agent.yaml`, default on
for fleet-enrolled agents). Polling stays as the fallback.

*(As built in PR 6.)*

- **Profiles.** `internal/certs/profiles.go` loads `cert_profiles` at start. A row that fails its checks is logged
  and cannot be used to issue. The checks are:
  - a `short_lived` profile needs a fixed `ttl` of 1 h–24 h;
  - `capabilities` is only allowed on base `client`;
  - `renew_at` must be below 1.

  `GET /v1/cert-profiles` lists them for any signed-in principal (definitions hold no secrets); owners also see
  `uses` (certificates, pending enrollment tokens, fleet tokens).
- **Custom profiles** *(post-M5 follow-up)*. `POST /v1/cert-profiles`, `PUT /v1/cert-profiles/{name}` and
  `DELETE /v1/cert-profiles/{name}` are **owner-only** (like rotating the intermediate) and audited as
  `cert_profile.create|update|delete` (refusals as `authz.owner`). Built-in rows cannot be changed or deleted.
  Names are `^[a-z0-9][a-z0-9+._-]{0,63}$`. Besides the checks above, `capabilities` needs `short_lived`: the
  extension is refreshed only by renewals, so a long-lived certificate would carry stale scopes. While anything
  uses a profile, only `ttl` and `renew_at` may change (409 otherwise, and a used profile cannot be deleted), so
  existing certificates never renew into a different kind; changes apply from the next issue or renewal. The
  certificate manager reloads the profiles after the commit. UI: a profile table with create/edit/delete under
  **Certificates → CA details**.
- **Issue, enroll and renew.**
  - `profile` takes a profile name. `certificates.profile` keeps the base profile, so M2 readers and filters are
    unchanged, and `params.profile` keeps the name.
  - A short profile refuses a request `ttl` (400) and needs a service (400).
  - Every renewal, including `/v1/pki/renew` over mTLS with a CSR, recomputes the capabilities, so a binding or
    license change shows up at the next renewal.
- **CECI's auto-renew** renews at the profile's `renew_at` (50% for `short-*`, 2/3 otherwise), with no jitter:
  the jitter is the agent's.
- **Status.** Short-lived certificates show `warning` below 40% of their life left and `critical` below 15%
  (`certs.ShortStatusOf`); day-based buckets would call every one of them critical. They never send expiry
  webhooks.
- **Serial pruning.** `cert_serials` rows that expired more than 7 days ago, were never revoked and are no
  current certificate are pruned on the 5-minute tick. Without that, every renewal would add a row forever.
  Revoked serials stay for the CRLs.
- **Agent.**
  - A short-lived identity renews at 40–60% of its life. The percentage is derived from SHA-256 of the serial,
    so it is spread across a fleet but stable for one host between checks. `renew_before` still applies to other
    identities.
  - `trust_stream` defaults to **false**. Fleet enrollment (PR 10) can turn it on for fleet hosts.
  - With it on, the agent follows `/v1/trust/events` with `Last-Event-ID`:
    - `ca.rotated` (purpose `mtls` or empty): renew the identity at once.
    - `cert.revoked` for the serial in a synced folder: sync at once.
    - `cert.revoked` for the identity itself: logged as an error, because renewing with a revoked certificate
      cannot work.
    - `reload`: check everything.
  - The stream needs read on `trust` for the service, for example a `viewer` binding on `trust`. Without it, the
    agent logs once and keeps polling.
  - The agent reconnects with backoff from 5 s to 5 min, and treats 2 minutes without data as a dead link (the
    server pings every 25 s).

### 6.6 Signing keys and JWKS

- `GET /.well-known/jwks.json` (public, `Cache-Control: max-age=300`), registered next to `/pki/*` before the SPA
  fallback. Returns keys in states `next`, `active`, `retiring` (RFC 7517 / RFC 8037 `{"kty":"OKP","crv":"Ed25519",
  "x":…,"kid":…,"use":"sig","alg":"EdDSA"}`).
- Rotation (in `Server.Run`, hourly check): a `next` key is published **24 h** before it signs; it becomes
  `active` after 24 h (default `auth.jwt.rotate_every: 7d`); the previous key becomes `retiring` and stays in the
  JWKS for `max token TTL + 1 h`, then `retired`. So a verifier that refreshes JWKS at least every 24 h never sees
  an unknown `kid`.
- Emergency rotation: `POST /v1/auth/jwt-keys/rotate` (`owner`, reason) retires the active key at once; trust event
  `jwks.rotated` tells subscribers to refetch.
- **Revocation of tokens** is by subject: disabling a service, revoking its certificate or revoking a host emits a
  trust event (`principal.disabled`, `cert.revoked`, `host.revoked`); downstream services drop cached
  authorizations for that `sub`/`cnf`/`host`. Maximum exposure without the stream is the token TTL.

*(As built in PR 5.)* `internal/tokens.Keys`. Ed25519 seeds are sealed with the keyring (AAD
`signing_keys/<kid>`). `kid` is base64url(SHA-256(public key))[:22]. `Tick` runs when the server starts and then
hourly:
- It creates the first key directly as `active`.
- It publishes `next` 24 h before the active key reaches `rotate_every`.
- It promotes `next` 24 h after it was published. The old key becomes `retiring`, with `expires_at` set to
  promotion + 2 h (`MaxTTL` + 1 h).
- It retires and wipes retiring keys whose `expires_at` has passed.

`auth.jwt.rotate_every` is at least 2 days (config error otherwise), default 7 days. The JWKS is served as
`application/jwk-set+json`. **Emergency rotation** retires every published key at once, including a `next` key that
was already published: they may share the cause. A fresh key then signs right away, so earlier tokens stop
verifying as soon as verifiers refetch. `GET /v1/auth/jwt-keys` (admin on `jwt-keys`) lists kids, states and dates,
never key material. Every change is audited (`jwt.key.rotate`; actor `system` for scheduled steps; owner and
reason for emergencies). A server that is not running does not rotate, and `Signer` creates the first key on demand.

---

## 7. M5C: code-signing sub-CA and signed artifact trust

### 7.1 The code-signing intermediate

- Created on first use (or `ceci ca init-codesign`): ECDSA P-256, signed by the existing root (its `MaxPathLen 1`
  allows a second intermediate), `MaxPathLen 0`, **`ExtKeyUsage = [codeSigning]` plus
  `id-ceci-kp-artifactSigner`**, certificate policy `id-ceci-cp-codeSigning-v1`.
- Stored in `certificates` with `source = 'ca'` and a new profile value `codesign-intermediate`, setting
  `pki_codesign_id`. `certs.load` only adds `profile = 'intermediate'` rows to `m.cas`, so the code-signing CA is
  **never accepted for mTLS**. `ClientPrincipal` additionally requires `cert_serials.purpose = 'mtls'`.
- Go's `x509.Verify` enforces EKU nesting, so a leaf under this CA can never verify for `clientAuth` or
  `serverAuth`.
- GIGI's trust anchor for packages is the **code-signing intermediate** (`/pki/codesign-ca.pem`), optionally
  pinned by SPKI hash, not the root. Rotation: `ceci ca rotate-codesign`, with the old one kept for verification.

### 7.2 Path A: short-lived signer certificate (key stays with the signer)

`POST /v1/projects/{p}/signing/certs` with `{csr, ttl, reason}` (CSR from `gigic` or `ceci sign-cert`).

1. `license.Require("feature:codesign")`.
2. Caller needs `sign` on `proj/<p>/signing`. Callers: users (session with TOTP when `auth.totp: required`, or
   OIDC) and services (mTLS or API token).
3. Project `signing_policy`: `{"enabled": true, "four_eyes": true|false, "max_ttl": "1h"}`; TTL 15 min–24 h
   (default 1 h), capped by `max_ttl`. With four-eyes: 202 + `signing_requests` row; a second person with `sign`
   approves (same rules as config four-eyes: different user, kind `user`); the requester then fetches the cert
   with `GET …/signing/requests/{id}` within the request's validity.
4. Leaf: `ExtKeyUsage = [codeSigning]`, `UnknownExtKeyUsage = [id-ceci-kp-artifactSigner]`, SAN URI
   `ceci://svc/<name>` or `ceci://user/<name>`, capabilities extension with `project`, policy
   `id-ceci-cp-codeSigning-v1`, CRL distribution point `/pki/codesign-crl.pem`. Tracked in `cert_serials`
   (`purpose = 'codesign'`).
5. Audit `codesign.cert.issue` (event chain) with serial, TTL, approver.

The signer then signs its manifest locally and **reports** what it signed:
`POST /v1/projects/{p}/signing/artifacts` `{name, version, digest_alg, digest, cert_serial}` → `signed_artifacts`
row, audit `codesign.artifact.record`. The cert must be one of the caller's own, unexpired, unrevoked serials.

### 7.3 Path B: CECI signs the digest (release attestation)

`POST /v1/projects/{p}/signing/digests` `{name, version, digest_alg, digest, reason}`; same gate, permission and
four-eyes policy. CECI signs a **release attestation** with the instance's `release` key set
(`signing_keys.purpose = 'release'`; Ed25519 + ML-DSA-65, section 4.7) as a section 4 envelope with
context `ceci-artifact-v1`:

```json
payload_type: "application/vnd.ceci.attestation+json; v=1"
{ "v": 1, "project": "plant2", "name": "payroll-sync.gigipkg", "version": "3.4.1",
  "digest": { "alg": "blake3-256", "value": "…hex…" },
  "signer": "ceci://user/mai", "approved_by": "ceci://user/kenji",
  "signed_at": "2026-12-11T19:40:00Z", "receipt": 4182, "audit_hash": "…" }
```

`receipt` is the `signed_artifacts.id`; `audit_hash` is the hash of the audit row written in the same
transaction, so the attestation links into the tamper-evident chain. Path B is where **post-quantum** signatures
are (an ML-DSA-65 signature in the same envelope, section 4.7): X.509 code-signing certificates stay classical
ECDSA (section 12, C6).
Release public keys are published at `/pki/release-keys.json` (with their `required`/`optional` flags) and are what
GIGI pins.

CECI never parses `.gigipkg` files; it signs and records digests that `gigic` computed. `digest_alg` is a label
CECI stores and signs; `blake3-256` is accepted as an opaque 32-byte hex value.

### 7.4 CRLs

| URL | Signed by | Lists |
|---|---|---|
| `/pki/crl.pem` (unchanged URL) | current mTLS intermediate | revoked serials **it** issued, plus legacy rows (`issuer_fp = ''`) until they expire (compatibility) |
| `/pki/crl/<issuer-kid>.pem` | each retained mTLS intermediate | serials it issued |
| `/pki/codesign-crl.pem` | code-signing intermediate | revoked code-signing serials |

New leaves carry a `CRLDistributionPoints` extension pointing at their issuer's URL under `public_url`.
*(As built in PR 4.)* `<issuer-kid>` is the first 16 hex digits of the SHA-256 fingerprint of the CA certificate
(`pki.IssuerKID`). The extension is added only when `public_url` is set, and `pki.crl_distribution_points: false`
turns it off (for clients that check revocation but cannot reach `public_url`). Old intermediates keep their keys
(`keep_key`), so each can keep signing its own CRL until its certificates expire. CRL
validity stays 7 days, cached for 1 hour, rebuilt immediately on revocation (as today). The brief's `/ca/…` paths
are not added (section 12, C2).

### 7.5 `ceci sign-cert` and `ceci verify-bundle`

- `ceci sign-cert --project P [--ttl 1h] --out DIR`: generates a P-256 key locally, sends a CSR, waits for approval
  if four-eyes applies (prints the request id; `--wait` polls), writes `signer.pem`, `signer-key.pem`, `chain.pem`.
  Auth: `CECI_TOKEN` (API token) or `CECI_CERT/KEY` (mTLS). Interactive OIDC sign-in for the CLI is out of scope for
  M5 (section 12, C17).
- `ceci verify-bundle --digest blake3-256:HEX (--attestation FILE.ceciatt | --sig FILE --cert signer.pem)
  [--ca codesign-ca.pem] [--crl FILE] [--online URL]`: offline verification of either path: chain to the
  code-signing CA, EKU, policy OID, CRL, signature over the digest, and (optional `--online`) the receipt exists and
  is not revoked. It does **not** hash `.gigipkg` files itself unless BLAKE3 is adopted (section 12, C5).

### 7.5b As built in PR 7 (path A)

- **Package layout.**
  - `internal/pki/codesign.go`: `NewCodesignIntermediate`, `SignCodesign`, `CheckSignerKey`, `IsArtifactSigner`,
    `HasCodeSigningPolicy`, `UserURI`.
  - `internal/certs/codesign.go`: the CA lifecycle, policy, signers, artifacts and revocation.
  - `internal/server/h_signing.go`: the routes.
  - `cmd/ceci/cli_signing.go`: `ceci sign-cert`.
- **The code-signing CA** (profile `codesign-intermediate`, setting `pki_codesign_id`) is created at the first
  signer certificate.
  - `POST /v1/pki/rotate-codesign` (owner) and `ceci ca rotate-codesign` replace it. Old ones stay, so they still
    verify and still sign their own CRLs. Rotation emits `ca.rotated {purpose: codesign}`, which agents ignore.
  - `GET /pki/codesign-ca.pem` lists every code-signing CA, current first. It is 404 until the first signer
    certificate exists.
  - The CA never joins `m.cas`, so it is in neither the TLS client pool nor `VerifyClient`. `ClientPrincipal` and
    `RenewWithCSR` also require `purpose = 'mtls'`. A signer certificate presented in a TLS handshake is refused
    ("incompatible key usage").
- **Signer leaves.**
  - Key: ECDSA P-256/P-384 or Ed25519; RSA is refused.
  - Lifetime: 15 min–24 h, never past the CA. `NotBefore` is backdated by 1 minute, not 5.
  - EKU codeSigning + `id-ceci-kp-artifactSigner`, policy `codeSigning-v1`.
  - SAN `ceci://svc/<n>` or `ceci://user/<n>`, taken from the caller, never from the CSR.
  - The capabilities extension carries `subject`, `project` and the license claim.
- **CRLs.**
  - With `public_url`, the CRL Distribution Point is `/pki/crl/<codesign-kid>.pem`, the per-issuer URL (as C10
    taught), rather than `/pki/codesign-crl.pem`. Per-issuer URLs keep working after a rotation.
  - `/pki/codesign-crl.pem` is the current code-signing CA's CRL.
  - CRL queries filter by purpose, so the mTLS CRLs never list code-signing serials.
- **Policy.**
  - `GET/PUT /v1/projects/{p}/signing/policy`: `{enabled, max_ttl}`. Reading needs read on `proj/<p>/signing`;
    writing needs admin on `proj/<p>` and is audited as `codesign.policy.update`.
  - `four_eyes: true` returned 400 in PR 7, so nobody believed there was a second approver when there wasn't. PR 8
    accepts it (section 7.5c).
  - A disabled policy gives 409 on issue.
- **Order of checks on `POST …/signing/certs`:**
  1. `sign` on `proj/<p>/signing`; a denial is audited.
  2. 402 unless the license is active or in grace and lists `feature:codesign`.
  3. The CSR's signature and key type.
  4. The policy is enabled.
  5. The TTL, capped by `max_ttl`.

  The issue is audited as `codesign.cert.issue`, with `reason` in the audit row.
- **Artifacts.**
  - `POST …/signing/artifacts` needs `sign`. The serial must be the caller's own, purpose `codesign`, in this
    project, unrevoked and unexpired; otherwise 403.
  - Digests are lowercase hex of exactly 64, 128 or 64 digits for `sha-256`, `sha-512` and `blake3-256`.
  - Names are 1–256 characters without control characters; versions are up to 64.
  - Reporting the same artifact with the same serial again returns the first receipt with 200 instead of 201.
  - `GET …/signing/artifacts?digest=<alg>:<hex>` looks a digest up; `GET …/signing/artifacts/{id}` returns one
    receipt. Both need read.
- **Revocation.** `POST …/signing/certs/{serial}/revoke` and `…/signing/artifacts/{id}/revoke` need `sign` + `admin`
  and a reason.
  - A signer revocation emits `cert.revoked {serial, issuer_kid, purpose: codesign, reason, at, sub, project}` and
    `crl.updated {issuer_kid, url, purpose: codesign}`.
  - An artifact revocation emits `artifact.revoked {receipt, project, name, version, digest_alg, digest, reason, at}`.
  - Revoking something already revoked gives 409.
- **Licensing (C3).** Recording, listing and revoking are never license-gated. Without a license, signer
  certificates that are already out keep recording until they expire.
- **Roles.** The built-in `signer` role grants only `sign` (Mai, 2026-12-12). For CI: `signer @
  proj/<p>/signing`. It cannot list (no `read`), revoke or change the policy.
- **Serial pruning.** `PruneSerials` keeps a serial that any receipt names.
- **`ceci sign-cert`.**
  - Generates the key locally (P-256 or P-384) and checks that the returned certificate matches it.
  - Writes `signer-key.pem` (0600), `signer.pem` and `chain.pem` (code-signing CA, then root) through
    temporary files.
  - Prints the serial to record.
  - `--wait` and `--request` for four-eyes came with PR 8 (section 7.5c).
- **`ceci doctor`** reports how many projects can sign and the code-signing CA's expiry.

### 7.5c As built in PR 8 (four-eyes, path B, verify-bundle)

- **Package layout.**
  - `internal/certs/signreq.go`: requests, approval, path B.
  - `internal/attest`: the release keys.
  - `pkg/verify/attestation.go`: offline checks of both paths.
  - `cmd/ceci/cli_verify.go`: `ceci verify-bundle`.
  - `web/src/routes/Signing.svelte`: the per-project Code signing page.
- **Four-eyes.**
  - With `four_eyes: true` in the policy, `POST …/signing/certs` and `POST …/signing/digests` answer 202 with a
    pending request and a `Location` header. Every check of a direct issue runs first (CSR, key type, TTL, digest
    format, policy), so a bad request is refused at once. Audit: `codesign.request.create`.
  - **Who decides.** Approve or reject: a **user** with `sign` on `proj/<p>/signing` who is not the requester. Cancel:
    the requester. Refusals are audited as denials (`codesign.request.<action>`, outcome `deny`). Reject needs a note.
  - **Approval re-checks everything** in the transaction that issues:
    - the license, `feature:codesign` (402)
    - the policy is still enabled (409)
    - the TTL is within today's `max_ttl` (400)
    - the requester still exists, with the same name and kind, and is enabled (409)
    - the request is still pending and unexpired (409)

    A failed check rolls everything back, and the request stays pending. Two approvals at once: the conditional
    `UPDATE … WHERE status = 'pending' AND expires_at > now` lets exactly one win; the other gets 409.
  - **What approval does.** It issues the certificate for the requester's key and identity, or signs the digest as
    the requester. The approver is recorded: `approved_by` in the receipt and attestation, and the `codesign.cert.issue`
    audit row. Audit: `codesign.request.approve`.
  - **Fetching.** The requester fetches the certificate from `GET …/signing/requests/{id}` (`certificate`, `chain`).
    Requests are visible with read **or** sign, because an approver with only the `signer` role must see what it
    approves.
  - **Expiry.** Requests expire 24 h after creation. Expiry is applied when a request is read (status `expired`); no
    sweeper is needed.
  - **Status values.** `approved` stays in the CHECK constraint but is unused: approving issues at once (`issued`).
- **Path B.** `POST …/signing/digests {name, version, digest_alg, digest, reason}`.
  - The same gates as path A: `sign`, then the license, then the policy.
  - It writes, in one transaction: the receipt (`cert_serial = ''`), the audit row `codesign.digest.sign`, and the
    attestation. The attestation names the receipt and that audit row's hash (`audit.LogTxHash`), so it points into
    the hash chain.
  - The answer is `{artifact, attestation}`, 201. Repeating the same request without four-eyes returns the first
    unrevoked receipt with 200.
  - `GET …/signing/artifacts/{id}/attestation` downloads `receipt-<id>.ceciatt` (read or sign). A path A receipt has
    none (404).
  - Receipts show `attested`.
- **Release keys** (`signing_keys.purpose = 'release'`, never in the JWKS).
  - An Ed25519 key is created at the first attestation.
  - `GET /pki/release-keys.json` (public) is `{format: "ceci-release-keys/v1", context: "ceci-artifact-v1", sets:
    [{set_id, state, created_at, keys: [{alg, key_id, public_key, required}]}]}`. It lists active and retiring sets.
    A verifier uses the set whose keys signed the envelope, with every key in that set required (Ed25519, since
    section 4.7 also ML-DSA-65).
  - **Rotate** (`POST /v1/pki/release-keys/rotate`, owner, reason): a new active key. The old one stays published as
    `retiring`, so its attestations keep verifying.
  - **Withdraw** (`POST /v1/pki/release-keys/{kid}/withdraw`, owner, reason): the key leaves the file and its private
    half is wiped. Its attestations stop verifying. Withdrawing the active key makes a new one at once.
  - Every change emits `release_keys.rotated` and is audited (`release_key.create|rotate|withdraw`). Release keys never
    rotate on a schedule, because an attestation must verify for as long as the artifact is in use.
- **`ceci verify-bundle`** never hashes the artifact; `--digest` is what `gigic` or `sha256sum` computed.
  - **Path B:** `--attestation` and `--release-keys` (as pinned).
  - **Path A:** `--sig` (DER, or base64 of it), `--cert`, `--ca` (`/pki/codesign-ca.pem`), `--root` (`/pki/ca.pem`) and
    optionally `--crl`, repeatable.
  - **Path A checks:**
    - the chain to the code-signing CA, for `codeSigning`, checked at the leaf's issue time
    - `id-ceci-kp-artifactSigner` and the code-signing policy
    - with `--crl`: a CRL signed by the leaf's issuer is required, and the serial must not be on it
    - the ECDSA (ASN.1) or Ed25519 signature over the raw digest bytes (`verify.SignDigest`)
  - **`--online URL`** also asks CECI for the receipt: by id for path B, by digest and signer serial for path A. It
    fails when the receipt is missing or revoked. It needs `read` on the project's signing resource.
- **`ceci sign-cert` with four-eyes.**
  - On 202 it writes `signer-key.pem` and `request-id`, then prints how to fetch.
  - `--wait` polls every 5 s until the request is decided (`--wait-timeout`, default 1 h).
  - `--request ID` fetches later, with the key made earlier.
  - Either way it checks that the certificate matches the key. A rejection prints who decided and their note.
- **C3.** Approving needs the license, because it issues. Rejecting, cancelling, listing, downloading attestations,
  and release key rotation or withdrawal never do.

### 7.5a Revoking a signer or an artifact

`POST /v1/projects/{p}/signing/certs/{serial}/revoke` and `…/artifacts/{id}/revoke` (`sign` + `admin` on the
project, reason required) → CRL rebuild, trust events `cert.revoked` (`purpose: codesign`) or
`artifact.revoked` {digest}. GIGI stops loading the package on the event.

---

## 8. SSE trust stream (M5B/M5C/M5D)

### 8.1 Endpoint

`GET /v1/trust/events` (SSE). Caller needs `read` on `trust` (granted by a binding such as
`service @ trust`; owners and admins have it through `*`). Instance-wide; it carries no project data beyond names.

- Each event is first inserted into `trust_events` **in the transaction that caused it**, then published on the
  existing `bus` after commit, as a new `change.Kind = "trust"` with `Rev = seq`.
- Frames carry `id: <seq>`; reconnecting with `Last-Event-ID` replays `seq > id` from the table (up to 10,000;
  beyond that the server sends `reload` and the client refetches CRLs/JWKS/license). The existing 15-minute stream
  lifetime stays (re-checks permissions), so replay is what keeps it gap-free.
- `certs.Manager` and `license.Controller` get a `TrustSink` interface (`Emit(tx, type, data)`), implemented by
  the server, so they do not import `internal/server`.
- `sse.send` gains an `id` parameter; existing `/events` and `?watch=1` streams are unchanged.
- *(As built in PR 4.)* `sse.sendID` was added next to `sse.send`. The stream starts with `ready {seq}`; without
  `Last-Event-ID` (or `?last_event_id=`) it carries only what happens next. With an id it replays `seq > id`; it
  answers `reload` instead when the id is not a number, was never issued by this database, points before pruned
  events, or more than 10,000 events follow it, and when a slow stream overflows. Delivery is at least once and, for
  commits that race, can be slightly out of order: clients keep the highest id they have seen and treat events as
  idempotent. Commands without a running server (`ceci license apply`, `ceci ca rotate-intermediate`) record their
  events with `trust.TableSink`: streams see them on their next reconnect (within the 15-minute lifetime).
  Opening a stream is audited as a read (`trust.watch`, sampled); a refusal is an audited denial.

### 8.2 Event types

| type | data | emitted by |
|---|---|---|
| `cert.revoked` | `{serial, issuer_kid, purpose, reason, at, sub, host}` | `revokeTx`, host revoke, signer revoke |
| `crl.updated` | `{issuer_kid, url}`, plus `legacy: true` for `/pki/crl.pem` (CRLs are rebuilt lazily, so no number yet) | revocation |
| `ca.rotated` | `{purpose, old_kid, new_kid}` | intermediate rotation |
| `jwks.rotated` | `{kids, active, retired, reason}` | key rotation / emergency rotation (as built in PR 5: `kids` = the published set after the change, `reason` = `scheduled` or `emergency`, never the owner's free-text reason) |
| `principal.disabled` | `{sub, kind, name, why}`; `sub` is `ceci://svc/<name>` for services, `user:<name>` for users; `why` is `disabled` or `deleted` | principal disabled or deleted |
| `host.revoked` | `{host, serial}` (as built in PR 10, plus `host_id, project, reason, at`) | fleet revoke, or revoking or deleting the host's certificate (also emits `cert.revoked`) |
| `artifact.revoked` | `{digest_alg, digest, receipt}` (as built in PR 7, plus `project, name, version, reason, at`) | artifact revoke |
| `license.state` | `{state, license_id, not_after, grace_until}` | license controller |
| `release_keys.rotated` | `{kids, active, withdrawn, reason}` (as built in PR 8: `kids` = the published key ids after the change, `reason` = `created`, `rotated` or `withdrawn`) | release key creation, rotation, withdrawal |

Latency is one in-process channel send after commit (sub-millisecond on the server), plus the network.

---

## 9. M5D: fleet-scale zero-touch enrollment

### 9.1 Fleet bootstrap tokens

`POST /v1/projects/{p}/fleet-tokens` (`admin` on `proj/<p>`; `license.Require("feature:fleet")`):

```json
{ "name": "audit-agents-plant2", "service": "audit-agent", "env": "prod",
  "cert_profile": "short-client-8h", "allow_cidrs": ["10.20.0.0/16"],
  "max_uses": 900, "expires_in": "14d" }
```

- Token: `ceci_flt_<id>_<secret>`, shown once, stored as SHA-256 (like enroll tokens). `allow_cidrs` must be
  non-empty (an unrestricted reusable token is refused), `expires_in` ≤ 90 d.
- The service principal must already exist, have a binding inside the project, and be `kind = service`.

Enrollment: `POST /v1/enroll` with `token` starting `ceci_flt_` plus `{csr, hostname, machine_hash, os, arch,
agent_version}` (same route; dispatch by prefix keeps `ceci enroll` and `ceci_enr_` tokens unchanged). In one
transaction: verify secret, not revoked/expired, `uses < max_uses`, caller IP in a CIDR, license gate and seat cap;
upsert `hosts` by `(project_id, machine_hash)` (a reinstalled PC reuses its row and its old serial is revoked);
issue the leaf from the profile with SAN URIs `ceci://svc/<service>` **and** `ceci://host/<id>`, capabilities
extension with `host`; insert a `certificates` row named `host-<id>` linked to the service principal; `uses += 1`;
audit `fleet.enroll`. A host that loses its CIDR match later is not affected (the CIDR guards enrollment only).

`ceci enroll --token ceci_flt_… --server URL --ca-fingerprint sha256:… --out DIR` works on Windows and Linux; the
agent computes `machine_hash` (Linux `/etc/machine-id`, Windows `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`,
hashed with SHA-256 and the project name so it is not a raw hardware ID). A one-line GPO/RMM script example is
generated by the UI.

### 9.2 Heartbeat

`POST /v1/agent/heartbeat` over mTLS: `{agent_version, os, arch, hostname, uptime_s}`. The server keeps last-seen
in memory and flushes to `hosts` every 60 s in one transaction (≈ 2,000 rows per minute at most, a single SQLite
write). Heartbeats are not audited individually; changes of hostname, IP or version are (`host.update`, sampled).

### 9.3 Inventory API

`GET /v1/projects/{p}/hosts?q=&ip=&serial=&expires_before=&seen_before=&state=active|revoked|stale&sort=
hostname|not_after|last_seen&cursor=&limit=` (`read` on `proj/<p>/hosts`):

- `q` matches `hostname_norm` by prefix (`>= q AND < q||x'ff'`) or substring (`LIKE`), escaped.
- Keyset cursor `base64(<sort value>,<id>)`, `limit` ≤ 500.
- Response rows include `status` (ok / renew-due / expired / stale = not seen for 3× check interval / revoked).

Bulk operations: `POST /v1/projects/{p}/hosts/revoke` `{ids: [...] | filter: {...}, reason}` (`admin`;
≤ 5,000 per call; preview with `dry_run: true` returns the count). One transaction: revoke serials (deny-list and
CRL), mark hosts, emit `host.revoked` + `cert.revoked` per host, one `fleet.revoke` audit event with the count and
the id list hash, plus one per host in the `read` chain. `POST …/fleet-tokens/{id}/revoke` stops a token.

### 9.4 UI

New **Fleet** page under the project (`/p/<project>/fleet`): token list and creation (shows the token once and a
script snippet), host table with search, filters, keyset paging, multi-select and **Revoke** with a confirmation that
states the count. Certificates page gains server-side paging/filtering for the same scale (today it loads every row).

### 9.5 As built in PR 9 (inventory and heartbeat)

PR 9 ships the inventory and heartbeat only. Hosts are created by fleet enrollment in PR 10; until then the table is
empty and every heartbeat answers 202.

- **Package.** `internal/fleet` (`Hosts`: heartbeat buffer, flush loop, inventory queries, status counts, seat count);
  routes in `internal/server/h_hosts.go`.
- **Heartbeat** (`POST /v1/agent/heartbeat`).
  - mTLS only: the caller must have authenticated with its client certificate. A Bearer token or a browser session
    is refused with 403 and audited as `host.heartbeat` deny, even when sent over a host's own TLS connection.
  - The host is found by the peer certificate's serial **and** the authenticated principal, and must not be revoked.
    A certificate that is not a host's gets 202 and nothing is stored (so `ceci agent` on M1–M4 installs keeps working).
  - Body ≤ 4 KB, strict JSON: `{agent_version, os, arch, hostname, uptime_s, check_every_s}`. Hostname is required,
    ≤ 253 printable characters; `check_every_s` ≤ 7 days. The answer is `{host_id, flush_every_s: 60}`.
  - The newest heartbeat per host is buffered and flushed every 60 s in one transaction (also at shutdown). A failed
    flush keeps the buffer unless a newer heartbeat arrived; a host revoked before the flush is not updated.
  - Changes of hostname, IP or agent version are merged per flush (`{from, to}`) and audited as `host.update` in the
    sampled `read` chain, actor `system`, resource `host/<id>`.
  - `ceci agent` sends a heartbeat after each check (version, OS, arch, hostname, its own uptime, `check_every`). A
    404 (older server) turns heartbeats off for the process; other errors are logged and never fail the check.
- **Status.** `revoked` > `expired` (`not_after` passed) > `stale` (not seen, or since enrollment if never seen, for
  3× the host's `check_every_s`; 30 min when unknown) > `renew-due` (past 2/3 of the certificate's life) > `ok`.
  The list filter `state=stale|expired|active|revoked` and the counts use the same rule in SQL.
- **Inventory** (`GET /v1/projects/{p}/hosts[/{id}]`, also `/v1/hosts` for the default project; `read` on
  `proj/<p>/hosts`).
  - `q` is a case-insensitive substring match on `hostname_norm` with `%`, `_` and `\` escaped (no separate prefix
    mode). `ip` must parse as an address; `serial` is matched lower-case.
  - `expires_before` and `seen_before` take RFC 3339, Unix milliseconds or a duration (`14d`, `2h`: from now for
    expiry, before now for last seen).
  - `sort=hostname|not_after|last_seen` (default `hostname`), `limit` 1–500 (default 100). The cursor is opaque
    base64url JSON holding the sort, the last value and the id. A cursor from another sort, or with a value of the
    wrong type, is a 400. Hosts never seen sort first under `last_seen`.
  - A host id from another project is a 404.
- **Certificates paging.** `GET /v1/certs` keeps its old answer (every row) unless `limit`, `cursor` or `sort`
  (`not_after` default, or `name`) is given; then it returns at most `limit` rows (≤ 500) of the same shape and the
  next cursor in the `X-Next-Cursor` header. Permission filtering happens before the page is cut, so pages stay full.
  The Certificates page loads 500 at a time with **Load more**. The Fleet page (host table) comes with PR 10.
- **Seats and metrics.** `/v1/license` now fills `seats_used` with the number of hosts not revoked (cached 30 s);
  `/metrics` adds `ceci_hosts{status}`.

### 9.6 As built in PR 10 (fleet tokens, enrollment, bulk revoke)

- **No migration.** Both tables came with `0014_fleet.sql` (PR 9). Code: `internal/fleet/tokens.go` (tokens,
  enrollment), `internal/fleet/revoke.go` (bulk revoke, delete), `internal/certs/fleet.go` (`IssueHostTx`,
  `RevokeHostsTx`), `internal/server/h_fleet.go`, `web/src/routes/Fleet.svelte`, `ceci enroll` in `cmd/ceci`.
- **Tokens** (`/v1/projects/{p}/fleet-tokens`; list, create and revoke need `admin` on `proj/<p>/hosts`, so admin
  on the project).
  - `ceci_flt_<id>_<secret>`, shown once, stored as SHA-256 and compared in constant time.
  - `allow_cidrs`: 1–64 networks or single addresses; a prefix covering every address (`/0`) is refused.
  - `max_uses` 1–100,000 (required); `expires_in` 1 min–90 d (default 7 d); `cert_profile` must be a client
    profile (`client`, `short-client-*`; default `short-client-24h`); `env` must exist in the project.
  - Creating needs `feature:fleet` (402 otherwise). Listing and revoking never do. Revoking a token stops new
    enrollments only.
- **Which service hosts may act as.** An enabled `kind = service` whose every role binding is inside
  `proj/<p>` (the scope itself or below it), plus `feature/*` bindings and `viewer` on `trust`, with at least one
  binding inside the project. A service with `admin` or `owner` anywhere is refused. Otherwise a project admin
  could mint identities with rights outside the project. Checked at token creation and again at every enrollment.
- **Enrollment** (`POST /v1/enroll` with a `ceci_flt_` token; `ceci_enr_` tokens are unchanged).
  - Body adds `hostname, machine_hash, os, arch, agent_version`. `machine_hash` is 64 hex characters: `ceci enroll`
    sends SHA-256(`ceci-machine-id-v1\0` + the machine id). The server stores SHA-256(`ceci-fleet-host-v1\0` +
    project + `\0` + that), so one machine has unrelated values in two projects. The machine id is
    `/etc/machine-id` (or `/var/lib/dbus/machine-id`) on Linux and `MachineGuid` on Windows (stdlib `syscall`);
    `--machine-id` overrides it for cloned images and containers.
  - One transaction: the token checks, the source address, the service rule, then the host. A new host also needs
    `feature:fleet` and a free seat: the exact count of hosts not revoked, across projects, against
    `limits.max_agents` (402 `urn:ceci:problem:seat-limit` with `limit` and `used`). Then a use is taken with a
    conditional `UPDATE … WHERE uses < max_uses`, the host row is written, and `host-<id>` is issued with
    `ceci://svc/<service>` and `ceci://host/<id>` (the capabilities extension, for `short-client-*`, names the host,
    the token's project and its environment). Audit `fleet.enroll` (event chain).
  - **Reinstall:** a machine already enrolled in the project gets its host row back. Its old serials are revoked
    (`superseded`), it takes no seat, and it needs no license (an existing subject, C3). The answer says
    `reinstall: true`.
  - **Revoked machines stay revoked:** re-enrolling one is 403 until an admin deletes its host record
    (`DELETE /v1/projects/{p}/hosts/{id}`, revoked hosts only). A machine enrolled as another service is 409.
  - Host ids are never reused, even after a delete (`settings.fleet_host_seq`), because `ceci://host/<id>` names
    one machine and downstream services may remember that it was revoked.
  - **Refusals:** every token problem answers the same 401. Every refusal is audited as `fleet.enroll` deny with
    the precise reason (`wrong secret`, `unknown token`, `malformed token`
    as `fleet/invalid`, `token revoked`, `token expired`, `token used up`, `source address not allowed`, …).
    Wrong or unknown secrets (guessing) count towards the login limiter per address and per token id (10 in
    15 min, then 429); a used-up or expired token does not, so a large rollout behind one NAT is not locked out.
    License refusals are audited as `license.deny`.
  - **Known limit:** `machine_hash` comes from the client. Someone holding a valid token and another machine's id
    can take over that machine's host record (its certificate is revoked as `superseded`). They could enroll as
    a new host with the same rights anyway; the takeover is visible as `reinstall: true` in the audit log.
- **Renewals** of host certificates (`/v1/pki/renew`) keep the host identity and go to the sampled `read` chain
  (C19). The host row follows the new serial in the same transaction (PR 9).
- **Bulk revoke** (`POST /v1/projects/{p}/hosts/revoke`, `admin`; never needs the license).
  - `{ids: [...]}` (≤ 5,000, other projects' ids are 404, already revoked ones are skipped) **or**
    `{filter: {q, ip, serial, expires_before, seen_before, state}}` (the inventory filters; `state` may be
    `active`, `stale` or `expired`; only active hosts are selected; more than 5,000 matches is a 400).
  - `reason` is required. `dry_run: true` returns `{count, ids}` and changes nothing. `expect_count` refuses (409)
    when the selection no longer has that size, so the count the operator confirmed is the count revoked.
  - One transaction: each host is marked revoked (`host.revoked`), then its certificate and serials
    (`cert.revoked` per serial), then one `crl.updated` per issuer. One `fleet.revoke` event (count, `by`, the
    filter, `ids_sha256` = SHA-256 of the sorted ids joined by commas) and one `host.revoke` row per host in the
    `read` chain. 2,000 hosts take about a second in the tests.
- **Revoking a host's certificate** anywhere else (the Certificates page, deleting it) also marks the host revoked
  and emits `host.revoked`, so a revoke never leaves an active host without a valid certificate.
- **Fleet page** (`/p/<project>/fleet`): token list, creation (shows the token once with Linux and PowerShell
  commands that also write a starter `agent.yaml`) and revoke for admins; for readers, host counts by status
  (`GET …/hosts?counts=1`), search, status filter, sort, **Load more**, and for admins multi-select **Revoke**
  and **Revoke all matching** (preview count, then `expect_count`) plus deleting revoked hosts.

---

## 10. M5E: platform polish

### 10.1 KV interpolation `${kv:collection/key}`

- Opt-in per config file (`config_files.interpolate`), toggled in the editor; `GET …/configs/{name}?render=0`
  returns the template, `render=1` (default when enabled) the rendered content. Writes, versions, diffs, compare and
  four-eyes all operate on **templates**; `sha256` stays the template hash.
- Grammar: `${kv:<collection>/<key>}` resolves in the **same project and environment** as the config.
  `<collection>` matches `collNameRe`; `<key>` is everything up to the closing `}` with `%XX` decoding (so keys
  containing `}` or `%` can be written). `$${` is a literal `${`. Cross-environment references are not in M5
  (section 12, C18).
- Permissions at render time, **as the caller**: `reveal` on the config (rendered output contains values) and, for
  each reference, the same checks as a KV `GET` by that caller (role, private rows, RLS, network policy). Any
  refusal fails the whole render with 403 naming the reference (no partial output). Each resolved key is audited
  as a sampled read `kv.read` with `via: config/<name>`.
- Recursion: string values may themselves contain references; resolution is depth-first with a visited set.
  Cycle → 422 `{"cycle": ["kv:a/x","kv:b/y","kv:a/x"]}`. Limits: depth 8, 256 references, rendered size 1 MiB.
- Value encoding: `string` values verbatim; `json` values as compact JSON; `bytes` values refused (422).
- `ceci run` and `?format=dotenv|json|yaml|export` render before parsing.

As built (PR 12, migration `0016_interpolation.sql`, package `internal/interp`, `internal/server/interp.go`):

- `internal/interp` is storage-free: `Render(template, resolver, limits)`, `Validate` and `Refs`. The server's
  resolver does the per-reference checks; `collNameRe` is `interp.CollectionRe`, so both always agree.
- `PUT …/configs/{name}` takes `interpolate: true|false` (alone or with `content`); the flag is in `ConfigFile`
  and audited in `config.create`/`config.update` detail. Turning it on validates the stored template. With the
  flag on, a save validates the reference grammar and the 256-reference limit (400), then the format with every
  reference replaced by `0`, so a bare `"port": ${kv:db/port}` in JSON/TOML/YAML is accepted. Four-eyes
  environments queue a toggle like any other change; its summary shows `interpolation: on|off`. A toggle
  without a new version still publishes a `config` change event (same `rev`), because the output changed.
- `GET`: `render` must be `0` or `1` (400 otherwise). `meta=1` (the editor) always returns the template in
  `content`; `meta=1&render=1` adds `rendered`. Rendered responses carry `X-Ceci-Rendered: 1`; `ETag` and
  `X-Ceci-Version` stay the template version. `?version=N` renders that template against current KV values.
  A format conversion that fails only because of the values (e.g. a `"` inside a JSON string) answers 422.
  `reveal` (single key) and `compare` work on templates.
- Refusals: a missing `read` on the key answers **403** naming the reference (audited `authz.read` deny with
  `via`). A row hidden by private access or RLS answers **422 `key not found`**, the same as a key that does not
  exist, exactly as KV `GET` answers 404 for both; the row refusal is still audited (`kv.get` deny). Missing
  collection, `bytes` values, syntax errors, limits and cycles are 422. The network policy is the config's own
  environment, already enforced by the route guard.
- Reads are audited only after the whole render succeeded, once per distinct key, as `kv.get` (the existing KV
  read action, so audit filters stay uniform) with `via: config/<name>`, through the collection's `audit_reads`.
  The `config.read` event gets `rendered: true` and `kv_reads`.
- Each distinct reference is resolved once per render; the 256 limit counts every occurrence, nested ones
  included. JSON values are not rendered again (only `string` values are templates).
- Change events *(post-M5 follow-up, direct references only)*: a put, delete or expiry of a KV key
  that an interpolating config's head template names **directly** publishes a `config` event with `op: render`
  (same `version`) on `/v1/projects/{p}/events`, after the KV event, with the usual config read and network
  checks for each watcher. Keys reached only through another key's value are **not** tracked (known limit):
  clients that depend on nested references should also watch those collections (`?watch=1`). The index
  (`internal/server/interp_index.go`) is in memory, built at start from `config_files.interpolate = 1`, refreshed
  after every config event, and self-healing for entries made stale outside the handlers; no migration.
- UI: a **KV references** card in the config editor (toggle, syntax help, **Preview rendered** of the saved
  version) and a `kv` badge in the Configs matrix.

### 10.2 Custom roles

As built (PR 11, migration `0015_roles.sql`):

- `auth.Roles` stays as the built-in map and always wins: a `roles` row can never shadow a built-in name, even one
  written by hand. A custom role is a row `roles(name, description, perms, created_by/at, updated_by/at)` whose
  `perms` is a non-empty JSON list of the seven perms in canonical order. `role_bindings.role` names either kind,
  so existing bindings are unchanged.
- **No cache.** The plan was an in-memory copy swapped after each commit. Instead, `loadPrincipal` resolves the
  custom roles among the principal's bindings in the same read as the bindings, with one indexed query, and only
  when there is a non-built-in name. A change therefore applies from the next request, across restores and
  without a coherence problem. Principals with only built-in roles run exactly the old code path.
- `Principal.RolePerms(role)` is the single lookup: built-ins first, then the loaded custom perms. An unknown role,
  an unknown stored perm or a broken list grants nothing (fail closed). `Can`, `CanAny`, `Sees`, `RolesOn`,
  `GrantScopes` (JWT narrowing) and the capability extension (`capabilitiesOf`) all use it. `RolesOn` leaves out
  roles that grant nothing.
- Binding validation (`setBindings`, also used for OIDC `group_bindings` at sign-in) accepts a built-in name or a
  row that exists in the same transaction; anything else is `unknown role`.
- API (`admin` on `principals`, like managing principals):
  - `GET /v1/roles` → `{roles: [...], perms: [...]}`: built-ins first in a fixed order (`builtin: true`), then
    custom roles by name, each with the number of stored bindings.
  - `POST /v1/roles {name, description?, perms}`. Names match `^[a-z][a-z0-9_-]{1,31}$`; a name equal to a
    built-in in any case is 409, as is an existing name. Perms are de-duplicated and put in canonical order.
    Descriptions are one line of at most 200 characters.
  - `PATCH /v1/roles/{name} {description?, perms?}`. Built-ins cannot be changed (400) and roles cannot be renamed.
  - `DELETE /v1/roles/{name}`. A role that is still bound, or that `auth.oidc.group_bindings` in the config file
    names, answers 409 `urn:ceci:problem:role-in-use` with `bindings` and `group_bindings`.
  - Creating, changing or deleting a role that grants `admin` or `sign` **before or after** the change needs an
    owner of `*`; the refusal is audited as `authz.owner`. Granting such a role in a binding follows the existing
    rule (only `owner` itself is owner-only), the same as the built-in `admin`.
  - Audit `role.create|update|delete` in the same transaction, with the old and new perms and description.
- Fleet containment (section 9.6) judges roles by perms, not names: a fleet service may not hold any role that
  grants `admin`, and outside its project only a read-only role on `trust`. A role may not start granting `admin`
  while a service with an active fleet token or host holds it (409 naming the services). Enrollment re-checks
  inside its transaction, so a role changed some other way still stops new hosts.
- Capability certificates and JWTs record the perms at issue time. A role change reaches them at their next
  renewal (hours for the short profiles); there is no trust event for role changes.
- Suggested presets, shipped as docs and not rows:

  | Name | Perms | Typical binding |
  |---|---|---|
  | `gigi-runtime` | read, reveal, use | `proj/<p>/env/<e>/**` plus `feature/<a>/<b>` |
  | `workflow-publisher` | read, sign | `proj/<p>/signing` (owner creates it, since it grants sign) |
  | `audit-agent` | read, write | `proj/<p>/env/<e>/kv/<collection>` |
  | `vault-writer` | read, write, use | `proj/<p>/env/<e>/**` |

### 10.3 Shamir: offline backup splitting only (locked decision C13)

There is **no sealed start and no Shamir in the boot path**. `ceci serve` keeps loading the master key unattended
(`file:` or `env:`), because an on-prem factory without 24/7 operators cannot wait for K people after every
reboot, and short-lived certificates would expire in the meantime.

What remains is an offline CLI for cold backup copies of the key:

- `ceci kek split --threshold 3 --shares 5 [--key file:/etc/ceci/master.key] --out DIR` writes
  `share-1.txt … share-5.txt` to be stored apart (safes, sealed envelopes). The running key file is not changed.
- `ceci kek combine share-a.txt share-b.txt share-c.txt --out master.key` rebuilds the key for disaster recovery
  and checks it against a database or backup with `--check ceci.db` (the existing `master_key_check` row).
- Both commands work without a server and never open a network connection. GF(256) splitting in pure Go
  (`internal/shamir`, ~150 lines, no dependency), share format
  `ceci-share-v1-<kekid>-<k>of<n>-<x>-<base64url(32 bytes)>-<crc32>`.
- Future option (not in M5): sealing the key file to the machine with TPM 2.0, Windows DPAPI or `systemd-creds`,
  still unattended.

As built (PR 13, no migration):

- `internal/shamir`: `Split`/`Combine` over GF(2^8) with the AES polynomial, constant-time bitwise
  multiplication (no tables indexed by secret bytes), randomness from `crypto/rand`, threshold 2-255. `SplitKey`,
  `CombineKey`, `KeyShare.Encode` and `Parse` implement the share format above. `base64url` can contain `-`, so
  fields are read from the left and the CRC-32 (IEEE, 8 hex digits, over everything before it) from the right.
- `<kekid>` is the key's public fingerprint (`Keyring.ID`). `combine` refuses mixed key ids, mixed `<k>of<n>`,
  duplicates and fewer than K shares, and checks that the rebuilt key has the expected id, which also catches
  shares from two different splits of the same key.
- `ceci kek split` takes `--key` or, by default, `master_key` from `--config`; it proves the split by
  recombining before writing, writes `share-<x>.txt` (mode 0400, never overwriting) with recovery instructions
  above the share line, and leaves the running key file untouched.
- `ceci kek combine` accepts share files or the share text itself (typed from paper). `--check` opens a
  database or backup read-only and decrypts its `master_key_check` (`backup.CheckKey`); `--out` writes the key
  as `ceci init` does (base64, mode 0400, never overwriting). At least one of the two is required, so `--check`
  alone is a recovery drill that writes nothing.
- Neither command opens a network connection or the database for writing, and the server never imports
  `internal/shamir`.

---

## 11. How the pillars plug into the existing code (map)

| Concern | Existing hook | M5 change |
|---|---|---|
| Routes | `Server.Handler()` `/v1` groups | `/.well-known/jwks.json`, `/pki/codesign-ca.pem`, `/pki/codesign-crl.pem`, `/pki/crl/{kid}.pem`, `/pki/release-keys.json` beside `/pki/*`; `/v1/license*`, `/v1/auth/token`, `/v1/auth/jwt-keys/rotate`, `/v1/trust/events`, `/v1/roles*`, `/v1/agent/heartbeat`, `/v1/audiences*` inside `requireAuth`; `/v1/projects/{p}/signing/*`, `/fleet-tokens*`, `/hosts*` inside `projectRoutes` (so `/v1/…` legacy prefix covers `default`) |
| AuthN | `authenticate` | unchanged; token endpoint reads `ri.Principal.Method`/`CertSerial` and `r.TLS.PeerCertificates[0]` for `cnf` |
| AuthZ | `Principal.Can`, globs | `RolePerms` resolver; perms `use`, `sign`; `contains(A,B)` helper next to `Match` for intersection |
| Project isolation | `withProject`, `Sees` | unchanged; all new project routes sit under it |
| Network policy | `netGuard` on env data | not applied to signing/fleet (project-level); fleet uses token CIDRs |
| Audit | `LogTx`, `Read` | new actions listed per section; sampled `read` chain for token mint, heartbeat changes, per-host bulk rows |
| SSE | `bus`, `startSSE` | `Kind "trust"`, `id:` lines, `trust_events` replay |
| Four-eyes | `change_requests` replay | separate `signing_requests`; reuses `canDecide` rules (different user, kind user) |
| Certificates | `certs.Manager` | `CodesignCA`, `IssueProfile`, per-issuer CRL, `TrustSink`, `license` gate |
| Agent | `agent.Agent` | heartbeat, jitter, trust-stream-triggered renewal, fleet enroll fields |
| Metrics | `metrics.go` text | license gauges, `ceci_tokens_minted_total{aud}`, `ceci_hosts{status}`, `ceci_trust_stream_clients` |
| Doctor | `cmd/ceci/doctor.go` | license line, vendor kids and their required/optional flags, `public_url` check, PQ line updated for release attestations |
| UI | `web/src/routes`, `App.svelte` | License settings + banner, Fleet, Signing (requests, artifacts), Roles in Settings, interpolation toggle in ConfigEdit |

---

## 12. Conflicts between the brief and existing invariants or code

Each item: what conflicts, then the resolution this RFC adopts. Items marked **locked** were decided by Mai in the PR #6 review (2026-12-11).

| # | Conflict | Recommendation |
|---|---|---|
| C1 | Brief says `POST /api/v1/auth/token`; every route is `/v1/…` | Use **`/v1/auth/token`**. No `/api` alias (it would be the only one). |
| C2 | Brief says `/ca/crl.pem`, `/ca/codesign-crl.pem`; CECI serves `/pki/crl.pem` | Keep `/pki/`: `/pki/codesign-crl.pem`. Existing agents and docs keep working. |
| C3 **locked** | "EXPIRED pauses minting new JWTs/certs and enrolling agents" vs invariant 5 (no kill switch) and invariant 3 (M1–M4 compatibility). With 4–24 h certs and 10-min JWTs, pausing renewals or token refresh would stop every running workload within hours: a kill switch with a delay | After grace (`EXPIRED`), renewals and short-lived JWT minting **keep working for existing enrolled subjects**. Paused only: new fleet enrollments (and new fleet tokens), new code-signing certificates and signing operations, and enabling licensed features for new projects or principals. Visibility without outages: `lic` claim (`active`/`grace`/`expired`) in every JWT, the same state in the capabilities extension, a UI banner and `ceci_license_state`. Single-use `ceci_enr_` enrollment (M2) is never gated |
| C4 | `feature:fleet:1000` mixes a quantity into a flag list | Flags are flags (`feature:fleet`); quantities go in `limits.max_agents` |
| C5 **locked** | "Canonical JSON + BLAKE3 digest" vs invariant 4: BLAKE3 is not in the standard library | Sign the exact envelope/manifest bytes directly, with explicit domain separation (`context`: `ceci-license-v1`, `ceci-artifact-v1`, inside the signed PAE, section 4.2). `blake3:<hex>` digests are **opaque structured fields** inside signed payloads, `signed_artifacts` and audit details; CECI never computes BLAKE3. Fingerprints of CECI's own files use SHA-256 (matches the audit chain) |
| C6 | "Code-signing certs … ML-DSA" implied by the PQ goal: Go's `crypto/x509` cannot create ML-DSA certificates, and Windows/OpenSSL verifiers would not accept them | X.509 signer certs stay ECDSA P-256; post-quantum protection for releases will come from an ML-DSA-65 signature in the release attestation envelope (path B), added with Go 1.27 (C7). Revisit when `crypto/x509` supports ML-DSA. **2026-12-21:** Go 1.27 does; signer certificates stay ECDSA until common verifiers accept ML-DSA |
| C7 **locked** | ML-DSA source: `go.mod` is `go 1.26.0`; stdlib `crypto/mldsa` exists from Go 1.27 ([pkg.go.dev](https://pkg.go.dev/crypto/mldsa@go1.27.0)); the brief names `circl` | **No circl; stdlib only; do not wait for Go 1.27.** The envelope is algorithm-agile and multi-signature from day one (`signatures: [{alg, key_id, sig}]` behind `Signer`/`Verifier`, section 4). M5 ships on the current Go with `crypto/ed25519` only. ML-DSA-65 via `crypto/mldsa` is a backward-compatible addition later: first `optional`, then `required` (section 4.3 migration table). **Amended 2026-12-21 (Mai):** built with Go 1.27, `required` at once (section 4.7) |
| C8 | The repository is MIT-licensed: anyone can rebuild without the check | State it openly: licensing is a transparent, contractual control for official builds, not DRM. Community builds run `UNLICENSED` with every M1–M4 and platform M5 feature (section 5.5) |
| C9 **locked** | "1.3.6.1.4.1.[YOUR_PEN_OR_TEMP_OID]": there is no temporary PEN, and borrowing someone else's arc is squatting. The registration-free UUID arc `2.25.<uuid>` was tried and **does not work**: Go's `x509.ParseCertificate` rejects certificates whose extension OID has a 128-bit component (`malformed extension OID field`) | Mai registers an IANA PEN. Until it is assigned, every OID lives in **one file, `internal/pki/oids.go`**, under the RFC 5612 documentation PEN `1.3.6.1.4.1.32473` as a compile-time placeholder for PRs 1–5. A release guard refuses to build or tag a release while the placeholder is set, and the assigned PEN is swapped in before PR 6. A unit test checks that every sub-identifier fits in `int32` and that a test certificate using every OID round-trips through `x509.ParseCertificate`. **Amended 2026-12-12 (Mai):** PR 6 may start on the placeholder. The release guard blocks only final tags (`v1.2.0`). Pre-release tags (`v1.2.0-rc1`) build with `-tags prerelease` and may ship the placeholder. Certificates they issue carrying CECI OIDs must be reissued after the swap. **Done 2026-12-21:** the PEN is 68178 |
| C10 **locked** | Existing bug: `/pki/crl.pem` is signed by the **current** intermediate but lists serials issued by **previous** intermediates; RFC 5280 verifiers ignore those entries | Per-issuer CRLs (section 7.4), `issuer_fp` on `cert_serials`, scoped to PR 4. CECI's own deny-list is unaffected |
| C11 | `buildRequest` refuses TTLs under 1 h; code-signing needs 15 min | Separate code-signing issue path with its own 15 min–24 h bounds; the M1–M4 minimum is unchanged |
| C12 | Four-eyes `change_requests` has `env_id NOT NULL` and an action CHECK; signing requests don't fit | New `signing_requests` table, same decision rules |
| C13 **locked** | Shamir sealed start + single node + short-lived certs: after a restart (Windows update, power cut) nothing renews until K people unseal; a 4 h fleet would be down after about 2 h | **Live Shamir unseal is dropped.** Master-key loading stays unattended (TPM 2.0 / DPAPI / `systemd-creds` sealing is a future option). Shamir remains only as an offline CLI for splitting cold backup copies of the key, never in the boot path (section 10.3) |
| C14 | `DESIGN.md` describes a Unix socket listener and a `passphrase` KEK that were never built | Out of scope for M5. `DESIGN.md` is corrected in PR 1 |
| C15 | `ceci agent` has no heartbeat; "last-seen" cannot be shown today | New heartbeat endpoint (section 9.2); older agents show "unknown" |
| C16 | `authenticate` treats every Bearer value as a CECI API token | CECI does not accept its own JWTs in M5; they are for downstream services. Accepting them would need a new auth method and is not required by the brief |
| C17 | `gigic` authenticating "via OIDC/TOTP": CECI's OIDC is a browser flow; no CLI login exists | M5: CI uses a service API token or mTLS; humans approve in the web UI (where OIDC/TOTP apply). Device-code login is a later item |
| C18 | `DESIGN.md` example `${kv:prod/feature-flags/new_ui}` vs brief `${kv:collection/key}`: KV keys may contain `/`, so `env/coll/key` is ambiguous | Same-environment `${kv:coll/key}` only in M5 |
| C19 | Fleet scale × short TTL × audit-per-renewal: 2,000 hosts at 8 h = 6,000 renewals/day in the `event` chain, plus token mints | Renewals by fleet hosts and token mints use the sampled `read` chain; enrollment, revocation and denials stay in `event`. `cert_serials` rows past `not_after + 30d` and not revoked are pruned daily |
| C20 | There is no `docs/rfc/` yet and no RFC-001…004 | This PR creates `docs/rfc/` with a README index; 001–004 are reserved for M1–M4, which `DESIGN.md` covers |

---

## 13. Incremental PR plan

Every PR: independently mergeable, `go vet` + `go test ./...` on the existing **Linux and Windows** CI matrix,
web build and type-check, and from PR 1 a new CI job that cross-builds `CGO_ENABLED=0` for
`{linux,windows}×{amd64,arm64}` (`make cross` already exists). Each PR updates `DESIGN.md` and the relevant RFC
section's status. No PR changes the behaviour of an M1–M4 route.

| PR | Scope | Migration | Tests (highlights) |
|---|---|---|---|
| **1 · M5A-0** docs, OIDs + CI | this RFC, `OID-REGISTRY.md`, `docs/rfc/README.md`, `DESIGN.md` corrections (C14); `internal/pki/oids.go` (placeholder PEN 32473, nothing emits it yet) with its test and the release guard; cross-build CI job | — | OID test: every sub-identifier fits `int32`, a test certificate carrying every OID parses with `x509.ParseCertificate`; release guard fails while the placeholder is set |
| **2 · M5A-1** signed envelope | `internal/sigenv` (PAE with context, `Signer`/`Verifier`, Ed25519, required/optional trust sets, strict parse), `cmd/ceci-license` (keygen, sign, inspect, verify), golden test vectors in `testdata/` | — | vectors, tamper each byte of payload/sig/type/context, wrong context rejected, unknown alg/kid ignored, invalid optional signature rejects, missing required signature rejects, size cap |
| **3 · M5A-2** license controller | `internal/license`, state machine, clock high-water, `/v1/license*`, `ceci license`, audit, webhooks, metrics, UI page + banner. `Require()` exists but nothing calls it yet | 0008 | table-driven `Eval` over every boundary (±1 ms), clock rollback, replace/force rules, restart does not re-announce, metrics text |
| **4 · M5B-1** trust stream + CRLs | `trust_events`, `/v1/trust/events` with `Last-Event-ID`, `TrustSink`, revocation/rotation/license events, per-issuer CRLs + CDP, `issuer_fp` backfill | 0009 | replay after reconnect, overflow → reload, permission re-check, CRL per issuer verifies with `x509.RevocationList.CheckSignatureFrom`, legacy CRL unchanged |
| **5 · M5B-2** JWT + JWKS | `signing_keys` (jwt), rotation job, `/.well-known/jwks.json`, `/v1/auth/token`, `token_audiences` API, `contains()` intersection, perms `use`/`sign` | 0010 (part) | intersection property tests (never wider than any input), mTLS vs token callers, `cnf` binding, exp capped by cert, rotation overlap, JWKS shape vs RFC 8037 |
| **6 · M5B-3** capability certs + short-lived profiles | ASN.1 extension, `cert_profiles`, profile-based issue/renew, agent 50% ± jitter + trust-stream renew | 0010 (rest) | DER round-trip, Go/OpenSSL verify still pass (non-critical), size limits, agent jitter bounds, Windows agent test |
| **7 · M5C-1** code-signing CA + path A | codesign intermediate, `/signing/certs`, `/signing/artifacts`, codesign CRL, `ceci sign-cert`, license gate | 0011 | EKU nesting refuses clientAuth, codesign CA not in mTLS pool, 402 when expired, TTL bounds |
| **8 · M5C-2** four-eyes + path B + verify | `signing_requests`, release key + attestations, `/pki/release-keys.json`, `ceci verify-bundle` | — | approval rules, attestation verifies offline with only `release-keys.json`, audit hash linkage |
| **9 · M5D-1** inventory + heartbeat | `hosts`, heartbeat batching, inventory API with keyset paging, Certificates paging | 0012 (hosts) | 2,000-host fixture: query time budget, cursor stability under inserts, stale detection |
| **10 · M5D-2** fleet tokens + bulk revoke + UI | `fleet_tokens`, `ceci_flt_` enrollment, seat cap, bulk revoke, Fleet page | 0012 (tokens) | `max_uses` under concurrent enrollments, CIDR, reinstall dedupe, seat cap 402, bulk revoke emits events and rebuilds CRL once |
| **11 · M5E-1** custom roles | `roles` table, `RolePerms`, API + Settings UI | 0013 | built-in behaviour identical (existing rbac tests unchanged), delete-in-use 409, owner-only for admin/sign roles |
| **12 · M5E-2** KV interpolation | renderer, per-file flag, editor toggle | 0016 (as built) | cycles, depth/size limits, permission refusal is all-or-nothing, existing `${kv:` content untouched when off |
| **13 · M5E-3** offline Shamir backup utility | `internal/shamir`, `ceci kek split`, `ceci kek combine --check` (no server, no network) | — | split/combine every K-subset, fewer than K fails, CRC typo detection, combined key opens a fixture database |

`migrations` numbers are fixed in this RFC; if PR order changes, numbers follow merge order.

M5A and M5B (PRs 1–6) do not depend on M5C–M5E. PR 3 is useful alone (license visibility, no gating). Gating
first takes effect in PR 7 and PR 10, where the gated features themselves arrive.

---

## 14. Security notes

- New public endpoints: `/.well-known/jwks.json`, `/pki/*` additions. They publish public keys and CRLs only.
- `POST /v1/enroll` with fleet tokens is unauthenticated except by the token: rate-limited per IP (existing login
  limiter), constant-time hash compare, and every failure audited.
- Vendor private keys and the instance `release` key are the highest-value secrets; the release key is
  envelope-encrypted like the CA keys and can be rotated (`ceci ca rotate-release`), old public keys stay published.
- Nothing in M5 deletes data on any license state. `DELETE /v1/license` only removes the license row's active flag.

---

## 15. Open questions

1. ~~The IANA PEN number (C9).~~ Answered 2026-12-21: 68178. Final releases are no longer blocked by it.
2. Should `max_agents` also count single-use-enrolled services, or only fleet hosts (this RFC: fleet hosts only)?
3. Default JWT rotation period (7 d proposed) and default audience TTL (15 min proposed).
4. Is `instance` binding (license bound to the root CA fingerprint) wanted, given that a CA rebuild then needs a new
   license file?
