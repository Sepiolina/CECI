-- M5C-1 (RFC-005 sections 3.4 and 7): the code-signing intermediate, signer
-- certificates (path A) and artifact receipts. signing_requests (four-eyes)
-- and release attestations arrive with PR 8.

-- Per-project signing policy: {"enabled": true, "max_ttl": "1h"}. '{}' = signing disabled.
ALTER TABLE projects ADD COLUMN signing_policy TEXT NOT NULL DEFAULT '{}';

-- Code-signing leaves live only in cert_serials (purpose = 'codesign', cert_id NULL);
-- project_id names the project they sign for (NULL for mTLS serials).
ALTER TABLE cert_serials ADD COLUMN project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL;
CREATE INDEX cert_serials_project ON cert_serials(project_id, purpose) WHERE project_id IS NOT NULL;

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
  attestation     BLOB,                         -- CECI-signed envelope (path B, PR 8)
  approved_by     TEXT NOT NULL DEFAULT '',
  request_id      TEXT NOT NULL DEFAULT '',
  revoked_at      INTEGER,
  revoke_reason   TEXT NOT NULL DEFAULT '',
  created_at      INTEGER NOT NULL
);
CREATE INDEX signed_artifacts_digest ON signed_artifacts(digest_alg, digest);
CREATE INDEX signed_artifacts_project ON signed_artifacts(project_id, id);
CREATE INDEX signed_artifacts_serial ON signed_artifacts(cert_serial) WHERE cert_serial != '';
