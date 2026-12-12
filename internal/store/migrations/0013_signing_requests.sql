-- M5C-2 (RFC-005 sections 3.4 and 7): four-eyes signing requests. A request
-- waits for a second person; approving it issues the signer certificate
-- (kind 'cert') or signs the digest (kind 'digest'). Everything here is
-- public data: CSRs, digests and certificates.
CREATE TABLE signing_requests (
  id                INTEGER PRIMARY KEY,
  project_id        INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  kind              TEXT NOT NULL CHECK(kind IN ('cert','digest')),
  request           TEXT NOT NULL,              -- JSON: {csr, ttl} or {name, version, digest_alg, digest}
  requested_by      INTEGER,
  requested_by_name TEXT NOT NULL,
  requested_by_kind TEXT NOT NULL,              -- user | service
  reason            TEXT NOT NULL DEFAULT '',
  status            TEXT NOT NULL DEFAULT 'pending'
                    CHECK(status IN ('pending','approved','rejected','cancelled','expired','issued')),
  decided_by        INTEGER,
  decided_by_name   TEXT NOT NULL DEFAULT '',
  decision_note     TEXT NOT NULL DEFAULT '',
  result            TEXT NOT NULL DEFAULT '',   -- signer serial or artifact receipt id once issued
  result_data       TEXT NOT NULL DEFAULT '',   -- the issued signer certificate and chain (PEM), kind 'cert'
  created_at        INTEGER NOT NULL,
  expires_at        INTEGER NOT NULL,           -- 24h after created_at
  decided_at        INTEGER
);
CREATE INDEX signing_requests_project ON signing_requests(project_id, status);
