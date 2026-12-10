-- Milestone 2: certificates, internal CA, enrollment, injection and expiry notices.

CREATE TABLE certificates (
  id            INTEGER PRIMARY KEY,
  name          TEXT UNIQUE NOT NULL,
  source        TEXT NOT NULL CHECK(source IN ('imported','issued','ca')),
  profile       TEXT NOT NULL DEFAULT '',     -- server | client | server+client | root | intermediate
  principal_id  INTEGER REFERENCES principals(id) ON DELETE SET NULL,  -- service this cert identifies
  info          TEXT NOT NULL,                -- JSON pki.Info (subject, SANs, fingerprint, …)
  serial        TEXT NOT NULL,
  fingerprint   TEXT NOT NULL,
  not_before    INTEGER NOT NULL,
  not_after     INTEGER NOT NULL,
  cert_pem      TEXT NOT NULL,
  chain_pem     TEXT NOT NULL DEFAULT '',     -- issuers, nearest first
  key_enc       BLOB,                         -- private key, envelope-encrypted; NULL when not stored
  dek           BLOB,
  keep_key      INTEGER NOT NULL DEFAULT 1,
  params        TEXT NOT NULL DEFAULT '{}',   -- issue parameters, reused on renewal
  auto_renew    INTEGER NOT NULL DEFAULT 0,
  chain_status  TEXT NOT NULL DEFAULT '',     -- '' = valid chain, otherwise why not
  revoked_at    INTEGER,
  revoke_reason TEXT NOT NULL DEFAULT '',
  notes         TEXT NOT NULL DEFAULT '',
  created_by    TEXT NOT NULL DEFAULT '',
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);
CREATE INDEX certs_expiry ON certificates(not_after);
CREATE INDEX certs_principal ON certificates(principal_id);

-- Every certificate CECI has signed. Used for revocation, the CRL and mTLS.
CREATE TABLE cert_serials (
  serial       TEXT PRIMARY KEY,
  cert_id      INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
  principal_id INTEGER,
  not_after    INTEGER NOT NULL,
  revoked_at   INTEGER,
  reason       TEXT NOT NULL DEFAULT '',
  created_at   INTEGER NOT NULL
);
CREATE INDEX cert_serials_revoked ON cert_serials(revoked_at) WHERE revoked_at IS NOT NULL;
CREATE INDEX cert_serials_cert ON cert_serials(cert_id);

-- Where a certificate is written for local services (file sinks + reload hook).
CREATE TABLE cert_bindings (
  id             INTEGER PRIMARY KEY,
  cert_id        INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
  kind           TEXT NOT NULL DEFAULT 'file',
  config         TEXT NOT NULL,               -- JSON: dir, owner, group, key_mode, reload
  applied_serial TEXT NOT NULL DEFAULT '',
  applied_at     INTEGER,
  last_error     TEXT NOT NULL DEFAULT '',
  last_output    TEXT NOT NULL DEFAULT '',
  created_at     INTEGER NOT NULL
);

-- One-time bundle download links.
CREATE TABLE cert_downloads (
  token_hash TEXT PRIMARY KEY,
  cert_id    INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
  serial     TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at    INTEGER,
  used_ip    TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);

-- Single-use enrollment tokens: the service creates its own key and sends a CSR.
CREATE TABLE enroll_tokens (
  id           TEXT PRIMARY KEY,
  secret_hash  TEXT NOT NULL,
  principal_id INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  cert_name    TEXT NOT NULL,
  params       TEXT NOT NULL,                 -- profile, sans, ttl
  allow_cidr   TEXT NOT NULL DEFAULT '',
  expires_at   INTEGER NOT NULL,
  used_at      INTEGER,
  used_ip      TEXT NOT NULL DEFAULT '',
  cert_id      INTEGER,
  created_by   TEXT NOT NULL DEFAULT '',
  created_at   INTEGER NOT NULL
);

-- Expiry notifications already sent (one per certificate serial and threshold).
CREATE TABLE cert_notices (
  cert_id   INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
  serial    TEXT NOT NULL,
  threshold INTEGER NOT NULL,                 -- days; 0 = expired
  sent_at   INTEGER NOT NULL,
  PRIMARY KEY(cert_id, serial, threshold)
);
