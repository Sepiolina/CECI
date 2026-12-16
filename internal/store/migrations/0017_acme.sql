-- RFC-007 phase 1: certificates ordered from an ACME CA (Let's Encrypt and
-- others). The certificates table is rebuilt only to allow source 'acme';
-- its columns are unchanged.

CREATE TABLE certificates_new (
  id            INTEGER PRIMARY KEY,
  name          TEXT UNIQUE NOT NULL,
  source        TEXT NOT NULL CHECK(source IN ('imported','issued','ca','acme')),
  profile       TEXT NOT NULL DEFAULT '',
  principal_id  INTEGER REFERENCES principals(id) ON DELETE SET NULL,
  info          TEXT NOT NULL,
  serial        TEXT NOT NULL,
  fingerprint   TEXT NOT NULL,
  not_before    INTEGER NOT NULL,
  not_after     INTEGER NOT NULL,
  cert_pem      TEXT NOT NULL,
  chain_pem     TEXT NOT NULL DEFAULT '',
  key_enc       BLOB,
  dek           BLOB,
  keep_key      INTEGER NOT NULL DEFAULT 1,
  params        TEXT NOT NULL DEFAULT '{}',
  auto_renew    INTEGER NOT NULL DEFAULT 0,
  chain_status  TEXT NOT NULL DEFAULT '',
  revoked_at    INTEGER,
  revoke_reason TEXT NOT NULL DEFAULT '',
  notes         TEXT NOT NULL DEFAULT '',
  created_by    TEXT NOT NULL DEFAULT '',
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);
INSERT INTO certificates_new SELECT id, name, source, profile, principal_id, info, serial, fingerprint, not_before,
  not_after, cert_pem, chain_pem, key_enc, dek, keep_key, params, auto_renew, chain_status, revoked_at, revoke_reason,
  notes, created_by, created_at, updated_at FROM certificates;
DROP TABLE certificates;
ALTER TABLE certificates_new RENAME TO certificates;
CREATE INDEX certs_expiry ON certificates(not_after);
CREATE INDEX certs_principal ON certificates(principal_id);

-- One account per CA directory (and EAB identity). The account key is
-- envelope-encrypted like every other private key; the EAB HMAC key is used
-- once at registration and not kept.
CREATE TABLE acme_accounts (
  id             INTEGER PRIMARY KEY,
  name           TEXT UNIQUE NOT NULL,
  directory      TEXT NOT NULL,
  account_url    TEXT NOT NULL,
  contact        TEXT NOT NULL DEFAULT '',
  key_enc        BLOB NOT NULL,
  dek            BLOB NOT NULL,
  eab_kid        TEXT NOT NULL DEFAULT '',
  terms_url      TEXT NOT NULL DEFAULT '',   -- terms of service the owner accepted ('' when the CA has none)
  created_by     TEXT NOT NULL DEFAULT '',
  created_at     INTEGER NOT NULL
);

-- Every order, kept for the "why did this fail" view. cert_name is the
-- certificate it creates or renews (the row may not exist yet).
CREATE TABLE acme_orders (
  id          INTEGER PRIMARY KEY,
  cert_name   TEXT NOT NULL,
  account_id  INTEGER NOT NULL REFERENCES acme_accounts(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL CHECK(kind IN ('order','renew')),
  status      TEXT NOT NULL CHECK(status IN ('pending','valid','invalid')),
  params      TEXT NOT NULL,                -- JSON acme parameters of the request
  order_url   TEXT NOT NULL DEFAULT '',
  serial      TEXT NOT NULL DEFAULT '',     -- certificate serial on success
  problem     TEXT NOT NULL DEFAULT '',     -- the CA's problem document or our error, on failure
  created_by  TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL,
  finished_at INTEGER
);
CREATE INDEX acme_orders_cert ON acme_orders(cert_name, id);
CREATE UNIQUE INDEX acme_orders_one_pending ON acme_orders(cert_name) WHERE status = 'pending';
