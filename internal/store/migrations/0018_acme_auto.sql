-- RFC-007 phase 2: dns-01 solvers, solver dry runs and automatic renewal.

-- How to answer challenges. config holds the non-secret settings (JSON);
-- secrets (TSIG key, hook environment) are envelope-encrypted apart.
CREATE TABLE acme_solvers (
  id          INTEGER PRIMARY KEY,
  name        TEXT UNIQUE NOT NULL,
  kind        TEXT NOT NULL CHECK(kind IN ('http-01','dns-01-hook','dns-01-rfc2136')),
  domains     TEXT NOT NULL DEFAULT '[]',   -- JSON: suffixes this solver may answer for ([] = any)
  config      TEXT NOT NULL DEFAULT '{}',
  secret_enc  BLOB,
  secret_dek  BLOB,
  created_by  TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);

-- acme_orders gains kind 'test' (a solver dry run that stops before issuing).
CREATE TABLE acme_orders_new (
  id          INTEGER PRIMARY KEY,
  cert_name   TEXT NOT NULL,
  account_id  INTEGER NOT NULL REFERENCES acme_accounts(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL CHECK(kind IN ('order','renew','test')),
  status      TEXT NOT NULL CHECK(status IN ('pending','valid','invalid')),
  params      TEXT NOT NULL,
  order_url   TEXT NOT NULL DEFAULT '',
  serial      TEXT NOT NULL DEFAULT '',
  problem     TEXT NOT NULL DEFAULT '',
  created_by  TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL,
  finished_at INTEGER
);
INSERT INTO acme_orders_new SELECT id, cert_name, account_id, kind, status, params, order_url, serial, problem, created_by,
  created_at, finished_at FROM acme_orders;
DROP TABLE acme_orders;
ALTER TABLE acme_orders_new RENAME TO acme_orders;
CREATE INDEX acme_orders_cert ON acme_orders(cert_name, id);
CREATE UNIQUE INDEX acme_orders_one_pending ON acme_orders(cert_name) WHERE status = 'pending';

-- Renewal schedule of each ACME certificate, for the serial it was computed
-- for: the CA's ARI window, the time picked inside it, and the backoff after
-- failed automatic renewals.
CREATE TABLE acme_renewals (
  cert_id        INTEGER PRIMARY KEY REFERENCES certificates(id) ON DELETE CASCADE,
  serial         TEXT NOT NULL,
  ari_start      INTEGER,
  ari_end        INTEGER,
  ari_next_check INTEGER NOT NULL DEFAULT 0,
  renew_at       INTEGER,
  failures       INTEGER NOT NULL DEFAULT 0,
  next_try_at    INTEGER,
  last_error     TEXT NOT NULL DEFAULT ''
);
