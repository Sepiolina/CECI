-- RFC-007 phase 3a: convert imported certificates to ACME, and certificates
-- whose key stays on the host (the agent sends a CSR).
--
-- acme_orders gains kind 'convert', status 'awaiting_csr' (an order defined by
-- an admin that waits for the host's CSR) and csr (the host's CSR, DER, kept
-- only while the order runs).
CREATE TABLE acme_orders_new (
  id          INTEGER PRIMARY KEY,
  cert_name   TEXT NOT NULL,
  account_id  INTEGER NOT NULL REFERENCES acme_accounts(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL CHECK(kind IN ('order','renew','test','convert')),
  status      TEXT NOT NULL CHECK(status IN ('awaiting_csr','pending','valid','invalid')),
  params      TEXT NOT NULL,
  order_url   TEXT NOT NULL DEFAULT '',
  serial      TEXT NOT NULL DEFAULT '',
  problem     TEXT NOT NULL DEFAULT '',
  created_by  TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL,
  finished_at INTEGER,
  csr         BLOB
);
INSERT INTO acme_orders_new(id, cert_name, account_id, kind, status, params, order_url, serial, problem, created_by,
  created_at, finished_at)
  SELECT id, cert_name, account_id, kind, status, params, order_url, serial, problem, created_by, created_at, finished_at
  FROM acme_orders;
DROP TABLE acme_orders;
ALTER TABLE acme_orders_new RENAME TO acme_orders;
CREATE INDEX acme_orders_cert ON acme_orders(cert_name, id);
CREATE UNIQUE INDEX acme_orders_one_pending ON acme_orders(cert_name) WHERE status IN ('pending','awaiting_csr');
