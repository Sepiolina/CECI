-- M5B (RFC-005 section 3.2): durable, ordered trust events for SSE replay
-- (Last-Event-ID), pruned after 7 days. AUTOINCREMENT so a sequence number is
-- never reused, even after every row was pruned: a client's Last-Event-ID must
-- never point at a different event.
CREATE TABLE trust_events (
  seq   INTEGER PRIMARY KEY AUTOINCREMENT,      -- the SSE id
  ts    INTEGER NOT NULL,
  type  TEXT NOT NULL,                          -- RFC-005 section 8.2
  data  TEXT NOT NULL                           -- JSON, never secret
);
CREATE INDEX trust_events_ts ON trust_events(ts);

-- Which CA signed a serial: per-issuer CRLs and code-signing isolation.
ALTER TABLE cert_serials ADD COLUMN issuer_fp TEXT NOT NULL DEFAULT '';   -- SHA-256 (hex) of the issuing CA cert; '' = legacy row
ALTER TABLE cert_serials ADD COLUMN purpose   TEXT NOT NULL DEFAULT 'mtls' CHECK(purpose IN ('mtls','codesign'));
CREATE INDEX cert_serials_issuer ON cert_serials(issuer_fp, revoked_at);
