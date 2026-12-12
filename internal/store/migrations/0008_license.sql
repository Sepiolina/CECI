-- M5A (RFC-005 section 3.1): signed license files. The envelope is kept byte
-- for byte so it can be verified again at every start and exported.
-- Runtime state (license.state, license.state_since, license.clock_high_water,
-- license.notice.*) lives in settings.
CREATE TABLE licenses (
  id             INTEGER PRIMARY KEY,
  license_id     TEXT NOT NULL,                 -- from the payload
  customer       TEXT NOT NULL,                 -- payload customer.name, for display
  envelope       BLOB NOT NULL,                 -- the uploaded file, unchanged
  payload        TEXT NOT NULL,                 -- verified payload JSON (copy, for queries and UI)
  sha256         TEXT NOT NULL UNIQUE,          -- of envelope; the same file cannot be stored twice
  vendor_kids    TEXT NOT NULL,                 -- JSON list of the key ids that verified it
  issued_at      INTEGER NOT NULL,              -- unix ms
  not_before     INTEGER NOT NULL,
  not_after      INTEGER NOT NULL,
  grace_days     INTEGER NOT NULL,
  active         INTEGER NOT NULL DEFAULT 0,
  uploaded_by    TEXT NOT NULL,
  uploaded_at    INTEGER NOT NULL,
  replaced_at    INTEGER
);
CREATE UNIQUE INDEX licenses_one_active ON licenses(active) WHERE active = 1;
