-- Four-eyes: config changes in such an environment wait for a second person.
ALTER TABLE environments ADD COLUMN four_eyes INTEGER NOT NULL DEFAULT 0;

CREATE TABLE change_requests (
  id                INTEGER PRIMARY KEY,
  env_id            INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  config_name       TEXT NOT NULL,
  action            TEXT NOT NULL CHECK(action IN ('put','delete','rollback')),
  payload           BLOB NOT NULL,                -- the request, encrypted
  dek               BLOB NOT NULL,
  summary           TEXT NOT NULL DEFAULT '{}',   -- key names added/changed/removed (no values)
  base_version      INTEGER NOT NULL,             -- head version when requested
  reason            TEXT NOT NULL DEFAULT '',
  message           TEXT NOT NULL DEFAULT '',
  requested_by      INTEGER,
  requested_by_name TEXT NOT NULL,
  status            TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','cancelled','expired','failed')),
  decided_by        INTEGER,
  decided_by_name   TEXT NOT NULL DEFAULT '',
  decision_note     TEXT NOT NULL DEFAULT '',
  result_version    INTEGER,
  created_at        INTEGER NOT NULL,
  expires_at        INTEGER NOT NULL,
  decided_at        INTEGER
);
CREATE INDEX change_requests_env ON change_requests(env_id, status);
