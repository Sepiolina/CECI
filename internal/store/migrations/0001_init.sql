-- All timestamps are unix milliseconds.

CREATE TABLE settings (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

CREATE TABLE environments (
  id             INTEGER PRIMARY KEY,
  name           TEXT UNIQUE NOT NULL,
  color          TEXT NOT NULL DEFAULT '',
  protected      INTEGER NOT NULL DEFAULT 0,
  position       INTEGER NOT NULL DEFAULT 0,
  network_policy TEXT NOT NULL DEFAULT '{}',
  created_at     INTEGER NOT NULL
);

CREATE TABLE config_files (
  id           INTEGER PRIMARY KEY,
  env_id       INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  name         TEXT NOT NULL,
  format       TEXT NOT NULL,
  secret_keys  TEXT NOT NULL DEFAULT '[]',
  head_version INTEGER NOT NULL DEFAULT 0,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL,
  UNIQUE(env_id, name)
);

CREATE TABLE config_versions (
  file_id    INTEGER NOT NULL REFERENCES config_files(id) ON DELETE CASCADE,
  version    INTEGER NOT NULL,
  content    BLOB NOT NULL,          -- encrypted
  dek        BLOB NOT NULL,          -- wrapped data key
  sha256     TEXT NOT NULL,
  size       INTEGER NOT NULL,
  author_id  INTEGER,
  author     TEXT NOT NULL DEFAULT '',
  message    TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  PRIMARY KEY(file_id, version)
);

CREATE TABLE collections (
  id             INTEGER PRIMARY KEY,
  env_id         INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  name           TEXT NOT NULL,
  mode           TEXT NOT NULL CHECK(mode IN ('persistent','expiring','mixed')),
  default_ttl    INTEGER NOT NULL DEFAULT 0,   -- ms, 0 = none
  max_ttl        INTEGER NOT NULL DEFAULT 0,   -- ms, 0 = unlimited
  value_type     TEXT NOT NULL CHECK(value_type IN ('json','string','bytes')),
  encrypted      INTEGER NOT NULL DEFAULT 1,
  audit_reads    TEXT NOT NULL DEFAULT '',     -- '' = global setting
  description    TEXT NOT NULL DEFAULT '',
  rls_policy     TEXT NOT NULL DEFAULT '',
  created_at     INTEGER NOT NULL,
  UNIQUE(env_id, name)
);

CREATE TABLE kv (
  coll_id    INTEGER NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
  key        TEXT NOT NULL,
  value      BLOB NOT NULL,
  dek        BLOB,
  rev        INTEGER NOT NULL,
  owner_id   INTEGER,
  labels     TEXT NOT NULL DEFAULT '{}',
  expires_at INTEGER,                         -- NULL = never
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(coll_id, key)
) WITHOUT ROWID;
CREATE INDEX kv_expiry ON kv(expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX kv_owner ON kv(coll_id, owner_id);

CREATE TABLE principals (
  id           INTEGER PRIMARY KEY,
  kind         TEXT NOT NULL CHECK(kind IN ('user','service')),
  name         TEXT UNIQUE NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  disabled     INTEGER NOT NULL DEFAULT 0,
  created_at   INTEGER NOT NULL
);

CREATE TABLE credentials (
  id           INTEGER PRIMARY KEY,
  principal_id INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  kind         TEXT NOT NULL,                 -- password | token
  lookup       TEXT NOT NULL,                 -- token id / principal name
  secret_hash  TEXT NOT NULL,
  name         TEXT NOT NULL DEFAULT '',
  scopes       TEXT NOT NULL DEFAULT '[]',
  expires_at   INTEGER,
  last_used_at INTEGER,
  created_at   INTEGER NOT NULL,
  UNIQUE(kind, lookup)
);

CREATE TABLE role_bindings (
  id           INTEGER PRIMARY KEY,
  principal_id INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  role         TEXT NOT NULL,
  scope        TEXT NOT NULL,
  UNIQUE(principal_id, role, scope)
);

CREATE TABLE sessions (
  id_hash      TEXT PRIMARY KEY,
  principal_id INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  csrf         TEXT NOT NULL,
  ip           TEXT NOT NULL DEFAULT '',
  user_agent   TEXT NOT NULL DEFAULT '',
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL
);

-- Append-only, hash-chained per class ('event' or 'read').
CREATE TABLE audit (
  id          INTEGER PRIMARY KEY,
  ts          INTEGER NOT NULL,
  class       TEXT NOT NULL,
  request_id  TEXT NOT NULL DEFAULT '',
  actor_id    INTEGER,
  actor_name  TEXT NOT NULL DEFAULT '',
  actor_kind  TEXT NOT NULL DEFAULT '',
  auth_method TEXT NOT NULL DEFAULT '',
  ip          TEXT NOT NULL DEFAULT '',
  user_agent  TEXT NOT NULL DEFAULT '',
  action      TEXT NOT NULL,
  resource    TEXT NOT NULL DEFAULT '',
  env         TEXT NOT NULL DEFAULT '',
  outcome     TEXT NOT NULL,
  reason      TEXT NOT NULL DEFAULT '',
  detail      TEXT NOT NULL DEFAULT '',
  count       INTEGER NOT NULL DEFAULT 1,
  prev_hash   TEXT NOT NULL,
  hash        TEXT NOT NULL
);
CREATE INDEX audit_class_id ON audit(class, id);
CREATE INDEX audit_ts ON audit(ts);
CREATE INDEX audit_req ON audit(request_id);
CREATE INDEX audit_resource ON audit(resource, id);
CREATE INDEX audit_actor ON audit(actor_id, id);
