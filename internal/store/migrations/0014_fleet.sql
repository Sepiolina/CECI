-- M5D (RFC-005 sections 3.5 and 9): fleet tokens and the host inventory.
-- Both tables arrive together (PR 9), so hosts.fleet_token_id can reference
-- fleet_tokens; PR 10 adds the API that fills fleet_tokens and enrolls hosts.

CREATE TABLE fleet_tokens (
  id            TEXT PRIMARY KEY,               -- public part of ceci_flt_<id>_<secret>
  secret_hash   TEXT NOT NULL,                  -- SHA-256, as enroll_tokens
  name          TEXT NOT NULL UNIQUE,           -- e.g. "audit-agents-plant2"
  project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  principal_id  INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,  -- the service hosts act as
  env           TEXT NOT NULL DEFAULT '',       -- fixed environment claim, '' = none
  cert_profile  TEXT NOT NULL REFERENCES cert_profiles(name),
  allow_cidrs   TEXT NOT NULL DEFAULT '[]',     -- JSON list; empty = refuse (must be explicit)
  max_uses      INTEGER NOT NULL CHECK(max_uses BETWEEN 1 AND 100000),
  uses          INTEGER NOT NULL DEFAULT 0,
  expires_at    INTEGER NOT NULL,
  revoked_at    INTEGER,
  created_by    TEXT NOT NULL,
  created_at    INTEGER NOT NULL
);

CREATE TABLE hosts (
  id             INTEGER PRIMARY KEY,
  project_id     INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  principal_id   INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  fleet_token_id TEXT REFERENCES fleet_tokens(id) ON DELETE SET NULL,
  hostname       TEXT NOT NULL,
  hostname_norm  TEXT NOT NULL,                 -- lower(hostname), for search
  machine_hash   TEXT NOT NULL,                 -- SHA-256(machine-id | MachineGuid, project) from the agent
  os             TEXT NOT NULL DEFAULT '',
  arch           TEXT NOT NULL DEFAULT '',
  agent_version  TEXT NOT NULL DEFAULT '',
  cert_id        INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
  serial         TEXT NOT NULL DEFAULT '',      -- current identity serial (kept in step on renewal)
  not_after      INTEGER NOT NULL DEFAULT 0,
  last_ip        TEXT NOT NULL DEFAULT '',
  last_seen_at   INTEGER,                       -- NULL: never sent a heartbeat (older agent)
  check_every_s  INTEGER NOT NULL DEFAULT 0,    -- the agent's check interval; stale after 3x
  uptime_s       INTEGER NOT NULL DEFAULT 0,
  labels         TEXT NOT NULL DEFAULT '{}',
  enrolled_at    INTEGER NOT NULL,
  revoked_at     INTEGER,
  revoke_reason  TEXT NOT NULL DEFAULT '',
  UNIQUE(project_id, machine_hash)
);
CREATE INDEX hosts_name     ON hosts(project_id, hostname_norm, id);
CREATE INDEX hosts_ip       ON hosts(last_ip);
CREATE INDEX hosts_serial   ON hosts(serial);
CREATE INDEX hosts_cert     ON hosts(cert_id) WHERE cert_id IS NOT NULL;
CREATE INDEX hosts_expiry   ON hosts(project_id, not_after, id);
CREATE INDEX hosts_seen     ON hosts(project_id, last_seen_at, id);
CREATE INDEX hosts_active   ON hosts(project_id, id) WHERE revoked_at IS NULL;
