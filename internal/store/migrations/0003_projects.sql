-- Projects: the top level. Each project has its own environments; configs and
-- collections hang off environments as before. Existing data moves to "default".

CREATE TABLE projects (
  id          INTEGER PRIMARY KEY,
  name        TEXT UNIQUE NOT NULL,           -- slug used in URLs and scopes; never changes
  title       TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  color       TEXT NOT NULL DEFAULT '',
  position    INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL
);

INSERT INTO projects(id, name, title, position, created_at)
VALUES (1, 'default', 'Default', 0, CAST(strftime('%s', 'now') AS INTEGER) * 1000);

CREATE TABLE environments_new (
  id             INTEGER PRIMARY KEY,
  project_id     INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name           TEXT NOT NULL,
  color          TEXT NOT NULL DEFAULT '',
  protected      INTEGER NOT NULL DEFAULT 0,
  position       INTEGER NOT NULL DEFAULT 0,
  network_policy TEXT NOT NULL DEFAULT '{}',
  created_at     INTEGER NOT NULL,
  UNIQUE(project_id, name)
);
INSERT INTO environments_new(id, project_id, name, color, protected, position, network_policy, created_at)
  SELECT id, 1, name, color, protected, position, network_policy, created_at FROM environments;
DROP TABLE environments;
ALTER TABLE environments_new RENAME TO environments;

-- Access rules written as env/<env>/... now live under proj/default/.
UPDATE role_bindings SET scope = 'proj/default/' || scope WHERE scope LIKE 'env/%';
UPDATE credentials SET scopes = REPLACE(scopes, '"env/', '"proj/default/env/') WHERE kind = 'token';
