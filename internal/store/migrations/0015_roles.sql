-- M5E (RFC-005 section 10.2): custom roles. Built-in roles (owner, admin,
-- editor, viewer, service, auditor, signer) stay in Go (auth.Roles) and are
-- never stored here; a name in this table can never equal a built-in one.
-- role_bindings.role keeps naming either kind, so existing bindings are
-- untouched.

CREATE TABLE roles (
  name         TEXT PRIMARY KEY,               -- ^[a-z][a-z0-9_-]{1,31}$
  description  TEXT NOT NULL DEFAULT '',
  perms        TEXT NOT NULL,                  -- JSON list of perms, canonical order, never empty
  created_by   TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  updated_by   TEXT NOT NULL,
  updated_at   INTEGER NOT NULL
);

-- "Which bindings use this role" (delete in use, role list counts).
CREATE INDEX role_bindings_role ON role_bindings(role);
