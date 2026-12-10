-- M3 access: groups for principals (from OIDC, used by row-level security) and
-- role bindings that come from group mappings, replaced at every OIDC sign-in.
ALTER TABLE principals ADD COLUMN groups TEXT NOT NULL DEFAULT '[]';
ALTER TABLE role_bindings ADD COLUMN source TEXT NOT NULL DEFAULT '';
