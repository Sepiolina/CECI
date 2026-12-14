-- M5E (RFC-005 section 10.1): ${kv:collection/key} interpolation in configs.
-- Opt-in per config file, so existing files that happen to contain "${kv:"
-- render unchanged. Versions, diffs and sha256 stay those of the template.
ALTER TABLE config_files ADD COLUMN interpolate INTEGER NOT NULL DEFAULT 0;
