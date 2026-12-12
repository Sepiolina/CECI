-- M5B-3 (RFC-005 sections 3.3 and 6.5): named certificate profiles. The
-- built-in names keep today's meaning; the short-* ones are short-lived
-- client certificates that carry the capabilities extension.
CREATE TABLE cert_profiles (
  name        TEXT PRIMARY KEY,
  params      TEXT NOT NULL,                    -- JSON: base, ttl, renew_at, capabilities, short_lived
  builtin     INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL
);

INSERT INTO cert_profiles(name, params, builtin, created_at) VALUES
  ('client',           '{"base":"client"}', 1, 0),
  ('server',           '{"base":"server"}', 1, 0),
  ('server+client',    '{"base":"server+client"}', 1, 0),
  ('short-client-24h', '{"base":"client","ttl":"24h","renew_at":0.5,"capabilities":true,"short_lived":true}', 1, 0),
  ('short-client-8h',  '{"base":"client","ttl":"8h","renew_at":0.5,"capabilities":true,"short_lived":true}', 1, 0),
  ('short-client-4h',  '{"base":"client","ttl":"4h","renew_at":0.5,"capabilities":true,"short_lived":true}', 1, 0);
