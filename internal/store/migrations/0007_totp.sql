-- Two-factor sign-in with an authenticator app (TOTP) for local users.
CREATE TABLE totp (
  principal_id INTEGER PRIMARY KEY REFERENCES principals(id) ON DELETE CASCADE,
  secret       BLOB NOT NULL,                -- encrypted
  dek          BLOB NOT NULL,
  enabled      INTEGER NOT NULL DEFAULT 0,   -- 0 while being set up
  last_step    INTEGER NOT NULL DEFAULT 0,   -- each code works once
  recovery     TEXT NOT NULL DEFAULT '[]',   -- SHA-256 of unused recovery codes
  created_at   INTEGER NOT NULL,
  enabled_at   INTEGER
);
-- A limited session may only set up two-factor sign-in (auth.totp: required).
ALTER TABLE sessions ADD COLUMN limited INTEGER NOT NULL DEFAULT 0;
