-- Passkeys (WebAuthn): sign-in without a password for local users.
--
-- A passkey belongs to the exact web address (origin) it was added at. Browsers
-- only bind it to the host name; CECI also checks scheme and port, so another
-- service on the same host cannot collect a sign-in and pass it on.
CREATE TABLE passkeys (
  id           INTEGER PRIMARY KEY,
  principal_id INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  name         TEXT NOT NULL,
  origin       TEXT NOT NULL,                 -- https://ceci.example.com:8443
  cred_id      BLOB NOT NULL UNIQUE,          -- chosen by the authenticator
  public_key   BLOB NOT NULL,                 -- COSE key
  aaguid       BLOB NOT NULL,                 -- authenticator model, zeros if not told
  transports   TEXT NOT NULL DEFAULT '[]',
  flags        INTEGER NOT NULL,              -- authenticator data flags (backup state)
  sign_count   INTEGER NOT NULL DEFAULT 0,    -- 0 for synced passkeys
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX passkeys_principal ON passkeys(principal_id);
-- The random id a user's passkeys carry (WebAuthn user handle), made on first use.
ALTER TABLE principals ADD COLUMN passkey_handle BLOB;
CREATE UNIQUE INDEX principals_passkey_handle ON principals(passkey_handle) WHERE passkey_handle IS NOT NULL;
