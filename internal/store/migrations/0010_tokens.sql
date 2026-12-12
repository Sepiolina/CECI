-- M5B-2 (RFC-005 section 3.3): JWT signing keys and token audiences.
-- cert_profiles (the rest of section 3.3) arrives with capability
-- certificates in its own migration.

-- Instance signing keys. One row per key and algorithm; keys that sign
-- together (an algorithm set, e.g. Ed25519 now and Ed25519 + ML-DSA-65 later)
-- share set_id. Only purpose 'jwt' is used so far.
CREATE TABLE signing_keys (
  kid          TEXT PRIMARY KEY,                -- base64url(SHA-256(public key))[:22]
  set_id       TEXT NOT NULL,
  purpose      TEXT NOT NULL CHECK(purpose IN ('jwt','release')),
  alg          TEXT NOT NULL,                   -- 'Ed25519' (JWT alg EdDSA)
  public_key   BLOB NOT NULL,                   -- raw public key
  private_enc  BLOB NOT NULL,                   -- Keyring.Seal, AAD "signing_keys/<kid>"; empty once retired
  dek          BLOB NOT NULL,                   -- empty once retired
  state        TEXT NOT NULL CHECK(state IN ('next','active','retiring','retired')),
  created_at   INTEGER NOT NULL,
  activated_at INTEGER,
  retire_at    INTEGER,                         -- stopped signing
  expires_at   INTEGER                          -- leaves the JWKS
);
CREATE INDEX signing_keys_purpose ON signing_keys(purpose, state);
-- At most one signing and one published-ahead key per purpose and algorithm.
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys(purpose, alg) WHERE state = 'active';
CREATE UNIQUE INDEX signing_keys_one_next ON signing_keys(purpose, alg) WHERE state = 'next';

-- Audiences a JWT may be minted for, and the ceiling of what such a token can carry.
CREATE TABLE token_audiences (
  id                INTEGER PRIMARY KEY,
  name              TEXT NOT NULL UNIQUE,       -- the aud value, e.g. "gigi-mother"
  project_id        INTEGER REFERENCES projects(id) ON DELETE CASCADE,  -- NULL = any project
  max_ttl_ms        INTEGER NOT NULL DEFAULT 900000,                   -- 15 min
  scope_ceiling     TEXT NOT NULL DEFAULT '["**:read"]',               -- glob:perm list
  feature_ceiling   TEXT NOT NULL DEFAULT '[]',                        -- entitlements this audience may see
  require_mtls      INTEGER NOT NULL DEFAULT 1,                        -- caller must use a client cert
  created_by        TEXT NOT NULL,
  created_at        INTEGER NOT NULL
);
