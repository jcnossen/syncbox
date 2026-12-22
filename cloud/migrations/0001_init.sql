-- Syncbox Coordinator D1 Schema (Zero-Knowledge: NO vault or folder keys stored!)

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  github_id TEXT UNIQUE,
  github_login TEXT NOT NULL UNIQUE,
  email TEXT,
  avatar_url TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS api_tokens (
  token TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  label TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS devices (
  device_id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  vault_id TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL,
  role TEXT NOT NULL,
  lan_ip TEXT NOT NULL DEFAULT '',
  lan_port INTEGER NOT NULL DEFAULT 0,
  public_ip TEXT NOT NULL DEFAULT '',
  public_port INTEGER NOT NULL DEFAULT 0,
  quota_bytes INTEGER NOT NULL DEFAULT 0,
  used_bytes INTEGER NOT NULL DEFAULT 0,
  last_seen INTEGER NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_devices_user_vault ON devices(user_id, vault_id);

CREATE TABLE IF NOT EXISTS folder_heads (
  vault_id TEXT NOT NULL,
  folder_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  manifest_hash TEXT NOT NULL,
  revision INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  updated_by TEXT NOT NULL,
  PRIMARY KEY (vault_id, folder_id)
);

-- Encrypted ciphertext cache/relay (opaque bytes only — verified by BLAKE3 hash)
CREATE TABLE IF NOT EXISTS relay_chunks (
  vault_id TEXT NOT NULL,
  ct_hash TEXT NOT NULL,
  size INTEGER NOT NULL,
  data BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (vault_id, ct_hash)
);

-- Zero-knowledge folder shares:
-- The decryption key (#k=...) is NEVER stored here; it stays strictly in the URL fragment!
CREATE TABLE IF NOT EXISTS folder_shares (
  share_id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  vault_id TEXT NOT NULL,
  folder_id TEXT NOT NULL,
  permission TEXT NOT NULL CHECK (permission IN ('view', 'drop', 'edit')),
  audience_type TEXT NOT NULL CHECK (audience_type IN ('link', 'github', 'email')),
  audience_value TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER,
  revoked INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_shares_owner ON folder_shares(owner_user_id);

-- Encrypted file drop submissions for drop-only shares
CREATE TABLE IF NOT EXISTS share_drops (
  drop_id TEXT PRIMARY KEY,
  share_id TEXT NOT NULL,
  vault_id TEXT NOT NULL,
  folder_id TEXT NOT NULL,
  manifest_hash TEXT NOT NULL,
  dropped_by TEXT NOT NULL DEFAULT 'anonymous',
  created_at INTEGER NOT NULL,
  merged INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY (share_id) REFERENCES folder_shares(share_id) ON DELETE CASCADE
);
