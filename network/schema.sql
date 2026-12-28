CREATE TABLE IF NOT EXISTS github_accounts (
  github_id TEXT PRIMARY KEY NOT NULL,
  github_username TEXT NOT NULL,
  avatar_url TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS network_members (
  github_id TEXT PRIMARY KEY NOT NULL
    REFERENCES github_accounts(github_id) ON DELETE CASCADE,
  display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 2 AND 40),
  bio TEXT NOT NULL DEFAULT '' CHECK (length(bio) <= 160),
  joined_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_sessions (
  token_hash TEXT PRIMARY KEY NOT NULL,
  github_id TEXT NOT NULL
    REFERENCES github_accounts(github_id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS auth_sessions_expiry
  ON auth_sessions(expires_at);

CREATE INDEX IF NOT EXISTS network_members_order
  ON network_members(joined_at, github_id);
