CREATE TABLE IF NOT EXISTS google_accounts (
  google_sub TEXT PRIMARY KEY NOT NULL,
  google_name TEXT NOT NULL,
  avatar_url TEXT,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS google_network_members (
  google_sub TEXT PRIMARY KEY NOT NULL
    REFERENCES google_accounts(google_sub) ON DELETE CASCADE,
  display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 2 AND 40),
  bio TEXT NOT NULL DEFAULT '' CHECK (length(bio) <= 160),
  joined_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS google_auth_sessions (
  token_hash TEXT PRIMARY KEY NOT NULL,
  google_sub TEXT NOT NULL
    REFERENCES google_accounts(google_sub) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS google_auth_sessions_expiry
  ON google_auth_sessions(expires_at);

CREATE INDEX IF NOT EXISTS google_network_members_order
  ON google_network_members(joined_at, google_sub);
