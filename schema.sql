CREATE TABLE IF NOT EXISTS api_keys (
  id                 TEXT PRIMARY KEY,
  key_hash           TEXT NOT NULL UNIQUE,   -- SHA-256 hex; raw key never stored
  created_at         TEXT NOT NULL,
  claimed_project_id TEXT,                   -- first X-Project-ID locks it permanently
  claimed_user_id    TEXT,                   -- first X-Client-ID locks it permanently
  claimed_at         TEXT                    -- informational: when the lock happened
);