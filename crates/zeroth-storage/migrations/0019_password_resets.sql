CREATE TABLE IF NOT EXISTS zeroth_password_resets (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES zeroth_users(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_zeroth_password_resets_user_created_at
    ON zeroth_password_resets (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_zeroth_password_resets_expires_at
    ON zeroth_password_resets (expires_at);

CREATE INDEX IF NOT EXISTS idx_zeroth_refresh_tokens_expires_at
    ON zeroth_refresh_tokens (expires_at);
