ALTER TABLE zeroth_sessions ADD COLUMN last_used_at INTEGER;
ALTER TABLE zeroth_clients ADD COLUMN previous_secret_hash TEXT;
ALTER TABLE zeroth_clients ADD COLUMN previous_secret_expires_at INTEGER;
