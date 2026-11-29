ALTER TABLE zeroth_magic_links ADD COLUMN verification_code_hash TEXT;
ALTER TABLE zeroth_magic_links ADD COLUMN verification_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE zeroth_magic_links ADD COLUMN same_browser INTEGER NOT NULL DEFAULT 0;
