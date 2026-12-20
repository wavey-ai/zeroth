CREATE TABLE IF NOT EXISTS zeroth_invite_codes (
    id TEXT PRIMARY KEY,
    code_hash TEXT NOT NULL UNIQUE,
    code_display TEXT NOT NULL,
    note TEXT,
    intended_location TEXT,
    allowed_countries_json TEXT NOT NULL DEFAULT '[]',
    client_id TEXT REFERENCES zeroth_clients(id) ON DELETE SET NULL,
    max_uses INTEGER,
    use_count INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER,
    revoked_at INTEGER,
    created_by TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_used_at INTEGER,
    last_country TEXT,
    last_region TEXT,
    last_city TEXT,
    last_timezone TEXT
);

CREATE INDEX IF NOT EXISTS idx_zeroth_invite_codes_created_at
    ON zeroth_invite_codes(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_zeroth_invite_codes_client_id
    ON zeroth_invite_codes(client_id);

CREATE INDEX IF NOT EXISTS idx_zeroth_invite_codes_last_country
    ON zeroth_invite_codes(last_country);

CREATE TABLE IF NOT EXISTS zeroth_invite_code_redemptions (
    id TEXT PRIMARY KEY,
    invite_code_id TEXT NOT NULL REFERENCES zeroth_invite_codes(id) ON DELETE CASCADE,
    user_id TEXT REFERENCES zeroth_users(id) ON DELETE SET NULL,
    email TEXT,
    client_id TEXT,
    auth_method TEXT NOT NULL,
    country TEXT,
    region TEXT,
    region_code TEXT,
    city TEXT,
    continent TEXT,
    timezone TEXT,
    postal_code TEXT,
    latitude REAL,
    longitude REAL,
    colo TEXT,
    asn INTEGER,
    as_org TEXT,
    ip_hash TEXT,
    user_agent TEXT,
    redeemed_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_zeroth_invite_redemptions_invite_id
    ON zeroth_invite_code_redemptions(invite_code_id, redeemed_at DESC);

CREATE INDEX IF NOT EXISTS idx_zeroth_invite_redemptions_user_id
    ON zeroth_invite_code_redemptions(user_id);

CREATE INDEX IF NOT EXISTS idx_zeroth_invite_redemptions_country
    ON zeroth_invite_code_redemptions(country, city);

CREATE UNIQUE INDEX IF NOT EXISTS idx_zeroth_invite_redemptions_unique_user
    ON zeroth_invite_code_redemptions(invite_code_id, user_id)
    WHERE user_id IS NOT NULL;

ALTER TABLE zeroth_magic_links ADD COLUMN invite_code_id TEXT;
ALTER TABLE zeroth_magic_links ADD COLUMN invite_location_json TEXT;
