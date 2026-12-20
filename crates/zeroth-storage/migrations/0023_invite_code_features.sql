-- Add optional feature unlocks (entitlements) to invite codes and redemptions.
ALTER TABLE zeroth_invite_codes ADD COLUMN features_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE zeroth_invite_code_redemptions ADD COLUMN unlocked_features_json TEXT NOT NULL DEFAULT '[]';
