//! Location-tracked invite codes for Zeroth.
//!
//! Invite codes are short, human-typeable codes (e.g. `K7M9-P4R2`), never URLs or links.
//! Every validation and redemption captures edge geolocation (`country`, `region`, `city`,
//! `timezone`, approximate city-level coordinates, edge PoP, and network org) so admins can
//! inspect where invite codes are redeemed and optionally restrict codes to specific countries.

use super::*;
use std::collections::BTreeMap;

/// 31-character unambiguous uppercase alphabet (omits 0/O and 1/I/L).
const INVITE_CODE_ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";
const GENERATED_CODE_LEN: usize = 8;
const INVITE_BODY_LIMIT: usize = 16 * 1024;
const RATE_LIMIT_SCOPE_INVITE_VALIDATE_IP: &str = "invite_validate_ip";
const RATE_LIMIT_SCOPE_INVITE_REDEEM_IP: &str = "invite_redeem_ip";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequestLocation {
    pub(crate) country: Option<String>,
    pub(crate) region: Option<String>,
    pub(crate) region_code: Option<String>,
    pub(crate) city: Option<String>,
    pub(crate) continent: Option<String>,
    pub(crate) timezone: Option<String>,
    pub(crate) postal_code: Option<String>,
    pub(crate) latitude: Option<f64>,
    pub(crate) longitude: Option<f64>,
    pub(crate) colo: Option<String>,
    pub(crate) asn: Option<i32>,
    pub(crate) as_org: Option<String>,
    pub(crate) ip_hash: Option<String>,
    pub(crate) user_agent: Option<String>,
}

impl RequestLocation {
    pub(crate) fn has_geo(&self) -> bool {
        self.country.is_some()
            || self.city.is_some()
            || self.region.is_some()
            || self.timezone.is_some()
            || self.colo.is_some()
    }

    pub(crate) fn summary(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if let Some(city) = self.city.as_deref().filter(|s| !s.is_empty()) {
            parts.push(city);
        }
        if let Some(region) = self.region.as_deref().filter(|s| !s.is_empty()) {
            if !parts.iter().any(|p| p.eq_ignore_ascii_case(region)) {
                parts.push(region);
            }
        }
        if let Some(country) = self.country.as_deref().filter(|s| !s.is_empty()) {
            parts.push(country);
        }
        if parts.is_empty() {
            if let Some(tz) = self.timezone.as_deref().filter(|s| !s.is_empty()) {
                return tz.to_owned();
            }
            if let Some(colo) = self.colo.as_deref().filter(|s| !s.is_empty()) {
                return format!("Edge {colo}");
            }
            return "Unknown".to_owned();
        }
        parts.join(", ")
    }

    pub(crate) fn matches_allowed_countries(&self, allowed: &[String]) -> bool {
        if allowed.is_empty() {
            return true;
        }
        let Some(country) = self.country.as_deref() else {
            return false;
        };
        allowed.iter().any(|c| c.eq_ignore_ascii_case(country))
    }

    pub(crate) fn merge_fallback(&self, fallback: &RequestLocation) -> RequestLocation {
        RequestLocation {
            country: self.country.clone().or_else(|| fallback.country.clone()),
            region: self.region.clone().or_else(|| fallback.region.clone()),
            region_code: self
                .region_code
                .clone()
                .or_else(|| fallback.region_code.clone()),
            city: self.city.clone().or_else(|| fallback.city.clone()),
            continent: self
                .continent
                .clone()
                .or_else(|| fallback.continent.clone()),
            timezone: self.timezone.clone().or_else(|| fallback.timezone.clone()),
            postal_code: self
                .postal_code
                .clone()
                .or_else(|| fallback.postal_code.clone()),
            latitude: self.latitude.or(fallback.latitude),
            longitude: self.longitude.or(fallback.longitude),
            colo: self.colo.clone().or_else(|| fallback.colo.clone()),
            asn: self.asn.or(fallback.asn),
            as_org: self.as_org.clone().or_else(|| fallback.as_org.clone()),
            ip_hash: self.ip_hash.clone().or_else(|| fallback.ip_hash.clone()),
            user_agent: self
                .user_agent
                .clone()
                .or_else(|| fallback.user_agent.clone()),
        }
    }

    pub(crate) fn to_json_string(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
    }

    pub(crate) fn from_json_str(raw: &str) -> Option<Self> {
        serde_json::from_str::<Self>(raw).ok()
    }

    pub(crate) fn to_public_json(&self) -> serde_json::Value {
        serde_json::json!({
            "summary": self.summary(),
            "country": self.country,
            "region": self.region,
            "regionCode": self.region_code,
            "city": self.city,
            "continent": self.continent,
            "timezone": self.timezone,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "colo": self.colo,
        })
    }

    pub(crate) fn to_audit_json(&self) -> serde_json::Value {
        serde_json::json!({
            "summary": self.summary(),
            "country": self.country,
            "region": self.region,
            "regionCode": self.region_code,
            "city": self.city,
            "continent": self.continent,
            "timezone": self.timezone,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "colo": self.colo,
            "asn": self.asn,
            "asOrg": self.as_org,
        })
    }
}

fn clean_opt_str(value: Option<String>, max_len: usize) -> Option<String> {
    let trimmed = value?.trim().to_owned();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(max_len).collect())
}

fn round_coord(value: f32) -> Option<f64> {
    if !value.is_finite() {
        return None;
    }
    Some((f64::from(value) * 100.0).round() / 100.0)
}

/// Generate a random 8-character human-typeable invite code (`XXXX-XXXX`).
pub(crate) fn generate_invite_code() -> Result<String, String> {
    let mut bytes = [0u8; GENERATED_CODE_LEN];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| format!("failed to generate invite code entropy: {e}"))?;
    let mut out = String::with_capacity(GENERATED_CODE_LEN + 1);
    for (idx, b) in bytes.iter().enumerate() {
        if idx == 4 {
            out.push('-');
        }
        let ch = INVITE_CODE_ALPHABET[usize::from(*b) % INVITE_CODE_ALPHABET.len()] as char;
        out.push(ch);
    }
    Ok(out)
}

/// Normalize a user-supplied or admin-supplied invite code.
///
/// Rejects links/URLs so invite codes remain codes, never links.
/// Returns `(normalized_lookup_key, canonical_display)`.
pub(crate) fn normalize_invite_code(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Invite code is required.".to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("://")
        || lower.starts_with("http:")
        || lower.starts_with("https:")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('&')
        || trimmed.contains('=')
    {
        return Err("Enter the invite code directly, not a link.".to_owned());
    }
    let mut normalized = String::with_capacity(trimmed.len());
    let mut custom_display = String::with_capacity(trimmed.len());
    let mut prev_sep = true;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            let up = ch.to_ascii_uppercase();
            normalized.push(up);
            custom_display.push(up);
            prev_sep = false;
        } else if ch == '-' || ch == '_' || ch.is_ascii_whitespace() {
            if !prev_sep && !custom_display.is_empty() {
                custom_display.push('-');
                prev_sep = true;
            }
        } else {
            return Err("Invite code may only contain letters, numbers, and hyphens.".to_owned());
        }
    }
    while custom_display.ends_with('-') {
        custom_display.pop();
    }
    if normalized.len() < 4 || normalized.len() > 32 {
        return Err("Invite code must be between 4 and 32 letters or numbers.".to_owned());
    }
    let display = if normalized.len() == 8 && !custom_display.contains('-') {
        format!("{}-{}", &normalized[..4], &normalized[4..])
    } else if normalized.len() == 8
        && custom_display.len() == 9
        && custom_display.as_bytes()[4] == b'-'
    {
        custom_display
    } else {
        custom_display
    };
    Ok((normalized, display))
}

pub(crate) fn hash_invite_code(normalized: &str) -> String {
    hash_secret(&format!("zeroth-invite-code:v1:{normalized}"))
}

pub(crate) fn normalize_allowed_countries(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for entry in raw {
        for part in entry.split(|c: char| c == ',' || c == ';' || c.is_ascii_whitespace()) {
            let clean = part.trim().to_ascii_uppercase();
            if clean.is_empty() {
                continue;
            }
            if clean.len() != 2 || !clean.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(format!(
                    "Invalid country code '{part}'. Use 2-letter ISO codes such as GB or US."
                ));
            }
            if !out.contains(&clean) {
                out.push(clean);
            }
        }
    }
    if out.len() > 64 {
        return Err("At most 64 allowed country codes may be configured.".to_owned());
    }
    out.sort();
    Ok(out)
}

pub(crate) fn parse_allowed_countries_json(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw)
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.trim().to_ascii_uppercase())
        .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
        .collect()
}

pub(crate) fn normalize_feature_flags(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for entry in raw {
        for part in entry.split(|c: char| c == ',' || c == ';' || c.is_ascii_whitespace()) {
            let clean = part.trim().to_ascii_lowercase();
            if clean.is_empty() {
                continue;
            }
            if clean.len() > 64 {
                return Err(format!(
                    "Feature key '{part}' is too long (max 64 characters)."
                ));
            }
            let bytes = clean.as_bytes();
            let valid_start = bytes
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
            let valid_rest = bytes.iter().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(*b, b'_' | b'-' | b'.' | b':')
            });
            if !valid_start || !valid_rest {
                return Err(format!(
                    "Invalid feature key '{part}'. Use lowercase letters, numbers, underscores, hyphens, dots, or colons."
                ));
            }
            if !out.contains(&clean) {
                out.push(clean);
            }
        }
    }
    if out.len() > 32 {
        return Err("At most 32 unlocked features may be attached to an invite code.".to_owned());
    }
    out.sort();
    Ok(out)
}

pub(crate) fn parse_feature_flags_json(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw)
        .ok()
        .and_then(|items| normalize_feature_flags(&items).ok())
        .unwrap_or_default()
}

pub(crate) fn merge_feature_flags<'a>(lists: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    for raw in lists {
        for feat in parse_feature_flags_json(raw) {
            set.insert(feat);
        }
    }
    set.into_iter().collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct InviteCodePolicy {
    pub(crate) enabled: bool,
    pub(crate) required: bool,
    pub(crate) show_field: bool,
}

fn parse_bool_flag(raw: Option<&str>) -> Option<bool> {
    let clean = raw?.trim().to_ascii_lowercase();
    if clean.is_empty() {
        return None;
    }
    match clean.as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Resolve the Zeroth invite-code feature flag configuration.
///
/// - `INVITE_CODE_REQUIRED=true`: requires a valid invite code for new accounts and enables the signup field.
/// - `INVITE_CODES_ENABLED=true`: enables the invite code feature as an optional input after email on signup
///   and on `/account` (without requiring a code unless `INVITE_CODE_REQUIRED=true`).
/// - `INVITE_CODE_SHOW_FIELD=true|false`: optional explicit visibility override when `INVITE_CODE_REQUIRED` is false.
pub(crate) fn invite_code_policy_from_values(
    enabled_val: Option<&str>,
    required_val: Option<&str>,
    show_field_val: Option<&str>,
) -> InviteCodePolicy {
    let required = parse_bool_flag(required_val).unwrap_or(false);
    if required {
        return InviteCodePolicy {
            enabled: true,
            required: true,
            show_field: true,
        };
    }
    let show_override = parse_bool_flag(show_field_val);
    let enabled = match parse_bool_flag(enabled_val) {
        Some(flag) => flag,
        None => show_override.unwrap_or(false),
    };
    let show_field = show_override.unwrap_or(enabled);
    InviteCodePolicy {
        enabled,
        required: false,
        show_field,
    }
}

pub(crate) fn invite_code_status(
    revoked_at: Option<i32>,
    expires_at: Option<i32>,
    max_uses: Option<i32>,
    use_count: i32,
    now: i32,
) -> &'static str {
    if revoked_at.is_some() {
        return "revoked";
    }
    if expires_at.is_some_and(|exp| exp <= now) {
        return "expired";
    }
    if max_uses.is_some_and(|max| use_count >= max) {
        return "used";
    }
    "active"
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InviteReject {
    pub(crate) code: &'static str,
    pub(crate) reason: &'static str,
    pub(crate) message: String,
    pub(crate) status: u16,
}

impl InviteReject {
    pub(crate) fn invalid(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            code: "invalid_invite_code",
            reason,
            message: message.into(),
            status: 400,
        }
    }

    pub(crate) fn forbidden(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            code: "invite_code_restricted",
            reason,
            message: message.into(),
            status: 403,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct InviteCodeRow {
    pub(crate) id: String,
    pub(crate) code_hash: String,
    pub(crate) code_display: String,
    pub(crate) note: Option<String>,
    pub(crate) intended_location: Option<String>,
    pub(crate) allowed_countries_json: String,
    #[serde(default)]
    pub(crate) features_json: String,
    pub(crate) client_id: Option<String>,
    pub(crate) max_uses: Option<i32>,
    pub(crate) use_count: i32,
    pub(crate) expires_at: Option<i32>,
    pub(crate) revoked_at: Option<i32>,
    pub(crate) created_by: Option<String>,
    pub(crate) created_at: i32,
    pub(crate) updated_at: i32,
    pub(crate) last_used_at: Option<i32>,
    pub(crate) last_country: Option<String>,
    pub(crate) last_region: Option<String>,
    pub(crate) last_city: Option<String>,
    pub(crate) last_timezone: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct InviteRedemptionRow {
    pub(crate) id: String,
    pub(crate) invite_code_id: String,
    pub(crate) user_id: Option<String>,
    pub(crate) email: Option<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) auth_method: String,
    pub(crate) country: Option<String>,
    pub(crate) region: Option<String>,
    pub(crate) region_code: Option<String>,
    pub(crate) city: Option<String>,
    pub(crate) continent: Option<String>,
    pub(crate) timezone: Option<String>,
    pub(crate) postal_code: Option<String>,
    pub(crate) latitude: Option<f64>,
    pub(crate) longitude: Option<f64>,
    pub(crate) colo: Option<String>,
    pub(crate) asn: Option<i32>,
    pub(crate) as_org: Option<String>,
    pub(crate) ip_hash: Option<String>,
    pub(crate) user_agent: Option<String>,
    #[serde(default)]
    pub(crate) unlocked_features_json: String,
    pub(crate) redeemed_at: i32,
}

impl InviteRedemptionRow {
    pub(crate) fn unlocked_features(&self) -> Vec<String> {
        parse_feature_flags_json(&self.unlocked_features_json)
    }

    pub(crate) fn location_summary(&self) -> String {
        RequestLocation {
            country: self.country.clone(),
            region: self.region.clone(),
            region_code: self.region_code.clone(),
            city: self.city.clone(),
            continent: self.continent.clone(),
            timezone: self.timezone.clone(),
            postal_code: self.postal_code.clone(),
            latitude: self.latitude,
            longitude: self.longitude,
            colo: self.colo.clone(),
            asn: self.asn,
            as_org: self.as_org.clone(),
            ip_hash: self.ip_hash.clone(),
            user_agent: self.user_agent.clone(),
        }
        .summary()
    }
}

impl InviteCodeRow {
    pub(crate) fn allowed_countries(&self) -> Vec<String> {
        parse_allowed_countries_json(&self.allowed_countries_json)
    }

    pub(crate) fn features(&self) -> Vec<String> {
        parse_feature_flags_json(&self.features_json)
    }

    pub(crate) fn status(&self, now: i32) -> &'static str {
        invite_code_status(
            self.revoked_at,
            self.expires_at,
            self.max_uses,
            self.use_count,
            now,
        )
    }

    pub(crate) fn remaining_uses(&self) -> Option<i32> {
        self.max_uses.map(|max| (max - self.use_count).max(0))
    }

    pub(crate) fn last_location_summary(&self) -> Option<String> {
        let loc = RequestLocation {
            country: self.last_country.clone(),
            region: self.last_region.clone(),
            city: self.last_city.clone(),
            timezone: self.last_timezone.clone(),
            ..Default::default()
        };
        loc.has_geo().then(|| loc.summary())
    }
}

pub(crate) fn evaluate_invite_code(
    row: &InviteCodeRow,
    client_id: Option<&str>,
    location: &RequestLocation,
    now: i32,
) -> Result<(), InviteReject> {
    if row.revoked_at.is_some() {
        return Err(InviteReject::invalid(
            "revoked",
            "This invite code has been revoked.",
        ));
    }
    if row.expires_at.is_some_and(|exp| exp <= now) {
        return Err(InviteReject::invalid(
            "expired",
            "This invite code has expired.",
        ));
    }
    if row.max_uses.is_some_and(|max| row.use_count >= max) {
        return Err(InviteReject::invalid(
            "exhausted",
            "This invite code has already reached its redemption limit.",
        ));
    }
    if let (Some(required_client), Some(actual_client)) = (row.client_id.as_deref(), client_id) {
        if !required_client.is_empty() && required_client != actual_client {
            return Err(InviteReject::forbidden(
                "client_mismatch",
                "This invite code is not valid for this application.",
            ));
        }
    }
    let allowed = row.allowed_countries();
    if !location.matches_allowed_countries(&allowed) {
        return Err(InviteReject::forbidden(
            "location_restricted",
            "This invite code is not available in your location.",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InviteCodeResponse {
    pub(crate) id: String,
    pub(crate) code: String,
    pub(crate) status: String,
    pub(crate) note: Option<String>,
    pub(crate) intended_location: Option<String>,
    pub(crate) allowed_countries: Vec<String>,
    pub(crate) features: Vec<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) max_uses: Option<i32>,
    pub(crate) use_count: i32,
    pub(crate) remaining_uses: Option<i32>,
    pub(crate) expires_at: Option<i32>,
    pub(crate) revoked_at: Option<i32>,
    pub(crate) created_by: Option<String>,
    pub(crate) created_at: i32,
    pub(crate) updated_at: i32,
    pub(crate) last_used_at: Option<i32>,
    pub(crate) last_location: Option<String>,
    pub(crate) last_country: Option<String>,
    pub(crate) last_region: Option<String>,
    pub(crate) last_city: Option<String>,
    pub(crate) last_timezone: Option<String>,
    pub(crate) locations: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InviteRedemptionResponse {
    pub(crate) id: String,
    pub(crate) invite_code_id: String,
    pub(crate) user_id: Option<String>,
    pub(crate) email: Option<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) auth_method: String,
    pub(crate) location: String,
    pub(crate) country: Option<String>,
    pub(crate) region: Option<String>,
    pub(crate) region_code: Option<String>,
    pub(crate) city: Option<String>,
    pub(crate) continent: Option<String>,
    pub(crate) timezone: Option<String>,
    pub(crate) postal_code: Option<String>,
    pub(crate) latitude: Option<f64>,
    pub(crate) longitude: Option<f64>,
    pub(crate) colo: Option<String>,
    pub(crate) asn: Option<i32>,
    pub(crate) as_org: Option<String>,
    pub(crate) user_agent: Option<String>,
    pub(crate) unlocked_features: Vec<String>,
    pub(crate) redeemed_at: i32,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LocationCountResponse {
    pub(crate) label: String,
    pub(crate) country: Option<String>,
    pub(crate) city: Option<String>,
    pub(crate) count: i32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateInviteRequest {
    code: Option<String>,
    note: Option<String>,
    intended_location: Option<String>,
    #[serde(default)]
    allowed_countries: Vec<String>,
    #[serde(default)]
    features: Vec<String>,
    client_id: Option<String>,
    max_uses: Option<i32>,
    expires_in_days: Option<i32>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PatchInviteRequest {
    note: Option<String>,
    intended_location: Option<String>,
    allowed_countries: Option<Vec<String>>,
    features: Option<Vec<String>>,
    max_uses: Option<i32>,
    revoked: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ValidateInviteRequest {
    code: String,
    client_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RedeemInviteRequest {
    code: String,
}

fn invite_response(row: &InviteCodeRow, locations: Vec<String>, now: i32) -> InviteCodeResponse {
    InviteCodeResponse {
        id: row.id.clone(),
        code: row.code_display.clone(),
        status: row.status(now).to_owned(),
        note: row.note.clone(),
        intended_location: row.intended_location.clone(),
        allowed_countries: row.allowed_countries(),
        features: row.features(),
        client_id: row.client_id.clone(),
        max_uses: row.max_uses,
        use_count: row.use_count,
        remaining_uses: row.remaining_uses(),
        expires_at: row.expires_at,
        revoked_at: row.revoked_at,
        created_by: row.created_by.clone(),
        created_at: row.created_at,
        updated_at: row.updated_at,
        last_used_at: row.last_used_at,
        last_location: row.last_location_summary(),
        last_country: row.last_country.clone(),
        last_region: row.last_region.clone(),
        last_city: row.last_city.clone(),
        last_timezone: row.last_timezone.clone(),
        locations,
    }
}

fn redemption_response(row: InviteRedemptionRow) -> InviteRedemptionResponse {
    let location = row.location_summary();
    let unlocked_features = row.unlocked_features();
    InviteRedemptionResponse {
        id: row.id,
        invite_code_id: row.invite_code_id,
        user_id: row.user_id,
        email: row.email,
        client_id: row.client_id,
        auth_method: row.auth_method,
        location,
        country: row.country,
        region: row.region,
        region_code: row.region_code,
        city: row.city,
        continent: row.continent,
        timezone: row.timezone,
        postal_code: row.postal_code,
        latitude: row.latitude,
        longitude: row.longitude,
        colo: row.colo,
        asn: row.asn,
        as_org: row.as_org,
        user_agent: row.user_agent,
        unlocked_features,
        redeemed_at: row.redeemed_at,
    }
}

fn aggregate_location_counts(redemptions: &[InviteRedemptionRow]) -> Vec<LocationCountResponse> {
    let mut map: BTreeMap<String, (Option<String>, Option<String>, i32)> = BTreeMap::new();
    for r in redemptions {
        let label = r.location_summary();
        let entry = map
            .entry(label)
            .or_insert_with(|| (r.country.clone(), r.city.clone(), 0));
        entry.2 += 1;
    }
    let mut out = map
        .into_iter()
        .map(|(label, (country, city, count))| LocationCountResponse {
            label,
            country,
            city,
            count,
        })
        .collect::<Vec<_>>();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.label.cmp(&b.label)));
    out
}

#[cfg(target_arch = "wasm32")]
fn d1_optional_real(value: Option<f64>) -> worker::d1::D1Type<'static> {
    match value {
        Some(v) if v.is_finite() => worker::d1::D1Type::Real(v),
        _ => worker::d1::D1Type::Null,
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn extract_request_location(request: &Request) -> RequestLocation {
    let cf = request.cf();
    let header_country = request_header(request, "CF-IPCountry")
        .ok()
        .flatten()
        .map(|v| v.trim().to_ascii_uppercase())
        .filter(|v| v.len() == 2 && v != "XX");
    let cf_country = cf
        .and_then(|c| c.country())
        .map(|v| v.trim().to_ascii_uppercase())
        .filter(|v| v.len() == 2 && v != "XX");
    let coords = cf.and_then(|c| c.coordinates());
    let ip_hash = request_header(request, "CF-Connecting-IP")
        .ok()
        .flatten()
        .map(|ip| ip.trim().to_owned())
        .filter(|ip| !ip.is_empty())
        .map(|ip| hash_secret(&ip));
    let user_agent = request_header(request, "User-Agent")
        .ok()
        .flatten()
        .and_then(|ua| clean_opt_str(Some(ua), 256));

    RequestLocation {
        country: cf_country.or(header_country),
        region: clean_opt_str(cf.and_then(|c| c.region()), 96),
        region_code: clean_opt_str(cf.and_then(|c| c.region_code()), 16),
        city: clean_opt_str(cf.and_then(|c| c.city()), 96),
        continent: clean_opt_str(cf.and_then(|c| c.continent()), 16),
        timezone: clean_opt_str(cf.map(|c| c.timezone_name()), 96),
        postal_code: clean_opt_str(cf.and_then(|c| c.postal_code()), 32),
        latitude: coords.and_then(|(lat, _)| round_coord(lat)),
        longitude: coords.and_then(|(_, lon)| round_coord(lon)),
        colo: clean_opt_str(cf.map(|c| c.colo()), 16),
        asn: cf.and_then(|c| c.asn()).and_then(|n| i32::try_from(n).ok()),
        as_org: clean_opt_str(cf.and_then(|c| c.as_organization()), 128),
        ip_hash,
        user_agent,
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn invite_code_policy(env: &Env) -> InviteCodePolicy {
    let enabled = binding_value_from_env(env, "INVITE_CODES_ENABLED");
    let required = binding_value_from_env(env, "INVITE_CODE_REQUIRED");
    let show = binding_value_from_env(env, "INVITE_CODE_SHOW_FIELD");
    invite_code_policy_from_values(enabled.as_deref(), required.as_deref(), show.as_deref())
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn invite_codes_enabled(env: &Env) -> bool {
    invite_code_policy(env).enabled
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn invite_code_required(env: &Env) -> bool {
    invite_code_policy(env).required
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn should_show_invite_code_field(
    env: &Env,
    _db: &worker::d1::D1Database,
    _now: i32,
) -> worker::Result<bool> {
    Ok(invite_code_policy(env).show_field)
}

pub(crate) fn merge_redeemed_user_features<'a>(
    rows: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let mut has_any_redemption = false;
    let mut raw_list = Vec::new();
    for raw in rows {
        has_any_redemption = true;
        raw_list.push(raw);
    }
    if !has_any_redemption {
        return Vec::new();
    }
    let mut features = merge_feature_flags(raw_list);
    if !features.iter().any(|f| f == "invited") {
        features.insert(0, "invited".to_owned());
    }
    features
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn list_user_unlocked_features(
    db: &worker::d1::D1Database,
    user_id: &str,
) -> worker::Result<Vec<String>> {
    #[derive(Deserialize)]
    struct FeatureRow {
        #[serde(default)]
        unlocked_features_json: String,
    }
    let args = [worker::d1::D1Type::Text(user_id)];
    let result = db
        .prepare(
            "SELECT unlocked_features_json
             FROM zeroth_invite_code_redemptions
             WHERE user_id = ?",
        )
        .bind_refs(&args)?
        .all()
        .await;
    let Ok(res) = result else {
        return Ok(Vec::new());
    };
    let rows = res.results::<FeatureRow>().unwrap_or_default();
    Ok(merge_redeemed_user_features(
        rows.iter().map(|r| r.unlocked_features_json.as_str()),
    ))
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn get_invite_code_by_hash(
    db: &worker::d1::D1Database,
    code_hash: &str,
) -> worker::Result<Option<InviteCodeRow>> {
    let args = [worker::d1::D1Type::Text(code_hash)];
    db.prepare(
        "SELECT id, code_hash, code_display, note, intended_location, allowed_countries_json,
                features_json, client_id, max_uses, use_count, expires_at, revoked_at, created_by,
                created_at, updated_at, last_used_at, last_country, last_region, last_city,
                last_timezone
         FROM zeroth_invite_codes
         WHERE code_hash = ?
         LIMIT 1",
    )
    .bind_refs(&args)?
    .first::<InviteCodeRow>(None)
    .await
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn get_invite_code_by_id(
    db: &worker::d1::D1Database,
    id: &str,
) -> worker::Result<Option<InviteCodeRow>> {
    let args = [worker::d1::D1Type::Text(id)];
    db.prepare(
        "SELECT id, code_hash, code_display, note, intended_location, allowed_countries_json,
                features_json, client_id, max_uses, use_count, expires_at, revoked_at, created_by,
                created_at, updated_at, last_used_at, last_country, last_region, last_city,
                last_timezone
         FROM zeroth_invite_codes
         WHERE id = ?
         LIMIT 1",
    )
    .bind_refs(&args)?
    .first::<InviteCodeRow>(None)
    .await
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn validate_invite_code(
    db: &worker::d1::D1Database,
    raw_code: &str,
    client_id: Option<&str>,
    location: &RequestLocation,
    now: i32,
) -> worker::Result<Result<InviteCodeRow, InviteReject>> {
    let (normalized, _) = match normalize_invite_code(raw_code) {
        Ok(value) => value,
        Err(msg) => return Ok(Err(InviteReject::invalid("malformed", msg))),
    };
    let hash = hash_invite_code(&normalized);
    let Some(row) = get_invite_code_by_hash(db, &hash).await? else {
        return Ok(Err(InviteReject::invalid(
            "not_found",
            "Invite code was not recognized.",
        )));
    };
    if let Err(reject) = evaluate_invite_code(&row, client_id, location, now) {
        return Ok(Err(reject));
    }
    Ok(Ok(row))
}

#[cfg(target_arch = "wasm32")]
async fn user_already_redeemed_invite(
    db: &worker::d1::D1Database,
    invite_code_id: &str,
    user_id: &str,
) -> worker::Result<bool> {
    #[derive(Deserialize)]
    struct ExistsRow {
        found: i32,
    }
    let args = [
        worker::d1::D1Type::Text(invite_code_id),
        worker::d1::D1Type::Text(user_id),
    ];
    let row = db
        .prepare(
            "SELECT 1 AS found
             FROM zeroth_invite_code_redemptions
             WHERE invite_code_id = ? AND user_id = ?
             LIMIT 1",
        )
        .bind_refs(&args)?
        .first::<ExistsRow>(None)
        .await?;
    Ok(row.is_some())
}

#[cfg(target_arch = "wasm32")]
pub(crate) struct InviteRedemptionResult {
    pub(crate) invite: InviteCodeRow,
    pub(crate) location: RequestLocation,
    pub(crate) already_redeemed: bool,
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn redeem_invite_code_by_id(
    db: &worker::d1::D1Database,
    request: &Request,
    invite_code_id: &str,
    user_id: &str,
    email: Option<&str>,
    client_id: Option<&str>,
    auth_method: &str,
    fallback_location: Option<&RequestLocation>,
    now: i32,
) -> worker::Result<Result<InviteRedemptionResult, InviteReject>> {
    let live_loc = extract_request_location(request);
    let location = match fallback_location {
        Some(fb) => live_loc.merge_fallback(fb),
        None => live_loc,
    };
    let Some(invite) = get_invite_code_by_id(db, invite_code_id).await? else {
        return Ok(Err(InviteReject::invalid(
            "not_found",
            "Invite code was not recognized.",
        )));
    };

    if user_already_redeemed_invite(db, &invite.id, user_id).await? {
        return Ok(Ok(InviteRedemptionResult {
            invite,
            location,
            already_redeemed: true,
        }));
    }

    if let Err(reject) = evaluate_invite_code(&invite, client_id, &location, now) {
        let _ = record_audit_event(
            db,
            request,
            "invite_code.rejected",
            Some(user_id),
            client_id,
            Some(LOCAL_AUTH_PROVIDER_ID),
            serde_json::json!({
                "inviteCodeId": invite.id,
                "codeDisplay": invite.code_display,
                "reason": reject.reason,
                "authMethod": auth_method,
                "location": location.to_audit_json(),
            }),
            now,
        )
        .await;
        return Ok(Err(reject));
    }

    let claim_args = [
        worker::d1::D1Type::Integer(now),
        worker::d1::D1Type::Integer(now),
        d1_optional_text(location.country.as_deref()),
        d1_optional_text(location.region.as_deref()),
        d1_optional_text(location.city.as_deref()),
        d1_optional_text(location.timezone.as_deref()),
        worker::d1::D1Type::Text(&invite.id),
        worker::d1::D1Type::Integer(now),
    ];
    let claim_res = db
        .prepare(
            "UPDATE zeroth_invite_codes
             SET use_count = use_count + 1,
                 updated_at = ?,
                 last_used_at = ?,
                 last_country = COALESCE(?, last_country),
                 last_region = COALESCE(?, last_region),
                 last_city = COALESCE(?, last_city),
                 last_timezone = COALESCE(?, last_timezone)
             WHERE id = ?
               AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > ?)
               AND (max_uses IS NULL OR use_count < max_uses)",
        )
        .bind_refs(&claim_args)?
        .run()
        .await?;
    if !d1_result_changed_one(claim_res)? {
        return Ok(Err(InviteReject::invalid(
            "exhausted",
            "This invite code is no longer available.",
        )));
    }

    let redemption_id = format!("invr_{}", random_token()?);
    let unlocked_features = invite.features();
    let unlocked_features_json =
        serde_json::to_string(&unlocked_features).unwrap_or_else(|_| "[]".to_owned());
    let insert_args = [
        worker::d1::D1Type::Text(&redemption_id),
        worker::d1::D1Type::Text(&invite.id),
        worker::d1::D1Type::Text(user_id),
        d1_optional_text(email),
        d1_optional_text(client_id),
        worker::d1::D1Type::Text(auth_method),
        d1_optional_text(location.country.as_deref()),
        d1_optional_text(location.region.as_deref()),
        d1_optional_text(location.region_code.as_deref()),
        d1_optional_text(location.city.as_deref()),
        d1_optional_text(location.continent.as_deref()),
        d1_optional_text(location.timezone.as_deref()),
        d1_optional_text(location.postal_code.as_deref()),
        d1_optional_real(location.latitude),
        d1_optional_real(location.longitude),
        d1_optional_text(location.colo.as_deref()),
        d1_optional_integer(location.asn),
        d1_optional_text(location.as_org.as_deref()),
        d1_optional_text(location.ip_hash.as_deref()),
        d1_optional_text(location.user_agent.as_deref()),
        worker::d1::D1Type::Text(&unlocked_features_json),
        worker::d1::D1Type::Integer(now),
    ];
    db.prepare(
        "INSERT OR IGNORE INTO zeroth_invite_code_redemptions (
             id, invite_code_id, user_id, email, client_id, auth_method,
             country, region, region_code, city, continent, timezone, postal_code,
             latitude, longitude, colo, asn, as_org, ip_hash, user_agent,
             unlocked_features_json, redeemed_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind_refs(&insert_args)?
    .run()
    .await?;

    record_audit_event(
        db,
        request,
        "invite_code.redeem",
        Some(user_id),
        client_id,
        Some(LOCAL_AUTH_PROVIDER_ID),
        serde_json::json!({
            "redemptionId": redemption_id,
            "inviteCodeId": invite.id,
            "codeDisplay": invite.code_display,
            "note": invite.note,
            "intendedLocation": invite.intended_location,
            "features": unlocked_features,
            "authMethod": auth_method,
            "location": location.to_audit_json(),
        }),
        now,
    )
    .await?;

    let updated = get_invite_code_by_id(db, &invite.id)
        .await?
        .unwrap_or(invite);
    Ok(Ok(InviteRedemptionResult {
        invite: updated,
        location,
        already_redeemed: false,
    }))
}

#[cfg(target_arch = "wasm32")]
async fn list_all_invites(db: &worker::d1::D1Database) -> worker::Result<Vec<InviteCodeRow>> {
    let result = db
        .prepare(
            "SELECT id, code_hash, code_display, note, intended_location, allowed_countries_json,
                    features_json, client_id, max_uses, use_count, expires_at, revoked_at, created_by,
                    created_at, updated_at, last_used_at, last_country, last_region, last_city,
                    last_timezone
             FROM zeroth_invite_codes
             ORDER BY created_at DESC
             LIMIT 250",
        )
        .all()
        .await;
    match result {
        Ok(res) => res.results::<InviteCodeRow>(),
        Err(_) => Ok(Vec::new()),
    }
}

#[cfg(target_arch = "wasm32")]
async fn list_recent_redemptions(
    db: &worker::d1::D1Database,
    invite_code_id: Option<&str>,
    limit: i32,
) -> worker::Result<Vec<InviteRedemptionRow>> {
    let result = if let Some(id) = invite_code_id {
        let args = [
            worker::d1::D1Type::Text(id),
            worker::d1::D1Type::Integer(limit),
        ];
        db.prepare(
            "SELECT id, invite_code_id, user_id, email, client_id, auth_method,
                    country, region, region_code, city, continent, timezone, postal_code,
                    latitude, longitude, colo, asn, as_org, ip_hash, user_agent,
                    unlocked_features_json, redeemed_at
             FROM zeroth_invite_code_redemptions
             WHERE invite_code_id = ?
             ORDER BY redeemed_at DESC
             LIMIT ?",
        )
        .bind_refs(&args)?
        .all()
        .await
    } else {
        let args = [worker::d1::D1Type::Integer(limit)];
        db.prepare(
            "SELECT id, invite_code_id, user_id, email, client_id, auth_method,
                    country, region, region_code, city, continent, timezone, postal_code,
                    latitude, longitude, colo, asn, as_org, ip_hash, user_agent,
                    unlocked_features_json, redeemed_at
             FROM zeroth_invite_code_redemptions
             ORDER BY redeemed_at DESC
             LIMIT ?",
        )
        .bind_refs(&args)?
        .all()
        .await
    };
    match result {
        Ok(res) => res.results::<InviteRedemptionRow>(),
        Err(_) => Ok(Vec::new()),
    }
}

#[cfg(target_arch = "wasm32")]
fn locations_by_invite_map(
    redemptions: &[InviteRedemptionRow],
) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for r in redemptions {
        let summary = r.location_summary();
        let list = map.entry(r.invite_code_id.clone()).or_default();
        if !list.iter().any(|existing| existing == &summary) {
            list.push(summary);
        }
    }
    map
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn list_ui(
    db: &worker::d1::D1Database,
    now: i32,
) -> worker::Result<(
    Vec<zeroth_ui::InviteCodeAdminUi>,
    Vec<zeroth_ui::InviteLocationStatUi>,
)> {
    let rows = list_all_invites(db).await?;
    let redemptions = list_recent_redemptions(db, None, 500).await?;
    let loc_map = locations_by_invite_map(&redemptions);
    let stats = aggregate_location_counts(&redemptions)
        .into_iter()
        .take(12)
        .map(|s| zeroth_ui::InviteLocationStatUi {
            label: s.label,
            country: s.country,
            city: s.city,
            count: s.count,
        })
        .collect();
    let ui_rows = rows
        .into_iter()
        .map(|row| {
            let status = row.status(now).to_owned();
            let allowed_countries = row.allowed_countries();
            let features = row.features();
            let last_location = row.last_location_summary();
            let locations = loc_map.get(&row.id).cloned().unwrap_or_default();
            zeroth_ui::InviteCodeAdminUi {
                id: row.id,
                code: row.code_display,
                status,
                note: row.note,
                intended_location: row.intended_location,
                allowed_countries,
                features,
                client_id: row.client_id,
                max_uses: row.max_uses,
                use_count: row.use_count,
                expires_at: row.expires_at.map(|ts| ts.to_string()),
                created_at: row.created_at.to_string(),
                last_used_at: row.last_used_at.map(|ts| ts.to_string()),
                last_location,
                locations,
            }
        })
        .collect();
    Ok((ui_rows, stats))
}

#[cfg(target_arch = "wasm32")]
async fn parse_json_body<T: for<'de> Deserialize<'de>>(
    request: &mut Request,
) -> Result<T, ClientManagementError> {
    let content_type = request_header(request, "Content-Type").map_err(|error| {
        ClientManagementError::invalid_request(format!(
            "could not read Content-Type header: {error}"
        ))
    })?;
    if !content_type_is_json(content_type.as_deref()) {
        return Err(ClientManagementError::invalid_request(
            "Content-Type must be application/json",
        ));
    }
    let body = read_bounded_request_bytes(request, INVITE_BODY_LIMIT).await?;
    serde_json::from_slice::<T>(&body).map_err(|error| {
        ClientManagementError::invalid_request(format!("invalid JSON body: {error}"))
    })
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn manage(mut request: Request, env: Env) -> worker::Result<Response> {
    let request_url = request.url()?;
    let db = env.d1(D1_BINDING)?;
    let config = server_config(&env, &request_url);
    let now = unix_timestamp_seconds();

    let is_write = matches!(
        request.method(),
        Method::Post | Method::Patch | Method::Delete
    );
    let admin_authorization = if is_write {
        match maybe_authorize_admin_write_request(
            &mut request,
            &env,
            &db,
            &config,
            now,
            CSRF_ROUTE_FAMILY_ADMIN,
            false,
            "invite_code_admin_mutation",
        )
        .await
        {
            Ok(Some(auth)) => auth,
            Ok(None) => {
                return client_management_error_json(&ClientManagementError::unauthorized(
                    "admin bearer token or allowed Zeroth session is required",
                ));
            }
            Err(error) => return client_management_error_json(&error),
        }
    } else {
        match authorize_admin_request(&request, &env, &db, &config, now).await {
            Ok(auth) => auth,
            Err(error) => return client_management_error_json(&error),
        }
    };

    match request.method() {
        Method::Get => {
            if let Some(id) = query_param(&request_url, "id") {
                let id = id.trim();
                if id.is_empty() || id.len() > 128 {
                    return client_management_error_json(&ClientManagementError::invalid_request(
                        "invalid invite code id",
                    ));
                }
                let Some(row) = get_invite_code_by_id(&db, id).await? else {
                    return client_management_error_json(&ClientManagementError::not_found(
                        "invite code was not found",
                    ));
                };
                let redemptions = list_recent_redemptions(&db, Some(&row.id), 250).await?;
                let location_summary = aggregate_location_counts(&redemptions);
                let locations = locations_by_invite_map(&redemptions)
                    .remove(&row.id)
                    .unwrap_or_default();
                let invite = invite_response(&row, locations, now);
                let redemption_items = redemptions
                    .into_iter()
                    .map(redemption_response)
                    .collect::<Vec<_>>();
                return json(&serde_json::json!({
                    "invite": invite,
                    "redemptions": redemption_items,
                    "locationSummary": location_summary,
                }));
            }

            let status_filter = query_param(&request_url, "status")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty() && s != "all");
            let country_filter = query_param(&request_url, "country")
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty());
            let search_filter = query_param(&request_url, "q")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());

            let rows = list_all_invites(&db).await?;
            let redemptions = list_recent_redemptions(&db, None, 500).await?;
            let loc_map = locations_by_invite_map(&redemptions);
            let location_summary = aggregate_location_counts(&redemptions);

            let mut invites = Vec::new();
            for row in rows {
                let status = row.status(now);
                if let Some(ref wanted) = status_filter {
                    if status != wanted.as_str() {
                        continue;
                    }
                }
                let locs = loc_map.get(&row.id).cloned().unwrap_or_default();
                if let Some(ref cc) = country_filter {
                    let matched = row
                        .last_country
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case(cc))
                        || redemptions.iter().any(|r| {
                            r.invite_code_id == row.id
                                && r.country
                                    .as_deref()
                                    .is_some_and(|c| c.eq_ignore_ascii_case(cc))
                        });
                    if !matched {
                        continue;
                    }
                }
                if let Some(ref q) = search_filter {
                    let hay = format!(
                        "{} {} {} {}",
                        row.code_display,
                        row.note.as_deref().unwrap_or(""),
                        row.intended_location.as_deref().unwrap_or(""),
                        locs.join(" ")
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(q.as_str()) {
                        continue;
                    }
                }
                invites.push(invite_response(&row, locs, now));
            }
            let policy = invite_code_policy(&env);
            json(&serde_json::json!({
                "invites": invites,
                "locationSummary": location_summary,
                "enabled": policy.enabled,
                "required": policy.required,
                "totalRedemptions": redemptions.len(),
            }))
        }
        Method::Post => {
            let body: CreateInviteRequest = match parse_json_body(&mut request).await {
                Ok(b) => b,
                Err(error) => return client_management_error_json(&error),
            };
            let raw_code = match body
                .code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(custom) => custom.to_owned(),
                None => generate_invite_code().map_err(worker_error)?,
            };
            let (normalized, code_display) = match normalize_invite_code(&raw_code) {
                Ok(pair) => pair,
                Err(msg) => {
                    return client_management_error_json(&ClientManagementError::invalid_request(
                        msg,
                    ));
                }
            };
            let code_hash = hash_invite_code(&normalized);
            if get_invite_code_by_hash(&db, &code_hash).await?.is_some() {
                return client_management_error_json(&ClientManagementError::conflict(
                    "An invite code with that value already exists.",
                ));
            }
            let allowed_countries = match normalize_allowed_countries(&body.allowed_countries) {
                Ok(v) => v,
                Err(msg) => {
                    return client_management_error_json(&ClientManagementError::invalid_request(
                        msg,
                    ));
                }
            };
            let features = match normalize_feature_flags(&body.features) {
                Ok(v) => v,
                Err(msg) => {
                    return client_management_error_json(&ClientManagementError::invalid_request(
                        msg,
                    ));
                }
            };
            let max_uses = match body.max_uses {
                Some(n) if n < 0 => {
                    return client_management_error_json(&ClientManagementError::invalid_request(
                        "maxUses must be 0 (unlimited) or a positive integer.",
                    ));
                }
                Some(0) => None,
                Some(n) => Some(n),
                None => Some(1),
            };
            let expires_at = match body.expires_in_days {
                Some(d) if d <= 0 || d > 3650 => {
                    return client_management_error_json(&ClientManagementError::invalid_request(
                        "expiresInDays must be between 1 and 3650.",
                    ));
                }
                Some(d) => Some(now.saturating_add(d.saturating_mul(86_400))),
                None => None,
            };
            let client_id = clean_opt_str(body.client_id, 128);
            if let Some(ref cid) = client_id {
                if get_registered_client(&db, cid).await?.is_none() {
                    return client_management_error_json(&ClientManagementError::invalid_request(
                        format!("unknown clientId: {cid}"),
                    ));
                }
            }
            let note = clean_opt_str(body.note, 200);
            let intended_location = clean_opt_str(body.intended_location, 120);
            let allowed_json =
                serde_json::to_string(&allowed_countries).unwrap_or_else(|_| "[]".to_owned());
            let features_json =
                serde_json::to_string(&features).unwrap_or_else(|_| "[]".to_owned());
            let id = format!("inv_{}", random_token()?);
            let created_by = admin_authorization_granted_by(&admin_authorization);

            let args = [
                worker::d1::D1Type::Text(&id),
                worker::d1::D1Type::Text(&code_hash),
                worker::d1::D1Type::Text(&code_display),
                d1_optional_text(note.as_deref()),
                d1_optional_text(intended_location.as_deref()),
                worker::d1::D1Type::Text(&allowed_json),
                worker::d1::D1Type::Text(&features_json),
                d1_optional_text(client_id.as_deref()),
                d1_optional_integer(max_uses),
                d1_optional_integer(expires_at),
                worker::d1::D1Type::Text(&created_by),
                worker::d1::D1Type::Integer(now),
                worker::d1::D1Type::Integer(now),
            ];
            db.prepare(
                "INSERT INTO zeroth_invite_codes (
                     id, code_hash, code_display, note, intended_location, allowed_countries_json,
                     features_json, client_id, max_uses, use_count, expires_at, created_by,
                     created_at, updated_at
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)",
            )
            .bind_refs(&args)?
            .run()
            .await?;

            record_audit_event(
                &db,
                &request,
                "invite_code.create",
                match &admin_authorization {
                    AdminAuthorization::Session { user_id } => Some(user_id.as_str()),
                    AdminAuthorization::BootstrapToken => None,
                },
                client_id.as_deref(),
                None,
                serde_json::json!({
                    "inviteCodeId": id,
                    "codeDisplay": code_display,
                    "note": note,
                    "intendedLocation": intended_location,
                    "allowedCountries": allowed_countries,
                    "features": features,
                    "maxUses": max_uses,
                    "expiresAt": expires_at,
                }),
                now,
            )
            .await?;

            let row = get_invite_code_by_id(&db, &id)
                .await?
                .ok_or_else(|| worker_error("created invite code not found".to_owned()))?;
            json_status(
                &serde_json::json!({ "invite": invite_response(&row, Vec::new(), now) }),
                201,
            )
        }
        Method::Patch => {
            let Some(id) = query_param(&request_url, "id").filter(|s| !s.trim().is_empty()) else {
                return client_management_error_json(&ClientManagementError::invalid_request(
                    "missing id",
                ));
            };
            let Some(existing) = get_invite_code_by_id(&db, id.trim()).await? else {
                return client_management_error_json(&ClientManagementError::not_found(
                    "invite code was not found",
                ));
            };
            let body: PatchInviteRequest = match parse_json_body(&mut request).await {
                Ok(b) => b,
                Err(error) => return client_management_error_json(&error),
            };
            let next_note = match body.note {
                Some(n) => clean_opt_str(Some(n), 200),
                None => existing.note.clone(),
            };
            let next_intended = match body.intended_location {
                Some(l) => clean_opt_str(Some(l), 120),
                None => existing.intended_location.clone(),
            };
            let next_allowed_json = match body.allowed_countries {
                Some(raw) => match normalize_allowed_countries(&raw) {
                    Ok(v) => serde_json::to_string(&v).unwrap_or_else(|_| "[]".to_owned()),
                    Err(msg) => {
                        return client_management_error_json(
                            &ClientManagementError::invalid_request(msg),
                        );
                    }
                },
                None => existing.allowed_countries_json.clone(),
            };
            let next_features_json = match body.features {
                Some(raw) => match normalize_feature_flags(&raw) {
                    Ok(v) => serde_json::to_string(&v).unwrap_or_else(|_| "[]".to_owned()),
                    Err(msg) => {
                        return client_management_error_json(
                            &ClientManagementError::invalid_request(msg),
                        );
                    }
                },
                None => existing.features_json.clone(),
            };
            let next_max_uses = match body.max_uses {
                Some(n) if n < 0 => {
                    return client_management_error_json(&ClientManagementError::invalid_request(
                        "maxUses must be 0 (unlimited) or a positive integer.",
                    ));
                }
                Some(0) => None,
                Some(n) => Some(n),
                None => existing.max_uses,
            };
            let next_revoked_at = match body.revoked {
                Some(true) => Some(existing.revoked_at.unwrap_or(now)),
                Some(false) => None,
                None => existing.revoked_at,
            };
            let args = [
                d1_optional_text(next_note.as_deref()),
                d1_optional_text(next_intended.as_deref()),
                worker::d1::D1Type::Text(&next_allowed_json),
                worker::d1::D1Type::Text(&next_features_json),
                d1_optional_integer(next_max_uses),
                d1_optional_integer(next_revoked_at),
                worker::d1::D1Type::Integer(now),
                worker::d1::D1Type::Text(&existing.id),
            ];
            db.prepare(
                "UPDATE zeroth_invite_codes
                 SET note = ?, intended_location = ?, allowed_countries_json = ?,
                     features_json = ?, max_uses = ?, revoked_at = ?, updated_at = ?
                 WHERE id = ?",
            )
            .bind_refs(&args)?
            .run()
            .await?;

            if body.revoked == Some(true) && existing.revoked_at.is_none() {
                record_audit_event(
                    &db,
                    &request,
                    "invite_code.revoke",
                    match &admin_authorization {
                        AdminAuthorization::Session { user_id } => Some(user_id.as_str()),
                        AdminAuthorization::BootstrapToken => None,
                    },
                    existing.client_id.as_deref(),
                    None,
                    serde_json::json!({
                        "inviteCodeId": existing.id,
                        "codeDisplay": existing.code_display,
                    }),
                    now,
                )
                .await?;
            }

            let updated = get_invite_code_by_id(&db, &existing.id)
                .await?
                .ok_or_else(|| worker_error("updated invite code not found".to_owned()))?;
            let redemptions = list_recent_redemptions(&db, Some(&updated.id), 250).await?;
            let locs = locations_by_invite_map(&redemptions)
                .remove(&updated.id)
                .unwrap_or_default();
            json(&serde_json::json!({ "invite": invite_response(&updated, locs, now) }))
        }
        Method::Delete => {
            let Some(id) = query_param(&request_url, "id").filter(|s| !s.trim().is_empty()) else {
                return client_management_error_json(&ClientManagementError::invalid_request(
                    "missing id",
                ));
            };
            let Some(existing) = get_invite_code_by_id(&db, id.trim()).await? else {
                return client_management_error_json(&ClientManagementError::not_found(
                    "invite code was not found",
                ));
            };
            let args = [
                worker::d1::D1Type::Integer(now),
                worker::d1::D1Type::Integer(now),
                worker::d1::D1Type::Text(&existing.id),
            ];
            db.prepare(
                "UPDATE zeroth_invite_codes
                 SET revoked_at = COALESCE(revoked_at, ?), updated_at = ?
                 WHERE id = ?",
            )
            .bind_refs(&args)?
            .run()
            .await?;

            record_audit_event(
                &db,
                &request,
                "invite_code.revoke",
                match &admin_authorization {
                    AdminAuthorization::Session { user_id } => Some(user_id.as_str()),
                    AdminAuthorization::BootstrapToken => None,
                },
                existing.client_id.as_deref(),
                None,
                serde_json::json!({
                    "inviteCodeId": existing.id,
                    "codeDisplay": existing.code_display,
                }),
                now,
            )
            .await?;

            let updated = get_invite_code_by_id(&db, &existing.id)
                .await?
                .ok_or_else(|| worker_error("revoked invite code not found".to_owned()))?;
            json(&serde_json::json!({ "invite": invite_response(&updated, Vec::new(), now) }))
        }
        _ => json_status(&serde_json::json!({ "error": "method_not_allowed" }), 405),
    }
}

/// Public rate-limited code check (does not consume the code).
#[cfg(target_arch = "wasm32")]
pub(crate) async fn validate_endpoint(mut request: Request, env: Env) -> worker::Result<Response> {
    let request_url = request.url()?;
    let config = server_config(&env, &request_url);
    let origin = request_origin_for_config(&request, &config)?;
    let db = env.d1(D1_BINDING)?;
    if let Err(error) = validate_any_client_cors_origin(&db, origin.as_deref()).await? {
        return oauth_error_json("invalid_request", error, 403);
    }
    let now = unix_timestamp_seconds();
    let rate_limit_key = rate_limit_key_from_env(&env).map_err(worker_error)?;
    let ip = rate_limit_request_ip(&request)?.unwrap_or_else(|| "missing".to_owned());
    let subjects = [rate_limit_subject(
        RateLimitPolicy {
            scope: RATE_LIMIT_SCOPE_INVITE_VALIDATE_IP,
            window_seconds: 15 * 60,
            max_attempts: 30,
        },
        ip.as_str(),
    )];
    if let Some(blocked) = rate_limit_check_subjects(&db, &rate_limit_key, now, &subjects).await? {
        return with_cors_actual_headers(
            rate_limit_error_json(blocked.retry_after_seconds)?,
            origin.as_deref(),
        );
    }
    if let Some(blocked) =
        rate_limit_increment_subjects(&db, &rate_limit_key, now, &subjects).await?
    {
        return with_cors_actual_headers(
            rate_limit_error_json(blocked.retry_after_seconds)?,
            origin.as_deref(),
        );
    }

    let body: ValidateInviteRequest = match parse_json_body(&mut request).await {
        Ok(b) => b,
        Err(error) => {
            return with_cors_actual_headers(
                oauth_error_json("invalid_request", error.description, 400)?,
                origin.as_deref(),
            );
        }
    };
    let location = extract_request_location(&request);
    match validate_invite_code(
        &db,
        &body.code,
        body.client_id.as_deref(),
        &location,
        now,
    )
    .await?
    {
        Ok(row) => {
            let response = json(&serde_json::json!({
                "valid": true,
                "code": row.code_display,
                "remainingUses": row.remaining_uses(),
                "features": row.features(),
                "location": location.to_public_json(),
            }))?;
            with_cors_actual_headers(response, origin.as_deref())
        }
        Err(reject) => {
            let response = json_status(
                &serde_json::json!({
                    "valid": false,
                    "error": reject.code,
                    "reason": reject.reason,
                    "errorDescription": reject.message,
                    "location": location.to_public_json(),
                }),
                reject.status,
            )?;
            with_cors_actual_headers(response, origin.as_deref())
        }
    }
}

/// Authenticated redemption endpoint for signed-in users entering an invite code directly.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn redeem_endpoint(mut request: Request, env: Env) -> worker::Result<Response> {
    let request_url = request.url()?;
    let config = server_config(&env, &request_url);
    let origin = request_origin_for_config(&request, &config)?;
    let db = env.d1(D1_BINDING)?;
    if let Err(error) = validate_any_client_cors_origin(&db, origin.as_deref()).await? {
        return oauth_error_json("invalid_request", error, 403);
    }
    let now = unix_timestamp_seconds();
    let current =
        match current_account_from_request(&request, &env, &db, &config, origin.as_deref(), now)
            .await?
        {
            Ok(current) => current,
            Err(error) => {
                return with_cors_actual_headers(
                    oauth_error_json(error.code, error.description, error.status)?,
                    origin.as_deref(),
                );
            }
        };
    if !current.access_token {
        let csrf_token = csrf_token_from_header(&request)?;
        if let Err(error) = validate_browser_session_mutation(
            &request,
            &env,
            &db,
            &config,
            current.client_id.as_deref(),
            current.session_id.as_deref().unwrap_or_default(),
            CSRF_ROUTE_FAMILY_ACCOUNT,
            csrf_token.as_deref(),
            now,
        )
        .await?
        {
            return with_cors_actual_headers(
                oauth_error_json("invalid_request", error, 403)?,
                origin.as_deref(),
            );
        }
    }

    let rate_limit_key = rate_limit_key_from_env(&env).map_err(worker_error)?;
    let ip = rate_limit_request_ip(&request)?.unwrap_or_else(|| "missing".to_owned());
    let subjects = [rate_limit_subject(
        RateLimitPolicy {
            scope: RATE_LIMIT_SCOPE_INVITE_REDEEM_IP,
            window_seconds: 15 * 60,
            max_attempts: 20,
        },
        ip.as_str(),
    )];
    if let Some(blocked) = rate_limit_check_subjects(&db, &rate_limit_key, now, &subjects).await? {
        return with_cors_actual_headers(
            rate_limit_error_json(blocked.retry_after_seconds)?,
            origin.as_deref(),
        );
    }
    if let Some(blocked) =
        rate_limit_increment_subjects(&db, &rate_limit_key, now, &subjects).await?
    {
        return with_cors_actual_headers(
            rate_limit_error_json(blocked.retry_after_seconds)?,
            origin.as_deref(),
        );
    }

    let body: RedeemInviteRequest = match parse_json_body(&mut request).await {
        Ok(b) => b,
        Err(error) => {
            return with_cors_actual_headers(
                oauth_error_json("invalid_request", error.description, 400)?,
                origin.as_deref(),
            );
        }
    };
    let location = extract_request_location(&request);
    let invite = match validate_invite_code(
        &db,
        &body.code,
        current.client_id.as_deref(),
        &location,
        now,
    )
    .await?
    {
        Ok(row) => row,
        Err(reject) => {
            let _ = record_audit_event(
                &db,
                &request,
                "invite_code.rejected",
                Some(&current.user.id),
                current.client_id.as_deref(),
                Some(LOCAL_AUTH_PROVIDER_ID),
                serde_json::json!({
                    "reason": reject.reason,
                    "authMethod": "account_redeem",
                    "location": location.to_audit_json(),
                }),
                now,
            )
            .await;
            return with_cors_actual_headers(
                oauth_error_json(reject.code, reject.message, reject.status)?,
                origin.as_deref(),
            );
        }
    };

    match redeem_invite_code_by_id(
        &db,
        &request,
        &invite.id,
        &current.user.id,
        current.user.primary_email.as_deref(),
        current.client_id.as_deref(),
        "account_redeem",
        None,
        now,
    )
    .await?
    {
        Ok(res) => {
            let unlocked_features = res.invite.features();
            let all_features = list_user_unlocked_features(&db, &current.user.id).await?;
            let response = json(&serde_json::json!({
                "ok": true,
                "code": res.invite.code_display,
                "alreadyRedeemed": res.already_redeemed,
                "unlockedFeatures": unlocked_features,
                "features": all_features,
                "location": res.location.to_public_json(),
            }))?;
            with_cors_actual_headers(response, origin.as_deref())
        }
        Err(reject) => with_cors_actual_headers(
            oauth_error_json(reject.code, reject.message, reject.status)?,
            origin.as_deref(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_invite_codes_are_short_unambiguous_codes_not_links() {
        for _ in 0..32 {
            let code = generate_invite_code().unwrap();
            assert_eq!(code.len(), 9);
            assert_eq!(code.as_bytes()[4], b'-');
            assert!(!code.contains("http"));
            assert!(!code.contains('/'));
            for ch in code.chars().filter(|c| *c != '-') {
                assert!(INVITE_CODE_ALPHABET.contains(&(ch as u8)));
                assert!(!matches!(ch, '0' | 'O' | '1' | 'I' | 'L'));
            }
            let (norm, display) = normalize_invite_code(&code).unwrap();
            assert_eq!(norm.len(), 8);
            assert_eq!(display, code);
        }
    }

    #[test]
    fn normalize_invite_code_accepts_flexible_formatting_and_rejects_links() {
        let (norm, disp) = normalize_invite_code("  k7m9 p4r2 ").unwrap();
        assert_eq!(norm, "K7M9P4R2");
        assert_eq!(disp, "K7M9-P4R2");

        let (norm2, disp2) = normalize_invite_code("k7m9p4r2").unwrap();
        assert_eq!(norm2, "K7M9P4R2");
        assert_eq!(disp2, "K7M9-P4R2");

        let (norm3, disp3) = normalize_invite_code("ldn-studio-01").unwrap();
        assert_eq!(norm3, "LDNSTUDIO01");
        assert_eq!(disp3, "LDN-STUDIO-01");

        assert!(normalize_invite_code("https://id.wavey.baby/invite/K7M9-P4R2").is_err());
        assert!(normalize_invite_code("/invite/K7M9-P4R2").is_err());
        assert!(normalize_invite_code("code=K7M9-P4R2").is_err());
        assert!(normalize_invite_code("AB").is_err());
    }

    #[test]
    fn allowed_countries_and_location_summaries_work_cleanly() {
        let allowed = normalize_allowed_countries(&["gb, us".to_owned(), "DE".to_owned()]).unwrap();
        assert_eq!(allowed, vec!["DE", "GB", "US"]);

        let london = RequestLocation {
            country: Some("GB".to_owned()),
            region: Some("England".to_owned()),
            city: Some("London".to_owned()),
            timezone: Some("Europe/London".to_owned()),
            latitude: Some(51.51),
            longitude: Some(-0.13),
            colo: Some("LHR".to_owned()),
            ..Default::default()
        };
        assert_eq!(london.summary(), "London, England, GB");
        assert!(london.matches_allowed_countries(&allowed));
        assert!(!london.matches_allowed_countries(&["JP".to_owned()]));
        assert!(london.matches_allowed_countries(&[]));

        let fallback = RequestLocation {
            country: Some("US".to_owned()),
            city: Some("New York".to_owned()),
            ..Default::default()
        };
        let empty = RequestLocation::default();
        assert_eq!(empty.merge_fallback(&fallback).summary(), "New York, US");
    }

    #[test]
    fn evaluate_invite_code_enforces_status_client_and_country() {
        let row = InviteCodeRow {
            id: "inv_1".to_owned(),
            code_hash: "h".to_owned(),
            code_display: "K7M9-P4R2".to_owned(),
            note: Some("UK launch".to_owned()),
            intended_location: Some("London, GB".to_owned()),
            allowed_countries_json: r#"["GB"]"#.to_owned(),
            features_json: r#"["early_access"]"#.to_owned(),
            client_id: Some("wavey-baby".to_owned()),
            max_uses: Some(2),
            use_count: 1,
            expires_at: Some(500),
            revoked_at: None,
            created_by: None,
            created_at: 100,
            updated_at: 100,
            last_used_at: None,
            last_country: None,
            last_region: None,
            last_city: None,
            last_timezone: None,
        };
        let uk = RequestLocation {
            country: Some("GB".to_owned()),
            city: Some("London".to_owned()),
            ..Default::default()
        };
        let fr = RequestLocation {
            country: Some("FR".to_owned()),
            city: Some("Paris".to_owned()),
            ..Default::default()
        };
        assert!(evaluate_invite_code(&row, Some("wavey-baby"), &uk, 200).is_ok());
        assert_eq!(
            evaluate_invite_code(&row, Some("wavey-baby"), &fr, 200)
                .unwrap_err()
                .reason,
            "location_restricted"
        );
        assert_eq!(
            evaluate_invite_code(&row, Some("other-app"), &uk, 200)
                .unwrap_err()
                .reason,
            "client_mismatch"
        );
        assert_eq!(
            evaluate_invite_code(&row, Some("wavey-baby"), &uk, 600)
                .unwrap_err()
                .reason,
            "expired"
        );

        let mut exhausted = row.clone();
        exhausted.use_count = 2;
        assert_eq!(
            evaluate_invite_code(&exhausted, Some("wavey-baby"), &uk, 200)
                .unwrap_err()
                .reason,
            "exhausted"
        );

        let mut revoked = row;
        revoked.revoked_at = Some(150);
        assert_eq!(
            evaluate_invite_code(&revoked, Some("wavey-baby"), &uk, 200)
                .unwrap_err()
                .reason,
            "revoked"
        );
    }

    #[test]
    fn feature_flag_policy_and_feature_unlocks_work_cleanly() {
        // Default: feature flag off
        assert_eq!(
            invite_code_policy_from_values(None, None, None),
            InviteCodePolicy {
                enabled: false,
                required: false,
                show_field: false,
            }
        );
        // Enabled as optional during signup (Wavey config)
        assert_eq!(
            invite_code_policy_from_values(Some("true"), Some("false"), None),
            InviteCodePolicy {
                enabled: true,
                required: false,
                show_field: true,
            }
        );
        // Required implies enabled + visible
        assert_eq!(
            invite_code_policy_from_values(Some("false"), Some("true"), Some("false")),
            InviteCodePolicy {
                enabled: true,
                required: true,
                show_field: true,
            }
        );
        // Feature keys normalize, deduplicate, sort, and reject unsafe characters
        let feats = normalize_feature_flags(&[
            "Pro_Mastering, early-access".to_owned(),
            "early-access studio:v2".to_owned(),
        ])
        .unwrap();
        assert_eq!(feats, vec!["early-access", "pro_mastering", "studio:v2"]);
        assert!(normalize_feature_flags(&["bad feature/url".to_owned()]).is_err());

        let merged = merge_feature_flags([r#"["pro_mastering","beta"]"#, r#"["beta","stems"]"#]);
        assert_eq!(merged, vec!["beta", "pro_mastering", "stems"]);

        // Users with zero redemptions have empty features; any redeemed invite grants "invited"
        assert!(merge_redeemed_user_features(std::iter::empty::<&str>()).is_empty());
        assert_eq!(merge_redeemed_user_features(["[]"]), vec!["invited"]);
        assert_eq!(
            merge_redeemed_user_features([r#"["pro"]"#]),
            vec!["invited", "pro"]
        );
        assert_eq!(
            merge_redeemed_user_features([r#"["invited","pro"]"#]),
            vec!["invited", "pro"]
        );
    }
}
