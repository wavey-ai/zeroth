use leptos::prelude::*;

use crate::ClientAdminUi;

/// Summary of an invite code rendered in the Zeroth admin surface.
/// Invite codes are strictly short codes, never URLs or links.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InviteCodeAdminUi {
    pub id: String,
    pub code: String,
    pub status: String,
    pub note: Option<String>,
    pub intended_location: Option<String>,
    pub allowed_countries: Vec<String>,
    pub features: Vec<String>,
    pub client_id: Option<String>,
    pub max_uses: Option<i32>,
    pub use_count: i32,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub last_location: Option<String>,
    pub locations: Vec<String>,
}

/// Aggregate count of redemptions observed in a tracked location.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InviteLocationStatUi {
    pub label: String,
    pub country: Option<String>,
    pub city: Option<String>,
    pub count: i32,
}

#[component]
pub(super) fn InvitesAdminPanel(
    invites: Vec<InviteCodeAdminUi>,
    location_stats: Vec<InviteLocationStatUi>,
    clients: Vec<ClientAdminUi>,
    invite_codes_enabled: bool,
    invite_code_required: bool,
) -> impl IntoView {
    let count = invites.len();
    let has_invites = count != 0;
    let policy_label = if invite_code_required {
        "Enabled · Required for new accounts"
    } else if invite_codes_enabled {
        "Enabled · Optional during signup"
    } else {
        "Flag off"
    };
    let policy_class = if invite_codes_enabled || invite_code_required {
        "zeroth-status zeroth-status-ok"
    } else {
        "zeroth-status zeroth-status-warn"
    };
    let client_options = clients
        .iter()
        .map(|client| {
            view! {
                <option value=client.client_id.clone()>{format!("{} ({})", client.name, client.client_id)}</option>
            }
        })
        .collect_view();

    let has_location_stats = !location_stats.is_empty();
    let location_chips = location_stats
        .into_iter()
        .map(|stat| {
            let text = format!("{} · {}", stat.label, stat.count);
            view! { <span class="zeroth-invite-loc-chip">{text}</span> }
        })
        .collect_view();

    let rows = invites
        .into_iter()
        .map(|invite| {
            let status_lower = invite.status.to_ascii_lowercase();
            let status_label = match status_lower.as_str() {
                "active" => "Active",
                "used" => "Used",
                "expired" => "Expired",
                "revoked" => "Revoked",
                _ => "Unknown",
            };
            let status_class = if status_lower == "active" {
                "zeroth-status zeroth-status-ok"
            } else {
                "zeroth-status zeroth-status-warn"
            };
            let uses_label = match invite.max_uses {
                Some(max) => format!("{} / {}", invite.use_count, max),
                None => format!("{} / Unlimited", invite.use_count),
            };
            let note_text = invite.note.unwrap_or_else(|| "No note".to_owned());
            let intended_text = invite
                .intended_location
                .map(|loc| format!("Target: {loc}"))
                .unwrap_or_default();
            let countries_text = if invite.allowed_countries.is_empty() {
                "Any country".to_owned()
            } else {
                format!("Allowed: {}", invite.allowed_countries.join(", "))
            };
            let locations_text = if !invite.locations.is_empty() {
                invite.locations.join(" · ")
            } else if let Some(last) = invite.last_location {
                last
            } else {
                "No redemptions yet".to_owned()
            };
            let client_badge = invite.client_id.unwrap_or_default();
            let feature_chips = invite
                .features
                .into_iter()
                .map(|feat| view! { <span class="zeroth-invite-feature-chip zeroth-code">{feat}</span> })
                .collect_view();
            let can_revoke = status_lower == "active";
            let code_attr = invite.code.clone();
            let code_for_copy = invite.code.clone();

            view! {
                <tr data-invite-id=invite.id.clone() data-invite-code=code_attr>
                    <td>
                        <div class="zeroth-invite-code-cell">
                            <span class="zeroth-invite-code-badge zeroth-code">{invite.code}</span>
                            <button class="zeroth-action" type="button" data-zeroth-copy-invite=code_for_copy>"Copy code"</button>
                        </div>
                        {(!client_badge.is_empty()).then(|| view! {
                            <div class="zeroth-row-meta zeroth-code">{format!("App: {client_badge}")}</div>
                        })}
                    </td>
                    <td>
                        <div class="zeroth-row-title">{note_text}</div>
                        {(!intended_text.is_empty()).then(|| view! {
                            <div class="zeroth-row-meta">{intended_text}</div>
                        })}
                        <div class="zeroth-row-meta zeroth-code">{countries_text}</div>
                        <div class="zeroth-invite-feature-chips">{feature_chips}</div>
                    </td>
                    <td><span class=status_class>{status_label}</span></td>
                    <td><div class="zeroth-code">{uses_label}</div></td>
                    <td>
                        <div>{locations_text}</div>
                        {invite.last_used_at.map(|ts| view! {
                            <div class="zeroth-row-meta" data-zeroth-time=ts.clone()>{format!("Last used {ts}")}</div>
                        })}
                    </td>
                    <td class="zeroth-row-actions">
                        <button class="zeroth-action" type="button" data-zeroth-inspect-invite="true">"Locations"</button>
                        {can_revoke.then(|| view! {
                            <button class="zeroth-action zeroth-danger" type="button" data-zeroth-revoke-invite="true">"Revoke"</button>
                        })}
                    </td>
                </tr>
            }
        })
        .collect_view();

    view! {
        <section id="invites" class="zeroth-panel">
            <div class="zeroth-panel-header">
                <div>
                    <h2 class="zeroth-panel-title">"Invite codes"</h2>
                    <p class="zeroth-section-description">"Issue short, typeable invite codes (never links) and track the city, region, country, and timezone where each code is redeemed."</p>
                </div>
                <div class="zeroth-actions">
                    <span class=policy_class id="zeroth-invite-policy">{policy_label}</span>
                    <button class="zeroth-action zeroth-primary" id="zeroth-invite-new" type="button">"Create invite code"</button>
                    <button class="zeroth-action" id="zeroth-invites-refresh" type="button">"Refresh"</button>
                </div>
            </div>

            <div class="zeroth-panel-body">
                <div id="zeroth-invite-created" class="zeroth-invite-created" hidden=true role="status" aria-live="polite">
                    <div>
                        <div class="zeroth-row-title">"New invite code ready"</div>
                        <div class="zeroth-row-meta">"Share this code directly for the user to type at sign-in — never as a link."</div>
                    </div>
                    <div class="zeroth-invite-created-actions">
                        <code id="zeroth-invite-created-code" class="zeroth-invite-code-large"></code>
                        <button class="zeroth-action zeroth-primary" id="zeroth-invite-created-copy" type="button">"Copy code"</button>
                    </div>
                </div>

                <div class="zeroth-invite-locations-bar">
                    <div class="zeroth-row-meta">"Observed redemption locations"</div>
                    <div id="zeroth-invite-locations" class="zeroth-invite-loc-chips">
                        {location_chips}
                        <span id="zeroth-invite-locations-empty" class="zeroth-row-meta" hidden=has_location_stats>"No tracked redemptions yet."</span>
                    </div>
                </div>

                <form id="zeroth-invites-filter-form" class="zeroth-filter-grid zeroth-invite-filters">
                    <div class="zeroth-field">
                        <label for="zeroth-invite-search">"Search"</label>
                        <input id="zeroth-invite-search" name="q" type="search" placeholder="Code, note, city, or target" autocomplete="off" />
                    </div>
                    <div class="zeroth-field">
                        <label for="zeroth-invite-status-filter">"Status"</label>
                        <select id="zeroth-invite-status-filter" name="status">
                            <option value="">"All statuses"</option>
                            <option value="active">"Active"</option>
                            <option value="used">"Used"</option>
                            <option value="expired">"Expired"</option>
                            <option value="revoked">"Revoked"</option>
                        </select>
                    </div>
                    <div class="zeroth-field">
                        <label for="zeroth-invite-country-filter">"Country code"</label>
                        <input id="zeroth-invite-country-filter" name="country" type="text" maxlength="2" placeholder="e.g. GB" autocomplete="off" />
                    </div>
                    <div class="zeroth-field zeroth-invite-filter-actions">
                        <label>"Filter"</label>
                        <div class="zeroth-actions">
                            <button class="zeroth-action zeroth-primary" type="submit">"Apply"</button>
                            <button class="zeroth-action" id="zeroth-invites-filter-reset" type="button">"Clear"</button>
                        </div>
                    </div>
                </form>
            </div>

            <section id="zeroth-invite-editor" class="zeroth-tenant-editor" hidden=true>
                <div class="zeroth-panel-header">
                    <h3 class="zeroth-panel-title">"Create invite code"</h3>
                    <button class="zeroth-action" id="zeroth-invite-close" type="button">"Close"</button>
                </div>
                <div class="zeroth-panel-body">
                    <form id="zeroth-invite-form" class="zeroth-settings-form">
                        <div class="zeroth-settings-fields">
                            <div class="zeroth-field">
                                <label for="zeroth-invite-note">"Note"</label>
                                <input id="zeroth-invite-note" name="note" type="text" maxlength="200" placeholder="e.g. London studio test batch" autocomplete="off" />
                                <small>"Internal label for who or what this code is for."</small>
                            </div>
                            <div class="zeroth-field">
                                <label for="zeroth-invite-intended-location">"Intended location (optional)"</label>
                                <input id="zeroth-invite-intended-location" name="intendedLocation" type="text" maxlength="120" placeholder="e.g. London, UK" autocomplete="off" />
                                <small>"Reference location to compare against where the code is actually redeemed."</small>
                            </div>
                            <div class="zeroth-field">
                                <label for="zeroth-invite-allowed-countries">"Restrict to countries (optional)"</label>
                                <input id="zeroth-invite-allowed-countries" name="allowedCountries" type="text" maxlength="256" placeholder="e.g. GB, US" autocomplete="off" />
                                <small>"Comma-separated 2-letter ISO country codes. Leave blank to allow redemptions from any country while still logging location."</small>
                            </div>
                            <div class="zeroth-field">
                                <label for="zeroth-invite-features">"Unlocks features (optional)"</label>
                                <input id="zeroth-invite-features" name="features" type="text" maxlength="512" placeholder="e.g. early_access, pro_exports" autocomplete="off" />
                                <small>"Comma-separated feature keys unlocked on the user's account when this code is redeemed."</small>
                            </div>
                            <div class="zeroth-field">
                                <label for="zeroth-invite-max-uses">"Maximum uses"</label>
                                <input id="zeroth-invite-max-uses" name="maxUses" type="number" min="0" max="100000" value="1" required=true />
                                <small>"Use 1 for a single-use code, or 0 for unlimited uses."</small>
                            </div>
                            <div class="zeroth-field">
                                <label for="zeroth-invite-expires-days">"Expires in days (optional)"</label>
                                <input id="zeroth-invite-expires-days" name="expiresInDays" type="number" min="1" max="3650" placeholder="No expiry" />
                                <small>"Leave blank if the code should remain valid until used or revoked."</small>
                            </div>
                            <div class="zeroth-field">
                                <label for="zeroth-invite-custom-code">"Custom code (optional)"</label>
                                <input id="zeroth-invite-custom-code" name="code" type="text" maxlength="32" placeholder="Leave blank to auto-generate" autocomplete="off" />
                                <small>"Letters, numbers, and hyphens only. Leave blank to generate a random code like K7M9-P4R2."</small>
                            </div>
                            <div class="zeroth-field">
                                <label for="zeroth-invite-client">"Restrict to application (optional)"</label>
                                <select id="zeroth-invite-client" name="clientId">
                                    <option value="">"Any application"</option>
                                    {client_options}
                                </select>
                            </div>
                        </div>
                        <div class="zeroth-form-footer">
                            <span class="zeroth-help">"Codes are entered manually on the sign-in screen. No invite link is generated."</span>
                            <div class="zeroth-form-actions">
                                <button class="zeroth-action" id="zeroth-invite-cancel" type="button">"Cancel"</button>
                                <button class="zeroth-action zeroth-primary" id="zeroth-invite-save" type="submit">"Generate code"</button>
                            </div>
                        </div>
                    </form>
                </div>
            </section>

            <div class="zeroth-table-scroll">
                <table class="zeroth-table">
                    <thead>
                        <tr>
                            <th>"Invite code"</th>
                            <th>"Note & target"</th>
                            <th>"Status"</th>
                            <th>"Uses"</th>
                            <th>"Tracked locations"</th>
                            <th>"Actions"</th>
                        </tr>
                    </thead>
                    <tbody id="zeroth-invite-rows">
                        {rows}
                        <tr id="zeroth-invite-empty" hidden=has_invites>
                            <td colspan="6" class="zeroth-empty">"No invite codes created yet. Create a code to track redemptions and locations."</td>
                        </tr>
                    </tbody>
                </table>
            </div>
            <div class="zeroth-list-summary" id="zeroth-invite-summary" role="status" aria-live="polite">{format!("{count} invite codes")}</div>

            <section id="zeroth-invite-detail" class="zeroth-tenant-editor" hidden=true>
                <div class="zeroth-panel-header">
                    <div>
                        <h3 class="zeroth-panel-title" id="zeroth-invite-detail-title">"Redemption locations"</h3>
                        <p class="zeroth-section-description" id="zeroth-invite-detail-meta"></p>
                    </div>
                    <div class="zeroth-actions">
                        <button class="zeroth-action" id="zeroth-invite-detail-copy" type="button">"Copy code"</button>
                        <button class="zeroth-action" id="zeroth-invite-detail-close" type="button">"Close"</button>
                    </div>
                </div>
                <div class="zeroth-panel-body">
                    <div id="zeroth-invite-detail-locations" class="zeroth-invite-loc-chips"></div>
                </div>
                <div class="zeroth-table-scroll">
                    <table class="zeroth-table">
                        <thead>
                            <tr>
                                <th>"Account"</th>
                                <th>"Method"</th>
                                <th>"Location"</th>
                                <th>"Coordinates"</th>
                                <th>"Network & region"</th>
                                <th>"Redeemed"</th>
                            </tr>
                        </thead>
                        <tbody id="zeroth-invite-redemption-rows">
                            <tr><td colspan="6" class="zeroth-empty">"Select an invite code to view tracked redemption locations."</td></tr>
                        </tbody>
                    </table>
                </div>
            </section>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{render_invites_admin_document, InvitesAdminUiState};

    #[test]
    fn invites_admin_document_renders_codes_and_locations_without_links() {
        let mut state = InvitesAdminUiState::new("https://id.example.com")
            .with_csrf_token(Some("csrf-token".into()));
        state.invite_codes_enabled = true;
        state.invite_code_required = true;
        state.invite_location_stats.push(InviteLocationStatUi {
            label: "London, England, GB".into(),
            country: Some("GB".into()),
            city: Some("London".into()),
            count: 3,
        });
        state.invites.push(InviteCodeAdminUi {
            id: "inv_1".into(),
            code: "K7M9-P4R2".into(),
            status: "active".into(),
            note: Some("<script>alert(1)</script>".into()),
            intended_location: Some("London, UK".into()),
            allowed_countries: vec!["GB".into()],
            features: vec!["early_access".into(), "pro_mastering".into()],
            client_id: Some("wavey-baby".into()),
            max_uses: Some(5),
            use_count: 2,
            expires_at: None,
            created_at: "1780000000".into(),
            last_used_at: Some("1780000500".into()),
            last_location: Some("London, England, GB".into()),
            locations: vec!["London, England, GB".into()],
        });

        let document = render_invites_admin_document(state);
        assert!(document.contains("data-zeroth-default-section=\"#invites\""));
        assert!(document.contains("<h1 class=\"zeroth-title\" id=\"zeroth-page-title\">Invites</h1>")
            || document.contains("id=\"zeroth-page-title\""));
        assert!(document.contains("K7M9-P4R2"));
        assert!(document.contains("Copy code"));
        assert!(document.contains("London, England, GB"));
        assert!(document.contains("Enabled · Required for new accounts"));
        assert!(document.contains("early_access"));
        assert!(document.contains("pro_mastering"));
        assert!(document.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!document.contains("<script>alert(1)</script>"));
        assert!(!document.contains("https://id.example.com/invite/"));
        assert!(!document.contains("?invite="));
    }
}
