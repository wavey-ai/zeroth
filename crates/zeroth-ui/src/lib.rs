//! Leptos UI primitives for hosted Zeroth login and account management.
//!
//! This crate is generic on purpose: deployments pass branding, provider state,
//! client state, profile data, and session data in through typed structs.

use leptos::prelude::*;

mod invites;
pub use invites::{InviteCodeAdminUi, InviteLocationStatUi};
use invites::InvitesAdminPanel;
mod provisioning;
use provisioning::TenantProvisioningPanel;
mod service_clients;
pub use service_clients::ServiceClientAdminUi;
use service_clients::ServiceClientsAdminPanel;
use url::{form_urlencoded, Url};
use zeroth_providers::well_known;

const TRANSPARENT_PIXEL_DATA_URI: &str =
    "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==";

/// Stylesheet for the dedicated yl-vin login surface.
pub const YL_VIN_LOGIN_CSS: &str = r#"
:root {
  color-scheme: light;
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Helvetica Neue", sans-serif;
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  background: #f5f5f7;
  color: #1d1d1f;
}

.yl-login {
  display: grid;
  place-items: center;
  min-height: 100svh;
  padding: max(32px, env(safe-area-inset-top)) 20px max(32px, env(safe-area-inset-bottom));
}

.yl-login-inner {
  display: grid;
  width: min(375px, 100%);
  gap: 28px;
}

.yl-login-icon {
  display: block;
  width: 120px;
  height: 120px;
  margin: 0 auto 8px;
  border-radius: 26.5%;
  object-fit: cover;
  box-shadow: 0 10px 30px rgba(0, 0, 0, 0.12);
}

.yl-login-apple {
  display: block;
  overflow: hidden;
  width: 100%;
  aspect-ratio: 375 / 48;
  border-radius: 8px;
  background: #000000;
}

.yl-login-apple img {
  display: block;
  width: 100%;
  height: 100%;
}

.yl-login-email {
  display: grid;
  gap: 12px;
}

.yl-login-email label {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip: rect(0 0 0 0);
  clip-path: inset(50%);
  white-space: nowrap;
}

.yl-login-email input,
.yl-login-email button,
.yl-login-reset {
  min-height: 48px;
  border-radius: 8px;
  font: inherit;
  font-size: 17px;
}

.yl-login-email input {
  width: 100%;
  border: 1px solid #86868b;
  background: #ffffff;
  color: #1d1d1f;
  padding: 0 15px;
}

.yl-login-email input::placeholder {
  color: #6e6e73;
}

.yl-login-email input.yl-login-invite-input {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}

.yl-login-email input.yl-login-invite-input::placeholder {
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Helvetica Neue", sans-serif;
  letter-spacing: normal;
  text-transform: none;
}

.yl-login-email button,
.yl-login-reset {
  border: 1px solid #1d1d1f;
  background: #ffffff;
  color: #1d1d1f;
  cursor: pointer;
  font-weight: 600;
}

.yl-login-email button:hover,
.yl-login-reset:hover {
  background: #e8e8ed;
}

.yl-login-apple:focus-visible,
.yl-login-email input:focus-visible,
.yl-login-email button:focus-visible,
.yl-login-reset:focus-visible {
  outline: 3px solid #0071e3;
  outline-offset: 3px;
}

.yl-login-waiting {
  display: grid;
  gap: 14px;
  text-align: center;
}

.yl-login-waiting[hidden] {
  display: none;
}

.yl-login-waiting p {
  margin: 0;
  color: #6e6e73;
  font-size: 15px;
  line-height: 1.4;
}

.yl-login-code-form {
  display: grid;
  gap: 10px;
}

.yl-login-code-form label {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip: rect(0 0 0 0);
  clip-path: inset(50%);
  white-space: nowrap;
}

.yl-login-code-form input {
  width: 100%;
  min-height: 48px;
  border: 1px solid #86868b;
  border-radius: 8px;
  background: #ffffff;
  color: #1d1d1f;
  padding: 0 15px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 22px;
  font-weight: 700;
  letter-spacing: 0.28em;
  text-align: center;
}

.yl-login-code-form button {
  min-height: 46px;
  border: 1px solid #1d1d1f;
  border-radius: 8px;
  background: #1d1d1f;
  color: #ffffff;
  cursor: pointer;
  font: inherit;
  font-size: 16px;
  font-weight: 600;
}

.yl-login-code-form button:hover {
  background: #333336;
}

.yl-login-reset {
  min-height: 44px;
}

.yl-login-alert {
  border: 1px solid #f0bdc0;
  border-left: 3px solid #cf222e;
  border-radius: 8px;
  background: #fff3f3;
  color: #8b1a1f;
  padding: 10px 12px;
  font-size: 14px;
  line-height: 1.4;
}

.yl-login-alert[hidden] {
  display: none;
}

@media (max-width: 420px) {
  .yl-login-inner {
    gap: 24px;
  }

  .yl-login-icon {
    width: 104px;
    height: 104px;
  }
}
"#;

/// Client-side script for the dedicated yl-vin login surface.
pub const YL_VIN_LOGIN_SCRIPT: &str = r#"
(() => {
  const form = document.getElementById("zeroth-magic-link-form");
  const waiting = document.getElementById("zeroth-magic-link-waiting");
  const waitingText = waiting ? waiting.querySelector("p") : null;
  const codeForm = document.getElementById("zeroth-magic-link-code-form");
  const codeInput = document.getElementById("zeroth-magic-code");
  const reset = document.getElementById("zeroth-magic-link-reset");
  const alertBox = document.getElementById("zeroth-yl-alert");
  const defaultWaitingText = waitingText ? waitingText.textContent : "Check your email to finish signing in.";
  let pollTimer = null;
  let activePollToken = null;
  let activeReturnTo = null;

  const showAlert = (message) => {
    if (!alertBox) return;
    if (!message) {
      alertBox.textContent = "";
      alertBox.hidden = true;
      return;
    }
    alertBox.textContent = message;
    alertBox.hidden = false;
  };

  const setCodeFormDisabled = (disabled) => {
    if (!codeForm) return;
    const input = codeForm.querySelector("input");
    const button = codeForm.querySelector("button[type='submit']");
    if (input) input.disabled = disabled;
    if (button) button.disabled = disabled;
  };

  const stopPolling = () => {
    if (pollTimer !== null) window.clearTimeout(pollTimer);
    pollTimer = null;
  };

  const startPolling = (returnTo, pollToken) => {
    stopPolling();
    activePollToken = pollToken || null;
    activeReturnTo = returnTo;
    setCodeFormDisabled(false);
    if (codeInput) codeInput.value = "";
    const poll = async () => {
      try {
        const response = await fetch("/magic-links/poll", {
          method: "POST",
          credentials: "include",
          headers: { Accept: "application/json", "Content-Type": "application/json" },
          body: JSON.stringify({ pollToken })
        });
        const body = await response.json().catch(() => ({}));
        if (response.ok && body.status === "complete") {
          stopPolling();
          window.location.assign(body.returnTo || returnTo);
          return;
        }
        if (response.ok && body.status === "verification_required") {
          stopPolling();
          if (waitingText) {
            waitingText.textContent = "Sign-in link opened on another device. Enter the 6-digit code from your email to sign in on this browser.";
          }
          if (codeInput) codeInput.focus();
          return;
        }
        if (response.status === 403 || response.status === 409 || body.status === "expired" || body.status === "not_found" || body.status === "locked") {
          stopPolling();
          setCodeFormDisabled(true);
          if (waitingText) {
            waitingText.textContent = "This sign-in link has expired or was already used. Request a new email link below.";
          }
          return;
        }
      } catch (_) {}
      pollTimer = window.setTimeout(poll, 2000);
    };
    pollTimer = window.setTimeout(poll, 2000);
  };

  if (codeForm) {
    codeForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      showAlert("");
      const code = codeInput ? String(codeInput.value || "").trim() : "";
      if (!activePollToken || !code) {
        showAlert("Enter the 6-digit verification code from your email.");
        return;
      }
      const button = codeForm.querySelector("button[type='submit']");
      const originalLabel = button ? button.textContent : "";
      if (button) {
        button.disabled = true;
        button.setAttribute("aria-busy", "true");
        button.textContent = "Verifying…";
      }
      try {
        const response = await fetch("/magic-links/poll", {
          method: "POST",
          credentials: "include",
          headers: { Accept: "application/json", "Content-Type": "application/json" },
          body: JSON.stringify({ pollToken: activePollToken, code })
        });
        const body = await response.json().catch(() => ({}));
        if (response.ok && body.status === "complete") {
          stopPolling();
          window.location.assign(body.returnTo || activeReturnTo || window.location.href);
          return;
        }
        if (response.status === 403 || response.status === 409 || body.status === "locked" || body.status === "expired" || body.status === "not_found") {
          stopPolling();
          setCodeFormDisabled(true);
          showAlert(body.error_description || body.errorDescription || "This verification code is no longer valid. Request a new sign-in link.");
          return;
        }
        const remaining = typeof body.remainingAttempts === "number"
          ? ` (${body.remainingAttempts} ${body.remainingAttempts === 1 ? "attempt" : "attempts"} left)`
          : "";
        showAlert((body.error_description || body.errorDescription || "Invalid verification code.") + remaining);
        if (codeInput) {
          codeInput.focus();
          codeInput.select();
        }
      } catch (_) {
        showAlert("Network error while verifying code.");
      } finally {
        if (button && !(codeInput && codeInput.disabled)) {
          button.disabled = false;
          button.removeAttribute("aria-busy");
          button.textContent = originalLabel;
        }
      }
    });
  }

  if (form) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      showAlert("");
      const data = new FormData(form);
      const payload = {
        email: String(data.get("email") || "").trim(),
        clientId: String(data.get("clientId") || "").trim(),
        returnTo: String(data.get("returnTo") || "").trim()
      };
      const inviteCode = String(data.get("inviteCode") || "").trim();
      if (inviteCode) payload.inviteCode = inviteCode;
      const button = form.querySelector("button[type='submit']");
      const originalLabel = button ? button.textContent : "";
      if (button) {
        button.disabled = true;
        button.setAttribute("aria-busy", "true");
        button.textContent = "Sending…";
      }
      try {
        const response = await fetch(form.action, {
          method: "POST",
          credentials: "include",
          headers: { Accept: "application/json", "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(body.errorDescription || body.error_description || body.error || body.message || "Sign in failed");
        if (body.returnTo) {
          window.location.assign(body.returnTo);
          return;
        }
        if (waitingText) waitingText.textContent = defaultWaitingText;
        form.hidden = true;
        if (waiting) waiting.hidden = false;
        startPolling(payload.returnTo || window.location.href, body.pollToken);
      } catch (error) {
        showAlert(error instanceof Error ? error.message : "Sign in failed");
      } finally {
        if (button) {
          button.disabled = false;
          button.removeAttribute("aria-busy");
          button.textContent = originalLabel;
        }
      }
    });
  }

  if (reset) {
    reset.addEventListener("click", () => {
      stopPolling();
      activePollToken = null;
      activeReturnTo = null;
      showAlert("");
      setCodeFormDisabled(false);
      if (codeInput) codeInput.value = "";
      if (waitingText) waitingText.textContent = defaultWaitingText;
      if (waiting) waiting.hidden = true;
      if (form) {
        form.hidden = false;
        const email = form.querySelector("input[type='email']");
        if (email) email.focus();
      }
    });
  }
})();
"#;

/// Stylesheet for the default Zeroth account UI.
pub const ZEROTH_UI_CSS: &str = r#"
:root {
  color-scheme: light;
  --z-bg: #f6f8fa;
  --z-panel: #ffffff;
  --z-text: #24292f;
  --z-muted: #57606a;
  --z-line: #d0d7de;
  --z-line-strong: #afb8c1;
  --z-blue: #0969da;
  --z-blue-soft: #ddf4ff;
  --z-green: #1a7f37;
  --z-green-soft: #dafbe1;
  --z-orange: #bc4c00;
  --z-orange-soft: #fff1e5;
  --z-red: #cf222e;
  --z-ink: #1f2328;
  --z-ink-deep: #0b0f19;
  --z-sidebar: #111318;
  --z-sidebar-text: #f6f8fa;
  --z-sidebar-muted: #8c959f;
  --z-sidebar-line: #30363d;
  --z-sidebar-active: #1f6feb;
  --z-login-header-from: #ffffff;
  --z-login-header-to: #f6f8fa;
  --z-login-header-text: var(--z-ink);
  --z-login-page-from: #ffffff;
  --z-login-page-to: #f6f8fa;
  --z-login-panel: #ffffff;
  --z-login-panel-border: #d0d7de;
  --z-login-text: #24292f;
  --z-login-muted: #57606a;
  --z-login-accent: #0969da;
  --z-login-accent-hover: #0550ae;
  --z-login-accent-text: #ffffff;
  --z-login-wordmark: var(--z-login-header-text);
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  background: var(--z-bg);
  color: var(--z-text);
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  font-size: 14px;
  line-height: 1.45;
}

a {
  color: var(--z-blue);
  text-decoration: none;
}

a:hover {
  text-decoration: underline;
}

a:focus-visible,
button:focus-visible,
input:focus-visible,
select:focus-visible,
summary:focus-visible,
textarea:focus-visible {
  outline: 3px solid rgba(9, 105, 218, 0.35);
  outline-offset: 2px;
}

[hidden] {
  display: none !important;
}

.zeroth-shell {
  min-height: 100vh;
  display: grid;
  grid-template-columns: 248px minmax(0, 1fr);
}

.zeroth-sidebar {
  position: sticky;
  top: 0;
  align-self: start;
  height: 100vh;
  display: grid;
  grid-template-rows: auto minmax(0, 1fr) auto;
  border-right: 1px solid var(--z-sidebar-line);
  background: var(--z-sidebar);
  padding: 18px 14px;
  overflow-y: auto;
}

.zeroth-brand {
  display: flex;
  align-items: center;
  gap: 9px;
  margin-bottom: 18px;
  font-size: 16px;
  font-weight: 700;
  color: var(--z-sidebar-text);
}

.zeroth-brand-text {
  display: grid;
  gap: 1px;
  min-width: 0;
}

.zeroth-brand-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.zeroth-brand-subtitle {
  color: var(--z-sidebar-muted);
  font-size: 11px;
  font-weight: 600;
}

.zeroth-mark {
  display: inline-grid;
  place-items: center;
  width: 28px;
  height: 28px;
  border-radius: 6px;
  background: linear-gradient(145deg, #2d333b 0%, var(--z-ink) 55%, var(--z-ink-deep) 100%);
  color: #ffffff;
  font-weight: 800;
  box-shadow: 0 8px 18px rgba(31, 35, 40, 0.16);
}

.zeroth-mark-img {
  display: block;
  background: transparent !important;
  box-shadow: none !important;
  object-fit: contain;
  padding: 2px;
}

.zeroth-hidden {
  display: none !important;
}

.zeroth-login-mode {
  grid-template-columns: 1fr;
  background:
    linear-gradient(180deg, #ffffff 0%, #f6f8fa 54%, #eef7f1 100%);
}

.zeroth-login-minimal {
  --z-bg: var(--z-login-page-to);
  --z-panel: var(--z-login-panel);
  --z-text: var(--z-login-text);
  --z-muted: var(--z-login-muted);
  --z-line: var(--z-login-panel-border);
  --z-line-strong: var(--z-login-panel-border);
  --z-blue: var(--z-login-accent);
  min-height: 100dvh;
  color: var(--z-login-text);
  background:
    radial-gradient(34rem 25rem at 50% -8rem, color-mix(in srgb, var(--z-login-accent) 8%, transparent), transparent 76%),
    linear-gradient(180deg, var(--z-login-page-from) 0%, var(--z-login-page-to) 100%);
}

.zeroth-login-minimal .zeroth-sidebar {
  display: none;
}

.zeroth-login-mode.zeroth-login-minimal .zeroth-main {
  width: min(430px, 100%);
  min-height: 100dvh;
  padding: max(18px, env(safe-area-inset-top)) 16px 32px;
}

.zeroth-login-minimal .zeroth-login-intro {
  width: 92px;
  height: 50px;
  margin: 0 0 30px;
  overflow: hidden;
  background: #000000;
}

.zeroth-login-minimal .zeroth-login-intro img {
  display: block;
  width: 112px;
  height: 112px;
  max-width: none;
  margin: -31px -10px;
}

.zeroth-login-minimal .zeroth-login-card {
  width: 100%;
  border: 0;
  border-radius: 0;
  background: transparent;
  box-shadow: none;
  overflow: visible;
}

.zeroth-login-minimal .zeroth-login-card .zeroth-panel-header {
  min-height: 0;
  padding: 0 0 14px;
  border-bottom: 1px solid var(--z-login-panel-border);
}

.zeroth-login-minimal .zeroth-login-card .zeroth-panel-title {
  color: var(--z-login-muted);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  font-size: 10px;
  font-weight: 800;
  letter-spacing: 0.12em;
  text-transform: uppercase;
}

.zeroth-login-minimal .zeroth-login-card .zeroth-panel-body {
  padding: 18px 0 0;
}

.zeroth-login-minimal .zeroth-action {
  border-color: var(--z-login-panel-border);
  border-radius: 8px;
  background: var(--z-login-panel);
  color: var(--z-login-text);
}

.zeroth-login-minimal .zeroth-action:hover {
  border-color: var(--z-login-accent);
  color: var(--z-login-accent);
}

.zeroth-login-minimal .zeroth-action.zeroth-primary {
  border-color: var(--z-login-accent);
  background: var(--z-login-accent);
  color: var(--z-login-accent-text);
}

.zeroth-login-minimal .zeroth-action.zeroth-primary:hover {
  border-color: var(--z-login-accent-hover);
  background: var(--z-login-accent-hover);
  color: var(--z-login-accent-text);
}

.zeroth-login-minimal .zeroth-field input,
.zeroth-login-minimal .zeroth-field textarea,
.zeroth-login-minimal .zeroth-field select {
  border-color: var(--z-login-panel-border);
  background: var(--z-login-panel);
  color: var(--z-login-text);
}

.zeroth-magic-waiting {
  display: grid;
  gap: 14px;
}

.zeroth-magic-waiting[hidden] {
  display: none;
}

.zeroth-magic-code-form {
  display: grid;
  gap: 10px;
}

.zeroth-code-input {
  width: 100%;
  min-height: 48px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  font-size: 22px;
  font-weight: 800;
  letter-spacing: 0.3em;
  text-align: center;
  padding: 8px 14px;
}

.zeroth-login-branded {
  min-height: 100dvh;
  color: var(--z-login-text);
  background:
    radial-gradient(38rem 26rem at 50% -6rem, color-mix(in srgb, var(--z-login-accent) 16%, transparent), transparent 74%),
    radial-gradient(30rem 22rem at 92% 94%, rgba(34, 211, 238, 0.08), transparent 72%),
    linear-gradient(180deg, var(--z-login-page-from) 0%, var(--z-login-page-to) 100%);
}

.zeroth-login-branded .zeroth-sidebar {
  display: none;
}

.zeroth-login-mode.zeroth-login-branded .zeroth-main {
  display: grid;
  align-content: center;
  justify-items: center;
  width: min(460px, 100%);
  min-height: 100dvh;
  margin: 0 auto;
  padding: max(28px, env(safe-area-inset-top)) 20px max(36px, env(safe-area-inset-bottom));
}

.zeroth-login-branded .zeroth-login-intro {
  display: grid;
  justify-items: center;
  gap: 12px;
  width: 100%;
  margin: 0 0 26px;
  text-align: center;
}

.zeroth-login-branded .zeroth-branded-lockup {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 12px;
}

.zeroth-login-branded .zeroth-branded-icon {
  display: block;
  width: 46px;
  height: 46px;
  object-fit: contain;
  image-rendering: pixelated;
}

.zeroth-login-branded .zeroth-branded-wordmark {
  color: var(--z-login-wordmark);
  font-size: 32px;
  font-weight: 900;
  letter-spacing: 0.05em;
  line-height: 1;
  text-transform: uppercase;
}

.zeroth-login-branded .zeroth-branded-subtitle {
  display: inline-block;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  font-size: 11px;
  font-weight: 800;
  letter-spacing: 0.24em;
  text-transform: uppercase;
  background: linear-gradient(180deg, #ffffff 0%, #c8d0e8 55%, #8892b6 100%);
  -webkit-background-clip: text;
  background-clip: text;
  color: transparent;
  filter: drop-shadow(0 1px 0 rgba(0, 0, 0, 0.72));
}

.zeroth-login-branded .zeroth-login-tagline {
  margin: 0;
  color: var(--z-login-muted);
  font-size: 13.5px;
  line-height: 1.5;
}

.zeroth-login-branded .zeroth-grid {
  width: 100%;
}

.zeroth-login-branded .zeroth-login-card {
  position: relative;
  width: 100%;
  overflow: hidden;
  border: 1px solid var(--z-login-panel-border);
  border-radius: 14px;
  background: var(--z-login-panel);
  box-shadow:
    0 0 0 1px rgba(255, 255, 255, 0.03) inset,
    0 28px 72px rgba(0, 0, 0, 0.55);
}

.zeroth-login-branded .zeroth-login-card::before {
  content: "";
  position: absolute;
  inset: 0 0 auto 0;
  height: 2px;
  background: linear-gradient(90deg, transparent 0%, var(--z-login-accent) 45%, rgba(34, 211, 238, 0.75) 80%, transparent 100%);
  pointer-events: none;
}

.zeroth-login-branded .zeroth-login-card .zeroth-panel-header {
  border-bottom: 1px solid color-mix(in srgb, var(--z-login-panel-border) 72%, transparent);
  padding: 18px 24px 14px;
  background: transparent;
}

.zeroth-login-branded .zeroth-login-card .zeroth-panel-title {
  color: var(--z-login-text);
  font-size: 17px;
  font-weight: 800;
  letter-spacing: -0.01em;
}

.zeroth-login-branded .zeroth-login-card .zeroth-panel-body {
  gap: 16px;
  padding: 22px 24px 24px;
}

.zeroth-login-branded .zeroth-login-actions {
  grid-template-columns: 1fr;
  gap: 12px;
}

.zeroth-login-branded .zeroth-field label {
  color: var(--z-login-muted);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.1em;
  text-transform: uppercase;
}

.zeroth-login-branded .zeroth-field input,
.zeroth-login-branded .zeroth-field textarea,
.zeroth-login-branded .zeroth-field select {
  min-height: 44px;
  border-color: var(--z-login-panel-border);
  border-radius: 8px;
  background: color-mix(in srgb, var(--z-login-page-from) 72%, var(--z-login-panel));
  color: var(--z-login-text);
  padding: 10px 13px;
}

.zeroth-login-branded .zeroth-field input::placeholder {
  color: color-mix(in srgb, var(--z-login-muted) 68%, transparent);
}

.zeroth-login-branded .zeroth-field input:focus,
.zeroth-login-branded .zeroth-field input:focus-visible {
  border-color: var(--z-login-accent);
  outline: 2px solid color-mix(in srgb, var(--z-login-accent) 36%, transparent);
  outline-offset: 1px;
}

.zeroth-login-branded .zeroth-action {
  min-height: 42px;
  border-color: var(--z-login-panel-border);
  border-radius: 8px;
  background: color-mix(in srgb, var(--z-login-page-from) 45%, var(--z-login-panel));
  color: var(--z-login-text);
  font-weight: 700;
}

.zeroth-login-branded .zeroth-action:hover {
  border-color: var(--z-login-accent);
  color: var(--z-login-accent);
}

.zeroth-login-branded .zeroth-action.zeroth-primary {
  width: 100%;
  min-height: 46px;
  border-color: var(--z-login-accent);
  background: var(--z-login-accent);
  color: var(--z-login-accent-text);
  font-weight: 800;
  letter-spacing: 0.01em;
  box-shadow: 0 8px 24px color-mix(in srgb, var(--z-login-accent) 28%, transparent);
}

.zeroth-login-branded .zeroth-action.zeroth-primary:hover {
  border-color: var(--z-login-accent-hover);
  background: var(--z-login-accent-hover);
  color: var(--z-login-accent-text);
}

.zeroth-login-branded .zeroth-divider,
.zeroth-login-branded .zeroth-row-meta {
  color: var(--z-login-muted);
}

.zeroth-login-branded .zeroth-divider::before,
.zeroth-login-branded .zeroth-divider::after {
  background: color-mix(in srgb, var(--z-login-panel-border) 72%, transparent);
}

.zeroth-login-branded .zeroth-account-alert {
  width: 100%;
  border-color: color-mix(in srgb, var(--z-login-accent) 45%, var(--z-login-panel-border));
  border-left: 3px solid var(--z-login-accent);
  border-radius: 10px;
  background: color-mix(in srgb, var(--z-login-accent) 12%, var(--z-login-panel));
  color: var(--z-login-text);
}

.zeroth-login-branded .zeroth-more-options {
  border-top-color: color-mix(in srgb, var(--z-login-panel-border) 72%, transparent);
}

.zeroth-login-branded .zeroth-more-options > summary {
  color: var(--z-login-muted);
}

.zeroth-login-branded .zeroth-more-options[open] > summary {
  color: var(--z-login-text);
}

.zeroth-login-branded .zeroth-row-title {
  color: var(--z-login-text);
}

.zeroth-login-branded .zeroth-current-session {
  border-color: var(--z-login-panel-border);
  background: color-mix(in srgb, var(--z-login-page-from) 45%, var(--z-login-panel));
}

.zeroth-yl-login {
  --z-bg: #060609;
  --z-panel: #15121a;
  --z-text: #f8f7fb;
  --z-muted: #a9a6b4;
  --z-line: #1d1823;
  --z-line-strong: #3d3448;
  --z-blue: #ff2582;
  --z-yl-background: #060609;
  --z-yl-surface: #15121a;
  --z-yl-surface-raised: #1d1823;
  --z-yl-text: #f8f7fb;
  --z-yl-muted: #a9a6b4;
  --z-yl-dim: #9d9aa8;
  --z-yl-pink: #ff2582;
  --z-yl-pink-soft: #ff6bb8;
  --z-yl-red: #ff0d1a;
  min-height: 100svh;
  color: var(--z-yl-text);
  background:
    radial-gradient(circle at 2% 2%, rgba(255, 37, 130, 0.24), transparent 30rem),
    radial-gradient(circle at 98% 96%, rgba(113, 60, 255, 0.16), transparent 34rem),
    linear-gradient(145deg, #0d0c12 0%, var(--z-yl-background) 54%, #10050a 100%);
}

.zeroth-yl-login::before {
  position: fixed;
  inset: 0;
  z-index: 0;
  pointer-events: none;
  content: "";
  opacity: 0.08;
  mix-blend-mode: screen;
  background-image: url("data:image/svg+xml,%3Csvg viewBox='0 0 180 180' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.9' numOctaves='3' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)' opacity='.7'/%3E%3C/svg%3E");
}

.zeroth-yl-login .zeroth-sidebar {
  display: none;
}

.zeroth-login-mode.zeroth-yl-login .zeroth-main {
  position: relative;
  z-index: 1;
  display: grid;
  grid-template-columns: minmax(320px, 1fr) minmax(360px, 480px);
  gap: clamp(44px, 8vw, 132px);
  align-items: center;
  width: min(1240px, 100%);
  min-height: 100svh;
  margin: 0 auto;
  padding: clamp(32px, 6vw, 84px);
}

.zeroth-login-mode.zeroth-yl-login .zeroth-grid {
  width: 100%;
  min-width: 0;
}

.zeroth-yl-login .zeroth-login-card {
  width: 100%;
  overflow: hidden;
  border: 1px solid rgba(255, 107, 184, 0.24);
  border-radius: 28px;
  background: rgba(21, 18, 26, 0.9);
  box-shadow:
    0 0 0 1px rgba(255, 37, 130, 0.04),
    0 28px 80px rgba(0, 0, 0, 0.5);
  backdrop-filter: blur(22px);
}

.zeroth-yl-login .zeroth-login-card .zeroth-panel-header {
  display: block;
  border-bottom: 0;
  padding: 30px 30px 4px;
}

.zeroth-yl-login .zeroth-login-card .zeroth-panel-title {
  color: var(--z-yl-text);
  font-size: clamp(30px, 4vw, 44px);
  font-weight: 900;
  letter-spacing: -0.055em;
  line-height: 0.96;
}

.zeroth-yl-login .zeroth-login-card .zeroth-panel-body {
  gap: 20px;
  padding: 24px 30px 30px;
}

.zeroth-yl-login .zeroth-provider {
  grid-template-columns: 1fr;
  border-color: rgba(248, 247, 251, 0.12);
  background: var(--z-yl-surface-raised);
}

.zeroth-yl-login .zeroth-provider-badge {
  display: none;
}

.zeroth-yl-login .zeroth-provider .zeroth-action {
  grid-column: 1;
}

.zeroth-yl-login .zeroth-action {
  border-color: rgba(248, 247, 251, 0.18);
  background: var(--z-yl-surface-raised);
  color: var(--z-yl-text);
}

.zeroth-yl-login .zeroth-action:hover {
  border-color: var(--z-yl-pink-soft);
  color: var(--z-yl-pink-soft);
}

.zeroth-yl-login .zeroth-field input,
.zeroth-yl-login .zeroth-field textarea,
.zeroth-yl-login .zeroth-field select {
  border-color: rgba(248, 247, 251, 0.18);
  background: var(--z-yl-surface-raised);
  color: var(--z-yl-text);
}

.zeroth-yl-login .zeroth-divider,
.zeroth-yl-login .zeroth-row-meta {
  color: var(--z-yl-muted);
}

.zeroth-yl-login .zeroth-divider::before,
.zeroth-yl-login .zeroth-divider::after {
  background: rgba(248, 247, 251, 0.13);
}

.zeroth-login-intro {
  width: min(620px, 100%);
  margin: 0;
}

.zeroth-yl-app-icon {
  display: block;
  width: clamp(154px, 18vw, 248px);
  aspect-ratio: 1;
  margin-bottom: clamp(28px, 5vw, 54px);
  overflow: hidden;
  object-fit: cover;
  border: 1px solid rgba(255, 255, 255, 0.16);
  border-radius: 26%;
  box-shadow:
    0 4px 0 rgba(0, 0, 0, 0.92),
    0 0 42px rgba(255, 37, 130, 0.24),
    0 28px 64px rgba(0, 0, 0, 0.48);
  transform: rotate(-2.5deg);
}

.zeroth-login-intro-mark {
  display: block;
  color: var(--z-yl-text);
  font-size: clamp(28px, 5vw, 68px);
  font-weight: 900;
  letter-spacing: -0.075em;
  line-height: 0.86;
}

.zeroth-login-intro-copy {
  max-width: 20ch;
  margin: 18px 0 0;
  color: var(--z-yl-muted);
  font-size: clamp(18px, 2vw, 25px);
  font-weight: 650;
  letter-spacing: -0.025em;
  line-height: 1.18;
}

.zeroth-yl-login .zeroth-action.zeroth-primary {
  background: var(--z-yl-pink);
  border-color: var(--z-yl-pink);
}

.zeroth-yl-login .zeroth-action.zeroth-primary:hover {
  background: var(--z-yl-red);
  border-color: var(--z-yl-red);
}

.zeroth-yl-login .zeroth-action:focus-visible,
.zeroth-yl-login input:focus-visible,
.zeroth-yl-login summary:focus-visible {
  outline-color: rgba(255, 37, 130, 0.58);
}

.zeroth-more-options {
  border-top: 1px solid var(--z-line);
  padding-top: 12px;
}

.zeroth-more-options > summary {
  cursor: pointer;
  color: var(--z-muted);
  font-weight: 800;
  list-style-position: inside;
}

.zeroth-more-options[open] > summary {
  color: var(--z-ink);
  margin-bottom: 12px;
}

.zeroth-more-options .zeroth-auth-group {
  margin-top: 12px;
}

.zeroth-login-mode .zeroth-sidebar {
  display: flex;
  justify-content: center;
  height: auto;
  position: static;
  border-right: 0;
  border-bottom: 1px solid var(--z-line);
  background:
    linear-gradient(135deg, var(--z-login-header-from) 0%, var(--z-login-header-to) 100%);
}

.zeroth-login-mode .zeroth-brand {
  color: var(--z-login-header-text);
  margin-bottom: 0;
}

.zeroth-login-mode .zeroth-brand-subtitle {
  color: var(--z-login-header-text);
  opacity: 0.66;
}

.zeroth-login-mode .zeroth-sidebar-footer {
  display: none;
}

.zeroth-login-mode .zeroth-mark {
  width: 34px;
  height: 34px;
  border-radius: 8px;
  background: linear-gradient(145deg, #2d333b 0%, var(--z-ink) 55%, var(--z-ink-deep) 100%);
  box-shadow: 0 8px 24px rgba(31, 35, 40, 0.2);
}

.zeroth-login-mode .zeroth-nav,
.zeroth-login-mode .zeroth-topbar {
  display: none;
}

.zeroth-login-mode .zeroth-main {
  width: min(680px, 100%);
  margin: 0 auto;
  padding: 38px 20px 28px;
}

.zeroth-login-mode .zeroth-grid {
  grid-template-columns: 1fr;
}

.zeroth-login-mode .zeroth-panel {
  border-color: var(--z-line-strong);
  box-shadow: 0 20px 54px rgba(31, 35, 40, 0.1);
}

.zeroth-login-card {
  margin: 0 auto;
  width: min(440px, 100%);
}

.zeroth-login-card .zeroth-panel-header {
  padding: 16px 18px;
}

.zeroth-login-card .zeroth-panel-title {
  font-size: 18px;
}

.zeroth-login-card .zeroth-panel-body {
  padding: 18px;
}

.zeroth-local-auth {
  display: grid;
  gap: 12px;
}

.zeroth-auth-group {
  display: grid;
  gap: 12px;
}

.zeroth-login-actions {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto auto;
  gap: 8px;
  align-items: end;
}

.zeroth-divider {
  display: grid;
  grid-template-columns: 1fr auto 1fr;
  align-items: center;
  gap: 10px;
  color: var(--z-muted);
  font-size: 12px;
  font-weight: 700;
}

.zeroth-divider::before,
.zeroth-divider::after {
  content: "";
  height: 1px;
  background: var(--z-line);
}

.zeroth-login-mode .zeroth-provider {
  grid-template-columns: 38px minmax(0, 1fr);
  gap: 10px;
  padding: 10px;
  border: 1px solid var(--z-line-strong);
  border-radius: 8px;
  background: #ffffff;
}

.zeroth-login-mode .zeroth-provider-badge {
  width: 34px;
  height: 34px;
  border-radius: 8px;
}

.zeroth-login-mode .zeroth-action {
  min-height: 36px;
  min-width: 94px;
}

.zeroth-login-mode .zeroth-provider-list {
  gap: 10px;
}

.zeroth-login-mode .zeroth-provider > div {
  display: none;
}

.zeroth-login-mode .zeroth-provider .zeroth-action {
  border-color: var(--z-line-strong);
  grid-column: 2;
  justify-content: center;
  min-width: 0;
  width: 100%;
  font-weight: 700;
}

.zeroth-login-mode .provider-apple .zeroth-action {
  border-color: #1f2328;
  background: #1f2328;
  color: #ffffff;
}

.zeroth-login-mode .provider-apple .zeroth-action:hover {
  border-color: #424a53;
  background: #424a53;
  color: #ffffff;
}

.zeroth-login-mode .provider-google .zeroth-action {
  background: #ffffff;
  color: #1f2328;
}

.zeroth-login-mode .provider-google .zeroth-action:hover {
  border-color: #0969da;
  color: #0969da;
}

.zeroth-login-minimal .zeroth-provider-list {
  gap: 8px;
}

.zeroth-login-minimal .zeroth-provider {
  grid-template-columns: 1fr;
  gap: 0;
  padding: 0;
  border: 0;
  background: transparent;
}

.zeroth-login-minimal .zeroth-provider-badge,
.zeroth-login-minimal .zeroth-provider > div {
  display: none;
}

.zeroth-login-minimal .zeroth-provider .zeroth-action {
  grid-column: 1;
  min-height: 44px;
  border-radius: 8px;
  font-weight: 800;
}

.zeroth-login-minimal .provider-apple .zeroth-action {
  border-color: var(--z-login-accent);
  background: var(--z-login-accent);
  color: var(--z-login-accent-text);
}

.zeroth-login-minimal .provider-apple .zeroth-action:hover {
  border-color: var(--z-login-accent-hover);
  background: var(--z-login-accent-hover);
  color: var(--z-login-accent-text);
}

.zeroth-yl-login .provider-apple .zeroth-action {
  min-height: 48px;
  border-color: #f8f7fb;
  border-radius: 24px;
  background: #f8f7fb;
  color: #060609;
}

.zeroth-yl-login .provider-apple .zeroth-action:hover {
  border-color: var(--z-yl-pink-soft);
  background: var(--z-yl-pink-soft);
  color: #060609;
}

.zeroth-yl-login .zeroth-more-options {
  border-top-color: rgba(248, 247, 251, 0.13);
  padding-top: 16px;
}

.zeroth-yl-login .zeroth-more-options > summary {
  color: var(--z-yl-dim);
  font-size: 12px;
  letter-spacing: 0.08em;
  text-align: center;
  text-transform: uppercase;
}

.zeroth-yl-login .zeroth-more-options[open] > summary {
  color: var(--z-yl-muted);
}

.zeroth-login-minimal .provider-google .zeroth-action {
  border-color: var(--z-login-panel-border);
  background: var(--z-login-panel);
  color: var(--z-login-text);
}

.zeroth-login-minimal .provider-google .zeroth-action:hover {
  border-color: var(--z-login-accent);
  color: var(--z-login-accent);
}

.zeroth-login-minimal .provider-google .zeroth-action[aria-disabled="true"] {
  cursor: not-allowed;
  opacity: 0.55;
}

.zeroth-nav {
  display: grid;
  align-content: start;
  gap: 3px;
}

.zeroth-nav a {
  border-radius: 6px;
  color: var(--z-sidebar-text);
  padding: 7px 9px;
  font-weight: 600;
}

.zeroth-nav a:hover {
  background: rgba(255, 255, 255, 0.08);
  color: #ffffff;
  text-decoration: none;
}

.zeroth-nav a[aria-current="page"] {
  background: var(--z-sidebar-active);
  color: #ffffff;
}

.zeroth-nav-section {
  margin: 13px 9px 5px;
  color: var(--z-sidebar-muted);
  font-size: 11px;
  font-weight: 800;
  text-transform: uppercase;
}

.zeroth-nav-section:first-child {
  margin-top: 0;
}

.zeroth-sidebar-footer {
  margin-top: 18px;
  border-top: 1px solid var(--z-sidebar-line);
  padding-top: 12px;
  color: var(--z-sidebar-muted);
  font-size: 12px;
  overflow-wrap: anywhere;
}

.zeroth-main {
  min-width: 0;
  padding: 18px 22px 28px;
}

.zeroth-topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  margin-bottom: 14px;
}

.zeroth-title {
  margin: 0;
  font-size: 21px;
  line-height: 1.2;
  letter-spacing: 0;
}

.zeroth-subtitle {
  margin-top: 3px;
  color: var(--z-muted);
  font-size: 13px;
}

.zeroth-grid {
  display: grid;
  grid-template-columns: minmax(320px, 0.9fr) minmax(380px, 1.35fr);
  gap: 14px;
  align-items: start;
}

.zeroth-stack {
  display: grid;
  gap: 14px;
}

.zeroth-overview-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(160px, 1fr));
  gap: 12px;
  margin-bottom: 14px;
}

.zeroth-metric {
  display: grid;
  gap: 4px;
  min-height: 92px;
  border: 1px solid var(--z-line);
  border-radius: 8px;
  background: #ffffff;
  padding: 14px;
}

.zeroth-metric-label {
  color: var(--z-muted);
  font-size: 12px;
  font-weight: 800;
  text-transform: uppercase;
}

.zeroth-metric-value {
  color: var(--z-ink);
  font-size: 28px;
  line-height: 1;
  font-weight: 800;
}

.zeroth-metric-meta {
  color: var(--z-muted);
  font-size: 12px;
}

.zeroth-panel {
  background: var(--z-panel);
  border: 1px solid var(--z-line);
  border-radius: 8px;
  overflow: hidden;
}

.zeroth-panel-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  min-height: 43px;
  padding: 10px 12px;
  border-bottom: 1px solid var(--z-line);
}

.zeroth-panel-title {
  margin: 0;
  font-size: 14px;
  font-weight: 700;
  letter-spacing: 0;
}

.zeroth-panel-body {
  padding: 12px;
}

.zeroth-provider-list,
.zeroth-row-list {
  display: grid;
}

.zeroth-provider,
.zeroth-row {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto;
  gap: 10px;
  align-items: center;
  padding: 10px 0;
  border-top: 1px solid var(--z-line);
}

.zeroth-provider:first-child,
.zeroth-row:first-child {
  border-top: 0;
}

.zeroth-provider-badge {
  display: inline-grid;
  place-items: center;
  width: 30px;
  height: 30px;
  border-radius: 6px;
  background: var(--z-bg);
  border: 1px solid var(--z-line);
  color: var(--z-ink);
  font-weight: 800;
}

.provider-apple .zeroth-provider-badge {
  background: #1f2328;
  border-color: #1f2328;
  color: #ffffff;
}

.provider-google .zeroth-provider-badge {
  background: #fff8c5;
  border-color: #f0db4f;
  color: #24292f;
}

.provider-spotify .zeroth-provider-badge {
  background: var(--z-green-soft);
  border-color: #aceebb;
  color: var(--z-green);
}

.zeroth-provider-name,
.zeroth-row-title {
  min-width: 0;
  overflow-wrap: anywhere;
  font-weight: 600;
}

.zeroth-provider-meta,
.zeroth-row-meta {
  min-width: 0;
  overflow-wrap: anywhere;
  color: var(--z-muted);
  font-size: 12px;
}

.zeroth-action {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 30px;
  min-width: 78px;
  border-radius: 6px;
  border: 1px solid var(--z-line-strong);
  background: #ffffff;
  color: var(--z-text);
  padding: 5px 9px;
  font-weight: 600;
  white-space: nowrap;
}

.zeroth-action:hover {
  border-color: var(--z-blue);
  color: var(--z-blue);
  text-decoration: none;
}

.zeroth-action[aria-disabled="true"],
.zeroth-action:disabled {
  border-color: var(--z-line);
  color: var(--z-muted);
  background: var(--z-bg);
  cursor: default;
}

.zeroth-action[aria-disabled="true"]:hover {
  border-color: var(--z-line);
  color: var(--z-muted);
}

.zeroth-primary {
  border-color: var(--z-blue);
  background: var(--z-blue);
  color: #ffffff;
}

.zeroth-primary:hover {
  color: #ffffff;
  background: #0550ae;
}

.zeroth-danger:hover {
  border-color: var(--z-red);
  color: var(--z-red);
}

.zeroth-status {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  border: 1px solid var(--z-line);
  border-radius: 999px;
  padding: 2px 8px;
  color: var(--z-muted);
  background: var(--z-bg);
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;
}

.zeroth-status-ok {
  border-color: #aceebb;
  color: var(--z-green);
  background: var(--z-green-soft);
}

.zeroth-status-warn {
  border-color: #ffd8b5;
  color: var(--z-orange);
  background: var(--z-orange-soft);
}

.zeroth-status-row {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 6px;
}

.zeroth-profile {
  display: grid;
  grid-template-columns: 58px minmax(0, 1fr);
  gap: 12px;
  align-items: center;
}

.zeroth-avatar {
  display: grid;
  place-items: center;
  width: 58px;
  height: 58px;
  border: 1px solid var(--z-line);
  border-radius: 8px;
  background: var(--z-bg);
  color: var(--z-muted);
  font-weight: 800;
  overflow: hidden;
}

.zeroth-avatar img {
  width: 100%;
  height: 100%;
  object-fit: cover;
}

.zeroth-avatar-hidden {
  display: none;
}

.zeroth-form {
  display: grid;
  gap: 10px;
}

.zeroth-field {
  display: grid;
  gap: 4px;
}

.zeroth-field label {
  font-size: 12px;
  font-weight: 700;
  color: var(--z-muted);
}

.zeroth-field input,
.zeroth-field textarea,
.zeroth-field select {
  width: 100%;
  min-height: 34px;
  border: 1px solid var(--z-line-strong);
  border-radius: 6px;
  background: #ffffff;
  color: var(--z-text);
  padding: 6px 8px;
  font: inherit;
}

.zeroth-field textarea {
  min-height: 86px;
  resize: vertical;
}

.zeroth-field input[type="checkbox"] {
  width: 16px;
  min-height: 16px;
  padding: 0;
}

.zeroth-checkbox-field {
  display: flex;
  align-items: center;
  gap: 8px;
}

.zeroth-field input:disabled,
.zeroth-field textarea:disabled,
.zeroth-field select:disabled {
  background: var(--z-bg);
  color: var(--z-muted);
}

.zeroth-form-actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 2px;
}

.zeroth-inline-form {
  display: inline-flex;
  margin: 0;
}

.zeroth-current-session {
  display: grid;
  gap: 10px;
  border: 1px solid var(--z-line);
  border-radius: 8px;
  background: var(--z-bg);
  padding: 12px;
}

.zeroth-table {
  width: 100%;
  border-collapse: collapse;
}

.zeroth-table th,
.zeroth-table td {
  border-top: 1px solid var(--z-line);
  padding: 8px 10px;
  text-align: left;
  vertical-align: middle;
}

.zeroth-table th {
  color: var(--z-muted);
  font-size: 12px;
  font-weight: 700;
}

.zeroth-table tr:first-child th {
  border-top: 0;
}

.zeroth-table td {
  overflow-wrap: anywhere;
}

.zeroth-wide {
  grid-template-columns: minmax(0, 1fr);
}

.zeroth-client-layout {
  display: grid;
  grid-template-columns: minmax(0, 1.35fr) minmax(320px, 0.75fr);
  gap: 14px;
  align-items: start;
}

.zeroth-client-layout:has(> aside[hidden]) {
  grid-template-columns: minmax(0, 1fr);
}

.zeroth-toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: end;
}

.zeroth-toolbar .zeroth-field {
  flex: 1 1 260px;
}

.zeroth-filter-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(130px, 1fr)) auto;
  gap: 8px;
  align-items: end;
}

.zeroth-message {
  min-height: 20px;
  color: var(--z-muted);
  font-size: 12px;
}

.zeroth-message[aria-invalid="true"] {
  color: var(--z-red);
}

.zeroth-code {
  font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
  font-size: 12px;
}

.zeroth-empty {
  color: var(--z-muted);
}

.zeroth-skip-link {
  position: absolute;
  left: -9999px;
  top: 8px;
  z-index: 100;
  border-radius: 6px;
  background: var(--z-ink);
  color: #ffffff;
  padding: 8px 12px;
  font-weight: 600;
}

.zeroth-skip-link:focus {
  left: 12px;
  text-decoration: none;
}

.zeroth-table-scroll {
  width: 100%;
  overflow-x: auto;
  overscroll-behavior-x: contain;
}

.zeroth-account-alert {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 14px;
  border: 1px solid #b6d7ff;
  border-left: 3px solid var(--z-blue);
  border-radius: 6px;
  background: #eef6ff;
  color: #174576;
  padding: 10px 14px;
  font-size: 13px;
}

.zeroth-account-alert[data-tone="error"] {
  border-color: #f0bdc0;
  border-left-color: var(--z-red);
  background: #fff3f3;
  color: #8b1a1f;
}

.zeroth-account-alert[data-tone="ok"] {
  border-color: #aceebb;
  border-left-color: var(--z-green);
  background: var(--z-green-soft);
  color: #115826;
}

.zeroth-danger-zone {
  border-color: #f0bdc0;
}

.zeroth-danger-zone .zeroth-panel-header {
  background: #fff8f8;
  border-bottom-color: #f0bdc0;
}

.zeroth-danger-zone .zeroth-panel-title {
  color: var(--z-red);
}

.zeroth-passkey-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.zeroth-passkey-rename {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.zeroth-passkey-rename input {
  width: 150px;
  min-height: 30px;
  border: 1px solid var(--z-line-strong);
  border-radius: 6px;
  padding: 4px 8px;
  font: inherit;
  font-size: 12px;
}

.zeroth-password-input-row {
  display: flex;
  gap: 6px;
  align-items: center;
}

.zeroth-password-input-row input {
  flex: 1 1 auto;
}

.zeroth-dialog {
  border: 1px solid var(--z-line);
  border-radius: 10px;
  width: min(520px, calc(100vw - 28px));
  padding: 0;
  max-height: 85vh;
  overflow: auto;
  color: var(--z-text);
  box-shadow: 0 20px 70px rgba(0, 0, 0, 0.22);
}

.zeroth-dialog::backdrop {
  background: rgba(17, 24, 39, 0.5);
}

.zeroth-dialog-body {
  display: grid;
  gap: 12px;
  padding: 16px;
}

.zeroth-dialog-message {
  margin: 0;
  color: var(--z-text);
  line-height: 1.5;
}

@media (max-width: 1120px) {
  .zeroth-shell {
    grid-template-columns: 1fr;
  }

  .zeroth-sidebar {
    position: static;
    height: auto;
    border-right: 0;
    border-bottom: 1px solid var(--z-sidebar-line);
  }

  .zeroth-main {
    padding: 16px 14px 24px;
  }

  .zeroth-nav {
    grid-template-columns: repeat(auto-fit, minmax(110px, 1fr));
  }

  .zeroth-grid {
    grid-template-columns: 1fr;
  }

  .zeroth-client-layout {
    grid-template-columns: 1fr;
  }

  .zeroth-overview-grid {
    grid-template-columns: 1fr;
  }

  .zeroth-yl-login .zeroth-main {
    grid-template-columns: minmax(260px, 0.8fr) minmax(340px, 1fr);
    gap: clamp(30px, 5vw, 58px);
    padding: clamp(30px, 5vw, 56px);
  }

  .zeroth-filter-grid {
    grid-template-columns: repeat(2, minmax(130px, 1fr));
  }
}

@media (max-width: 560px) {
  .zeroth-main {
    padding: 14px 12px 20px;
  }

  .zeroth-topbar,
  .zeroth-panel-header {
    align-items: flex-start;
    flex-direction: column;
  }

  .zeroth-provider,
  .zeroth-row {
    grid-template-columns: auto minmax(0, 1fr);
  }

  .zeroth-provider .zeroth-action,
  .zeroth-row .zeroth-action,
  .zeroth-row form {
    grid-column: 2;
    justify-self: start;
  }

  .zeroth-action {
    min-height: 40px;
  }

  .zeroth-table {
    display: block;
    overflow-x: auto;
  }

  .zeroth-filter-grid {
    grid-template-columns: 1fr;
  }

  .zeroth-login-actions {
    grid-template-columns: 1fr;
  }

  .zeroth-yl-login .zeroth-main {
    display: block;
    min-height: 100svh;
    padding: 24px 16px 28px;
  }

  .zeroth-yl-login .zeroth-login-intro {
    display: grid;
    grid-template-columns: 76px minmax(0, 1fr);
    column-gap: 18px;
    align-items: center;
    margin: 0 0 24px;
  }

  .zeroth-yl-login .zeroth-yl-app-icon {
    grid-row: 1 / span 2;
    width: 76px;
    margin: 0;
    box-shadow:
      0 3px 0 rgba(7, 7, 7, 0.9),
      0 16px 32px rgba(106, 0, 40, 0.2);
  }

  .zeroth-yl-login .zeroth-login-intro-mark {
    font-size: 40px;
  }

  .zeroth-yl-login .zeroth-login-intro-copy {
    margin: 7px 0 0;
    font-size: 16px;
  }

  .zeroth-yl-login .zeroth-login-card {
    border-radius: 22px;
  }

  .zeroth-yl-login .zeroth-login-card .zeroth-panel-header {
    padding: 24px 22px 2px;
  }

  .zeroth-yl-login .zeroth-login-card .zeroth-panel-body {
    padding: 20px 22px 24px;
  }
}

.zeroth-invite-input {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}

.zeroth-invite-input::placeholder {
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  letter-spacing: normal;
  text-transform: none;
}

.zeroth-login-actions.zeroth-login-stack {
  grid-template-columns: 1fr;
  gap: 12px;
}

.zeroth-invite-hint {
  display: block;
  margin-top: 2px;
  font-size: 12px;
  line-height: 1.4;
  color: var(--z-login-muted, var(--z-muted));
}

.zeroth-profile-invite-section {
  margin-top: 20px;
  padding-top: 18px;
  border-top: 1px solid var(--z-line);
  display: grid;
  gap: 12px;
}

.zeroth-unlocked-features {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}

.zeroth-feature-badge {
  display: inline-flex;
  align-items: center;
  padding: 3px 9px;
  border-radius: 999px;
  border: 1px solid var(--z-line);
  background: var(--z-bg);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 11px;
  font-weight: 600;
  color: var(--z-text);
}

@media (prefers-reduced-motion: reduce) {
  *,
  *::before,
  *::after {
    scroll-behavior: auto !important;
    transition-duration: 0.01ms !important;
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
  }
}
"#;

/// Runtime configuration needed to build Zeroth authorization and account links.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZerothUiConfig {
    pub issuer_base_url: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub max_age: Option<i32>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub return_to: Option<String>,
    pub csrf_token: Option<String>,
    pub link_identities: bool,
    pub provider_authorize_path: String,
    pub allow_local_login: bool,
    pub show_passkey_login: bool,
    pub show_magic_link_login: bool,
    pub show_magic_link_verification_code: bool,
    pub show_invite_code: bool,
    pub invite_code_required: bool,
}

impl ZerothUiConfig {
    pub fn new(
        issuer_base_url: impl Into<String>,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            issuer_base_url: issuer_base_url.into(),
            client_id: client_id.into(),
            redirect_uri: redirect_uri.into(),
            scope: "openid email profile".to_owned(),
            state: None,
            nonce: None,
            max_age: None,
            code_challenge: None,
            code_challenge_method: Some("S256".to_owned()),
            return_to: None,
            csrf_token: None,
            link_identities: true,
            provider_authorize_path: "/authorize".to_owned(),
            allow_local_login: true,
            show_passkey_login: false,
            show_magic_link_login: false,
            show_magic_link_verification_code: false,
            show_invite_code: false,
            invite_code_required: false,
        }
    }
}

/// Safe visual customization for the hosted login page.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ZerothUiTheme {
    pub brand_icon: Option<String>,
    pub login_style: Option<String>,
    pub header_background_from: Option<String>,
    pub header_background_to: Option<String>,
    pub header_text_color: Option<String>,
    pub page_background_from: Option<String>,
    pub page_background_to: Option<String>,
    pub panel_background: Option<String>,
    pub panel_border_color: Option<String>,
    pub text_color: Option<String>,
    pub muted_text_color: Option<String>,
    pub accent_color: Option<String>,
    pub accent_hover_color: Option<String>,
    pub accent_text_color: Option<String>,
    pub subtitle: Option<String>,
    pub tagline: Option<String>,
    pub wordmark_color: Option<String>,
    pub hide_more_options: bool,
}

impl ZerothUiTheme {
    fn uses_minimal_login(&self) -> bool {
        self.login_style
            .as_deref()
            .map(str::trim)
            .is_some_and(|value| value.eq_ignore_ascii_case("minimal"))
    }

    fn uses_branded_login(&self) -> bool {
        self.login_style
            .as_deref()
            .map(str::trim)
            .is_some_and(|value| value.eq_ignore_ascii_case("branded"))
    }

    fn uses_yl_vin_login(&self) -> bool {
        self.login_style
            .as_deref()
            .map(str::trim)
            .is_some_and(|value| value.eq_ignore_ascii_case("yl-vin"))
    }

    fn css(&self) -> String {
        let mut rules = Vec::new();
        for (property, configured_value) in [
            ("--z-login-header-from", &self.header_background_from),
            ("--z-login-header-to", &self.header_background_to),
            ("--z-login-header-text", &self.header_text_color),
            ("--z-login-page-from", &self.page_background_from),
            ("--z-login-page-to", &self.page_background_to),
            ("--z-login-panel", &self.panel_background),
            ("--z-login-panel-border", &self.panel_border_color),
            ("--z-login-text", &self.text_color),
            ("--z-login-muted", &self.muted_text_color),
            ("--z-login-accent", &self.accent_color),
            ("--z-login-accent-hover", &self.accent_hover_color),
            ("--z-login-accent-text", &self.accent_text_color),
            ("--z-login-wordmark", &self.wordmark_color),
        ] {
            if let Some(value) = configured_value.as_deref().and_then(normalized_hex_color) {
                rules.push(format!("{property}: {value};"));
            }
        }

        if rules.is_empty() {
            String::new()
        } else {
            format!(":root{{{}}}", rules.join(""))
        }
    }
}

/// Supported upstream provider family for default styling.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProviderKind {
    Apple,
    Google,
    Entra,
    Spotify,
    Custom,
}

/// UI row for a configured upstream provider.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderUi {
    pub id: String,
    pub label: String,
    pub kind: ProviderKind,
    pub connected: bool,
    pub enabled: bool,
}

impl ProviderUi {
    pub fn apple(connected: bool) -> Self {
        Self {
            id: well_known::APPLE.to_owned(),
            label: "Apple".to_owned(),
            kind: ProviderKind::Apple,
            connected,
            enabled: true,
        }
    }

    pub fn google(connected: bool) -> Self {
        Self {
            id: well_known::GOOGLE.to_owned(),
            label: "Google".to_owned(),
            kind: ProviderKind::Google,
            connected,
            enabled: true,
        }
    }

    pub fn entra(connected: bool) -> Self {
        Self {
            id: well_known::ENTRA.to_owned(),
            label: "Microsoft Entra".to_owned(),
            kind: ProviderKind::Entra,
            connected,
            enabled: true,
        }
    }

    pub fn google_workspace(connected: bool) -> Self {
        Self {
            id: well_known::GOOGLE_WORKSPACE.to_owned(),
            label: "Google Workspace".to_owned(),
            kind: ProviderKind::Google,
            connected,
            enabled: true,
        }
    }

    pub fn spotify(connected: bool) -> Self {
        Self {
            id: well_known::SPOTIFY.to_owned(),
            label: "Spotify".to_owned(),
            kind: ProviderKind::Spotify,
            connected,
            enabled: true,
        }
    }
}

/// Current user's profile data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileUi {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub picture_url: Option<String>,
}

/// Linked upstream identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityUi {
    pub provider_id: String,
    pub provider_subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub unlink_disabled: bool,
}

/// Browser session shown in the account UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionUi {
    pub id: String,
    pub client_id: Option<String>,
    pub current: bool,
    pub created_at: Option<String>,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub user_agent: Option<String>,
}

/// Registered WebAuthn passkey shown in the account UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasskeyUi {
    pub credential_id: String,
    pub label: Option<String>,
    pub transports: Vec<String>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: Option<String>,
    pub last_used_at: Option<String>,
}

/// OIDC application/client shown in the compact admin view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplicationUi {
    pub client_id: String,
    pub name: String,
    pub public_client: bool,
    pub redirect_uris: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub allowed_email_domains: Vec<String>,
}

/// Registered client row shown in the Zeroth management UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientAdminUi {
    pub client_id: String,
    pub name: String,
    pub confidential: bool,
    pub redirect_uris: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub allowed_email_domains: Vec<String>,
    pub enterprise_provider: Option<String>,
    pub issuer_token_audience: Option<String>,
    pub issuer_token_ttl_seconds: Option<i32>,
    pub account_sharing_mode: String,
    pub account_tenant_id: String,
    pub account_namespace: String,
    pub visible_login_methods: Vec<String>,
    pub disabled: bool,
    pub has_secret: bool,
    pub has_previous_secret: bool,
    pub previous_secret_expires_at: Option<String>,
}

/// Upstream provider readiness row shown in the Zeroth management UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderAdminUi {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub enabled: bool,
    pub client_id_configured: bool,
    pub client_secret_configured: bool,
    pub client_id_binding: String,
    pub secret_binding_sets: Vec<Vec<String>>,
    pub callback_url: String,
    pub web_domain: Option<String>,
    pub notes: Vec<String>,
    pub activation_requirements: Vec<String>,
    pub last_failure: Option<ProviderFailureAdminUi>,
}

/// Bounded provider failure evidence shown in the management UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderFailureAdminUi {
    pub event_type: String,
    pub created_at: String,
    pub code: Option<String>,
    pub description: Option<String>,
}

/// First-party/local auth method readiness row shown in the management UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalAuthAdminUi {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub credential_storage: String,
    pub delivery: String,
    pub delivery_status: Option<LocalAuthDeliveryAdminUi>,
    pub notes: Vec<String>,
}

/// Bounded delivery evidence for a local auth method.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalAuthDeliveryAdminUi {
    pub last_issue_at: Option<String>,
    pub last_sent_at: Option<String>,
    pub last_failed_at: Option<String>,
    pub last_error: Option<String>,
    pub last_error_detail: Option<String>,
}

/// User row shown in the Zeroth management UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserAdminUi {
    pub user_id: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub disabled: bool,
    pub admin: bool,
    pub identity_count: i32,
    pub active_session_count: i32,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

/// Audit event row shown in the Zeroth management UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventAdminUi {
    pub event_id: String,
    pub event_type: String,
    pub user_id: Option<String>,
    pub client_id: Option<String>,
    pub provider_id: Option<String>,
    pub created_at: Option<String>,
    pub details: Option<String>,
}

/// Tenant-scoped audit access. Export permission is granted separately.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantAuditReaderUi {
    pub user_id: String,
    pub can_export: bool,
}

/// Tenant settings contain references to deployment secrets, never secret values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantAdminUi {
    pub id: String,
    pub name: String,
    pub disabled: bool,
    pub client_ids: Vec<String>,
    pub audit_readers: Vec<TenantAuditReaderUi>,
    pub enterprise_provider: Option<String>,
    pub entra_tenant_id: Option<String>,
    pub google_workspace_domains: Vec<String>,
    pub oidc_client_id: Option<String>,
    pub client_secret_binding: Option<String>,
    pub connection_configured: bool,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub retention_days: Option<i32>,
}

/// Complete state for the Zeroth registered-client management UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientsAdminUiState {
    pub issuer_base_url: String,
    pub product_name: String,
    pub brand_icon: Option<String>,
    pub subtitle: Option<String>,
    pub admin_login_url: String,
    pub csrf_token: Option<String>,
    pub clients: Vec<ClientAdminUi>,
    pub providers: Vec<ProviderAdminUi>,
    pub local_auth: Vec<LocalAuthAdminUi>,
    pub users: Vec<UserAdminUi>,
    pub events: Vec<EventAdminUi>,
    pub tenants: Vec<TenantAdminUi>,
    pub service_clients: Vec<ServiceClientAdminUi>,
    pub invites: Vec<InviteCodeAdminUi>,
    pub invite_location_stats: Vec<InviteLocationStatUi>,
    pub invite_codes_enabled: bool,
    pub invite_code_required: bool,
    pub initial_section: String,
}

impl ClientsAdminUiState {
    pub fn new(issuer_base_url: impl Into<String>) -> Self {
        let issuer_base_url = issuer_base_url.into();
        let admin_login_url = hosted_login_url(&issuer_base_url, "/admin");
        Self {
            issuer_base_url,
            product_name: "Zeroth".to_owned(),
            brand_icon: None,
            subtitle: None,
            admin_login_url,
            csrf_token: None,
            clients: Vec::new(),
            providers: Vec::new(),
            local_auth: Vec::new(),
            users: Vec::new(),
            events: Vec::new(),
            tenants: Vec::new(),
            service_clients: Vec::new(),
            invites: Vec::new(),
            invite_location_stats: Vec::new(),
            invite_codes_enabled: false,
            invite_code_required: false,
            initial_section: "#overview".to_owned(),
        }
    }

    pub fn with_product_name(mut self, product_name: impl Into<String>) -> Self {
        self.product_name = product_name.into();
        self
    }

    pub fn with_brand_icon(mut self, brand_icon: Option<String>) -> Self {
        self.brand_icon = brand_icon;
        self
    }

    pub fn with_subtitle(mut self, subtitle: Option<String>) -> Self {
        self.subtitle = subtitle;
        self
    }

    pub fn with_admin_login_url(mut self, admin_login_url: impl Into<String>) -> Self {
        self.admin_login_url = admin_login_url.into();
        self
    }

    pub fn with_csrf_token(mut self, csrf_token: Option<String>) -> Self {
        self.csrf_token = csrf_token;
        self
    }
}

/// Tenant management uses the same deployment administration shell.
pub type TenantsAdminUiState = ClientsAdminUiState;

/// Service identities use the same deployment administration shell.
pub type ServiceClientsAdminUiState = ClientsAdminUiState;

/// Invite code management uses the same deployment administration shell.
pub type InvitesAdminUiState = ClientsAdminUiState;

/// Complete state for the default Zeroth UI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZerothUiState {
    pub config: ZerothUiConfig,
    pub product_name: String,
    pub theme: ZerothUiTheme,
    pub profile: Option<ProfileUi>,
    pub show_admin_link: bool,
    pub has_password: bool,
    pub passkeys: Vec<PasskeyUi>,
    pub providers: Vec<ProviderUi>,
    pub identities: Vec<IdentityUi>,
    pub sessions: Vec<SessionUi>,
    pub applications: Vec<ApplicationUi>,
    pub unlocked_features: Vec<String>,
}

impl ZerothUiState {
    pub fn new(config: ZerothUiConfig) -> Self {
        Self {
            config,
            product_name: "Zeroth".to_owned(),
            theme: ZerothUiTheme::default(),
            profile: None,
            show_admin_link: true,
            has_password: false,
            passkeys: Vec::new(),
            providers: vec![
                ProviderUi::apple(false),
                ProviderUi::google(false),
                ProviderUi::spotify(false),
            ],
            identities: Vec::new(),
            sessions: Vec::new(),
            applications: Vec::new(),
            unlocked_features: Vec::new(),
        }
    }

    pub fn with_product_name(mut self, product_name: impl Into<String>) -> Self {
        self.product_name = product_name.into();
        self
    }

    pub fn with_theme(mut self, theme: ZerothUiTheme) -> Self {
        self.theme = theme;
        self
    }
}

/// Builds the provider-specific Zeroth authorization URL.
pub fn provider_authorize_url(config: &ZerothUiConfig, provider_id: &str) -> String {
    build_provider_authorize_url(config, provider_id).unwrap_or_else(|| "#".to_owned())
}

/// Builds the provider-specific Zeroth identity-link URL for signed-in users.
pub fn provider_link_url(config: &ZerothUiConfig, provider_id: &str) -> String {
    build_provider_link_url(config, provider_id).unwrap_or_else(|| "#".to_owned())
}

/// Renders the default Zeroth UI body as server-side HTML.
pub fn render_account_html(state: ZerothUiState) -> String {
    if state.profile.is_none() && state.config.allow_local_login && state.theme.uses_yl_vin_login()
    {
        return render_yl_vin_login_html(&state);
    }
    view! { <AccountApp state=state /> }.to_html()
}

/// Renders a complete HTML document with the default Zeroth stylesheet.
pub fn render_account_document(state: ZerothUiState) -> String {
    if state.profile.is_none() && state.config.allow_local_login && state.theme.uses_yl_vin_login()
    {
        let favicon = state
            .theme
            .brand_icon
            .as_deref()
            .map(escape_text)
            .unwrap_or_else(|| "/favicon.svg".to_owned());
        return format!(
            concat!(
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
                "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
                "<meta name=\"theme-color\" content=\"#f5f5f7\">",
                "<link rel=\"icon\" href=\"{}\">",
                "<title>Sign in</title><link rel=\"stylesheet\" href=\"/yl-login.css\"></head>",
                "<body>{}<script src=\"/yl-login.js\" defer></script></body></html>"
            ),
            favicon,
            render_yl_vin_login_html(&state),
        );
    }

    let title = escape_text(&state.product_name);
    let favicon = state
        .theme
        .brand_icon
        .as_deref()
        .map(escape_text)
        .unwrap_or_else(|| "/favicon.svg".to_owned());
    let theme_css = state.theme.css();
    let theme_style = if theme_css.is_empty() {
        String::new()
    } else {
        format!("<style>{theme_css}</style>")
    };
    let html = render_account_html(state);
    format!(
        concat!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
            "<link rel=\"icon\" href=\"{}\">",
            "<title>{}</title><link rel=\"stylesheet\" href=\"/ui.css\">{}</head>",
            "<body>{}<script src=\"/profile-menu.js\" defer></script><script src=\"/ui.js\" defer></script></body></html>"
        ),
        favicon, title, theme_style, html
    )
}

fn render_yl_vin_login_html(state: &ZerothUiState) -> String {
    let config = &state.config;
    let icon = state
        .theme
        .brand_icon
        .as_deref()
        .map(|src| {
            format!(
                "<img class=\"yl-login-icon\" src=\"{}\" alt=\"\">",
                escape_text(src)
            )
        })
        .unwrap_or_default();

    let apple = state
        .providers
        .iter()
        .find(|provider| provider.id == well_known::APPLE && provider.enabled)
        .map(|provider| {
            let href = provider_authorize_url(config, &provider.id);
            format!(
                concat!(
                    "<a class=\"yl-login-apple\" href=\"{}\" aria-label=\"Sign in with Apple\">",
                    "<img src=\"https://appleid.cdn-apple.com/appleid/button?height=48&amp;width=375&amp;color=black&amp;border=false&amp;type=sign-in&amp;border_radius=8&amp;scale=2&amp;locale=en_GB\" ",
                    "width=\"375\" height=\"48\" alt=\"\"></a>"
                ),
                escape_text(&href)
            )
        })
        .unwrap_or_default();

    let email = config
        .show_magic_link_login
        .then(|| {
            let action = endpoint_url(config, "/magic-links");
            let return_to = config
                .return_to
                .as_deref()
                .unwrap_or(&config.redirect_uri);
            let waiting_copy = if config.show_magic_link_verification_code {
                "Check your email and click the sign-in link, or enter the 6-digit code below."
            } else {
                "Check your email and tap the sign-in link on any device — this page will sign you in automatically."
            };
            let code_form_html = if config.show_magic_link_verification_code {
                concat!(
                    "<form id=\"zeroth-magic-link-code-form\" class=\"yl-login-code-form\">",
                    "<label for=\"zeroth-magic-code\">Verification code</label>",
                    "<input id=\"zeroth-magic-code\" name=\"code\" type=\"text\" inputmode=\"numeric\" autocomplete=\"one-time-code\" maxlength=\"7\" placeholder=\"000 000\" required>",
                    "<button type=\"submit\">Verify code</button></form>"
                )
            } else {
                ""
            };
            let invite_field_html = if config.show_invite_code || config.invite_code_required {
                let placeholder = if config.invite_code_required {
                    "Invite code (new accounts)"
                } else {
                    "Invite code (optional)"
                };
                format!(
                    concat!(
                        "<label for=\"zeroth-invite-code\">Invite code</label>",
                        "<input id=\"zeroth-invite-code\" class=\"yl-login-invite-input\" name=\"inviteCode\" type=\"text\" autocomplete=\"off\" autocapitalize=\"characters\" spellcheck=\"false\" maxlength=\"36\" placeholder=\"{}\">"
                    ),
                    placeholder
                )
            } else {
                String::new()
            };
            format!(
                concat!(
                    "<div id=\"zeroth-yl-alert\" class=\"yl-login-alert\" role=\"alert\" hidden></div>",
                    "<form id=\"zeroth-magic-link-form\" class=\"yl-login-email\" method=\"post\" action=\"{}\">",
                    "<input type=\"hidden\" name=\"clientId\" value=\"{}\">",
                    "<input type=\"hidden\" name=\"returnTo\" value=\"{}\">",
                    "<label for=\"zeroth-magic-email\">Email</label>",
                    "<input id=\"zeroth-magic-email\" name=\"email\" type=\"email\" autocomplete=\"email\" inputmode=\"email\" placeholder=\"Email\" required>",
                    "{}",
                    "<button type=\"submit\">Continue with email</button></form>",
                    "<div id=\"zeroth-magic-link-waiting\" class=\"yl-login-waiting\" hidden>",
                    "<p role=\"status\" aria-live=\"polite\">{}</p>",
                    "{}",
                    "<button id=\"zeroth-magic-link-reset\" class=\"yl-login-reset\" type=\"button\">Use a different email</button></div>"
                ),
                escape_text(&action),
                escape_text(&config.client_id),
                escape_text(return_to),
                invite_field_html,
                waiting_copy,
                code_form_html
            )
        })
        .unwrap_or_default();

    format!(
        "<main class=\"yl-login\" aria-label=\"Sign in\"><div class=\"yl-login-inner\">{icon}{apple}{email}</div></main>"
    )
}

/// Stylesheet for the Zeroth administration surface.
pub const ZEROTH_CLIENTS_ADMIN_CSS: &str = include_str!("admin.css");

/// Renders the registered-client management UI body as server-side HTML.
pub fn render_clients_admin_html(state: ClientsAdminUiState) -> String {
    view! { <ClientsAdminApp state=state /> }.to_html()
}

/// Renders a complete registered-client management document.
pub fn render_clients_admin_document(state: ClientsAdminUiState) -> String {
    format!(
        concat!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
            "<link rel=\"icon\" href=\"/favicon.svg\" type=\"image/svg+xml\">",
            "<title>{} Administration</title><link rel=\"stylesheet\" href=\"/ui.css\"><link rel=\"stylesheet\" href=\"/admin.css\"></head>",
            "<body>{}<script src=\"/profile-menu.js\" defer></script><script src=\"/admin.js\" defer></script></body></html>"
        ),
        escape_text(&state.product_name),
        render_clients_admin_html(state),
    )
}

/// Renders tenant settings with the tenant section selected on first load.
pub fn render_tenants_admin_document(mut state: TenantsAdminUiState) -> String {
    state.initial_section = "#tenants".to_owned();
    render_clients_admin_document(state)
}

/// Renders machine identity management with its section selected on first load.
pub fn render_service_clients_admin_document(mut state: ServiceClientsAdminUiState) -> String {
    state.initial_section = "#service-clients".to_owned();
    render_clients_admin_document(state)
}

/// Renders invite code management with its section selected on first load.
pub fn render_invites_admin_document(mut state: InvitesAdminUiState) -> String {
    state.initial_section = "#invites".to_owned();
    render_clients_admin_document(state)
}

/// Default Leptos account/login surface.
#[component]
pub fn AccountApp(state: ZerothUiState) -> impl IntoView {
    let ZerothUiState {
        config,
        product_name,
        theme,
        profile,
        show_admin_link,
        has_password,
        passkeys,
        providers,
        identities,
        sessions,
        applications,
        unlocked_features,
    } = state;

    let signed_in = profile.is_some();
    let profile_email_value = profile.as_ref().and_then(|profile| profile.email.clone());
    let profile_name = profile
        .as_ref()
        .and_then(|profile| profile.display_name.clone())
        .or_else(|| profile_email_value.clone())
        .unwrap_or_else(|| "Not signed in".to_owned());
    let profile_email = profile_email_value.unwrap_or_else(|| "No email".to_owned());
    let profile_subject = profile
        .as_ref()
        .map(|profile| profile.sub.clone())
        .unwrap_or_else(|| "-".to_owned());
    let profile_picture = profile
        .as_ref()
        .and_then(|profile| profile.picture_url.clone())
        .unwrap_or_default();
    let email_verified = profile
        .as_ref()
        .map(|profile| profile.email_verified)
        .unwrap_or(false);
    let email_status = if email_verified {
        "Verified".to_owned()
    } else {
        "Unverified".to_owned()
    };
    let email_status_class = if email_verified {
        "zeroth-status zeroth-status-ok"
    } else {
        "zeroth-status zeroth-status-warn"
    };
    let avatar_initial = avatar_initial(&profile_name);
    let avatar_image_class = if profile_picture.is_empty() {
        "zeroth-avatar-hidden"
    } else {
        ""
    };
    let avatar_src = if profile_picture.is_empty() {
        TRANSPARENT_PIXEL_DATA_URI.to_owned()
    } else {
        profile_picture.clone()
    };
    let avatar_text_class = if profile_picture.is_empty() {
        ""
    } else {
        "zeroth-avatar-hidden"
    };
    let account_url = endpoint_url(&config, "/account");
    let admin_url = endpoint_url(&config, "/admin");
    let login_url = endpoint_url(&config, "/login");
    let profile_action = endpoint_url(&config, "/profile");
    let logout_action = endpoint_url(&config, "/logout");
    let sessions_action = endpoint_url(&config, "/sessions");
    let sessions_others_action = {
        let separator = if sessions_action.contains('?') { '&' } else { '?' };
        format!("{sessions_action}{separator}scope=others")
    };
    let passkeys_action = endpoint_url(&config, "/passkeys");
    let password_change_action = endpoint_url(&config, "/password/change");
    let delete_account_action = endpoint_url(&config, "/account");
    let invite_redeem_action = endpoint_url(&config, "/invites/redeem");
    let show_invite_field = config.show_invite_code || config.invite_code_required;
    let invite_field_label = if config.invite_code_required {
        "Invite code (required for new accounts)"
    } else {
        "Invite code (optional)"
    };
    let invite_field_hint = if config.invite_code_required {
        "Enter your invite code to create a new account. Existing accounts can leave this blank."
    } else {
        "Optional — leave blank to continue, or enter a code to unlock extra features."
    };
    let magic_actions_class = if show_invite_field {
        "zeroth-login-actions zeroth-login-stack"
    } else {
        "zeroth-login-actions"
    };
    let has_unlocked_features = !unlocked_features.is_empty();
    let unlocked_feature_badges = unlocked_features
        .into_iter()
        .map(|feat| view! { <span class="zeroth-feature-badge">{feat}</span> })
        .collect_view();
    let csrf_token = config.csrf_token.clone().unwrap_or_default();
    let signed_in_account_mode = signed_in && config.link_identities;
    let signed_in_login_flow = signed_in && !config.link_identities;
    let login_mode = !signed_in;
    let uses_yl_vin_login = login_mode && config.allow_local_login && theme.uses_yl_vin_login();
    let uses_branded_login = login_mode && theme.uses_branded_login();
    let uses_minimal_login = login_mode && theme.uses_minimal_login();
    let shell_class = if uses_yl_vin_login {
        "zeroth-shell zeroth-login-mode zeroth-yl-login"
    } else if uses_branded_login {
        "zeroth-shell zeroth-login-mode zeroth-login-branded"
    } else if uses_minimal_login {
        "zeroth-shell zeroth-login-mode zeroth-login-minimal"
    } else if login_mode {
        "zeroth-shell zeroth-login-mode"
    } else {
        "zeroth-shell"
    };
    let signed_in_nav_class = if signed_in {
        "zeroth-nav"
    } else {
        "zeroth-nav zeroth-hidden"
    };
    let signed_out_nav_class = if signed_in {
        "zeroth-nav zeroth-hidden"
    } else {
        "zeroth-nav"
    };
    let account_panel_class = if login_mode {
        "zeroth-panel zeroth-hidden"
    } else {
        "zeroth-panel"
    };
    let danger_panel_class = if login_mode {
        "zeroth-panel zeroth-danger-zone zeroth-hidden"
    } else {
        "zeroth-panel zeroth-danger-zone"
    };
    let login_panel_class = if login_mode {
        "zeroth-panel zeroth-login-card"
    } else {
        "zeroth-panel"
    };
    let login_client_status_class = if login_mode {
        "zeroth-status zeroth-hidden"
    } else {
        "zeroth-status"
    };
    let account_actions_class = if signed_in {
        "zeroth-status-row"
    } else {
        "zeroth-status-row zeroth-hidden"
    };
    let login_intro_copy = config
        .return_to
        .as_deref()
        .and_then(|return_to| Url::parse(return_to).ok())
        .is_some_and(|return_to| return_to.path().starts_with("/admin"))
        .then_some("Continue to the release dashboard.")
        .unwrap_or("Sign in to cut, drop, and play records.");
    let login_intro = if uses_yl_vin_login {
        let icon = theme.brand_icon.clone();
        let accessible_name = product_name.clone();
        Some(
            view! {
                <div class="zeroth-login-intro">
                    {icon.map(|src| view! {
                        <img class="zeroth-yl-app-icon" src=src alt=accessible_name />
                    })}
                    <span class="zeroth-login-intro-mark">"yl.vin"</span>
                    <p class="zeroth-login-intro-copy">{login_intro_copy}</p>
                </div>
            }
            .into_any(),
        )
    } else if uses_branded_login {
        let icon = theme.brand_icon.clone();
        let wordmark = product_name.clone();
        let subtitle = theme.subtitle.clone();
        Some(
            view! {
                <div class="zeroth-login-intro">
                    <div class="zeroth-branded-lockup">
                        {icon.map(|src| view! { <img class="zeroth-branded-icon" src=src alt="" /> })}
                        <span class="zeroth-branded-wordmark">{wordmark}</span>
                    </div>
                    {subtitle.map(|sub| view! { <span class="zeroth-branded-subtitle">{sub}</span> })}
                </div>
            }
            .into_any(),
        )
    } else if uses_minimal_login {
        let icon = theme.brand_icon.clone();
        let accessible_name = product_name.clone();
        Some(
            view! {
                <div class="zeroth-login-intro">
                    {icon.map(|src| view! { <img src=src alt=accessible_name /> })}
                </div>
            }
            .into_any(),
        )
    } else {
        None
    };
    let has_providers = !providers.is_empty();
    let provider_list_class = if signed_in_login_flow || !has_providers {
        "zeroth-provider-list zeroth-hidden"
    } else {
        "zeroth-provider-list"
    };
    let continue_session_class = if signed_in_login_flow {
        "zeroth-current-session"
    } else {
        "zeroth-current-session zeroth-hidden"
    };
    let login_panel_title = if signed_in_account_mode {
        "Sign-in methods"
    } else if signed_in_login_flow {
        "Continue"
    } else {
        "Sign in"
    };
    let login_panel_id = if signed_in_account_mode {
        "security"
    } else {
        "login"
    };
    let login_return_to = config
        .return_to
        .clone()
        .unwrap_or(config.redirect_uri.clone());
    let password_login_action = endpoint_url(&config, "/password/login");
    let password_reset_request_action = endpoint_url(&config, "/password/reset/request");
    let magic_link_action = endpoint_url(&config, "/magic-links");
    let wallet_challenge_action = endpoint_url(&config, "/wallet/challenge");
    let wallet_verify_action = endpoint_url(&config, "/wallet/verify");
    let has_other_sessions = sessions.iter().any(|session| !session.current);
    let has_identities = !identities.is_empty();
    let has_sessions = !sessions.is_empty();
    let has_applications = !applications.is_empty();
    let has_passkeys = !passkeys.is_empty();
    let passkey_count_label = format!("{} saved", passkeys.len());
    let password_status_label = if has_password { "Configured" } else { "Not set" };
    let password_submit_label = if has_password { "Update password" } else { "Set password" };
    let show_admin_attr = if show_admin_link { "true" } else { "false" };
    let hide_more_options = theme.hide_more_options;
    let login_tagline = (login_mode).then(|| theme.tagline.clone()).flatten();
    let show_email_divider = has_providers || !hide_more_options;
    let provider_rows = providers
        .into_iter()
        .map(|provider| provider_row(&config, provider, signed_in))
        .collect_view();
    let identity_rows = identities
        .into_iter()
        .map(|identity| identity_row(&config, identity, csrf_token.clone()))
        .collect_view();
    let session_rows = sessions
        .into_iter()
        .map(|session| session_row(&logout_action, &sessions_action, &csrf_token, session))
        .collect_view();
    let passkey_rows = passkeys
        .into_iter()
        .map(|passkey| passkey_row(&passkeys_action, &csrf_token, passkey))
        .collect_view();
    let application_rows = applications.into_iter().map(application_row).collect_view();
    let magic_link_submit_label = if uses_branded_login {
        "Continue with Magic Link"
    } else {
        "Continue"
    };
    let show_magic_link_verification_code = config.show_magic_link_verification_code;
    let magic_link_waiting_copy = if show_magic_link_verification_code {
        "Check your email — click the link to sign in, or enter the 6-digit verification code below."
    } else {
        "Check your email and tap the sign-in link on any device — this page will sign you in automatically."
    };
    let magic_link_section = (!signed_in && config.allow_local_login && config.show_magic_link_login).then(|| {
        view! {
            <div class="zeroth-auth-group">
                {show_email_divider.then(|| view! { <div class="zeroth-divider">"Continue with email"</div> })}
                {login_tagline.clone().map(|copy| view! { <p class="zeroth-login-tagline">{copy}</p> })}
                <form id="zeroth-magic-link-form" class="zeroth-form zeroth-login-form" method="post" action=magic_link_action.clone() data-zeroth-local-auth="magic-link">
                    <input type="hidden" name="clientId" value=config.client_id.clone() />
                    <input type="hidden" name="returnTo" value=login_return_to.clone() />
                    <div class=magic_actions_class>
                        <div class="zeroth-field">
                            <label for="zeroth-magic-email">"Email"</label>
                            <input id="zeroth-magic-email" name="email" type="email" autocomplete="username webauthn" placeholder="you@example.com" required=true />
                        </div>
                        {show_invite_field.then(|| view! {
                            <div class="zeroth-field">
                                <label for="zeroth-invite-code">{invite_field_label}</label>
                                <input
                                    id="zeroth-invite-code"
                                    class="zeroth-invite-input"
                                    name="inviteCode"
                                    type="text"
                                    autocomplete="off"
                                    autocapitalize="characters"
                                    spellcheck="false"
                                    maxlength="36"
                                    placeholder="XXXX-XXXX"
                                />
                                <small class="zeroth-invite-hint">{invite_field_hint}</small>
                            </div>
                        })}
                        <button class="zeroth-action zeroth-primary" type="submit">{magic_link_submit_label}</button>
                    </div>
                </form>
                <div id="zeroth-magic-link-waiting" hidden=true class="zeroth-magic-waiting">
                    <p id="zeroth-magic-link-waiting-text" class="zeroth-row-meta" role="status" aria-live="polite" data-default-text=magic_link_waiting_copy>{magic_link_waiting_copy}</p>
                    {show_magic_link_verification_code.then(|| view! {
                        <form id="zeroth-magic-link-code-form" class="zeroth-form zeroth-magic-code-form" data-zeroth-magic-code="true">
                            <div class="zeroth-field">
                                <label for="zeroth-magic-code">"Verification code"</label>
                                <input id="zeroth-magic-code" class="zeroth-code-input" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="000 000" required=true />
                            </div>
                            <button id="zeroth-magic-link-code-submit" class="zeroth-action zeroth-primary" type="submit">"Verify code"</button>
                        </form>
                    })}
                    <button id="zeroth-magic-link-reset" class="zeroth-action" type="button">"Use a different email"</button>
                </div>
            </div>
        }
    });
    let login_passkey_section = (!signed_in && config.allow_local_login && config.show_passkey_login).then(|| {
        view! {
            <div>
                <div class="zeroth-divider">"Passkey"</div>
                <div class="zeroth-login-actions">
                    <div>
                        <div class="zeroth-row-title">"Use Face ID or Touch ID"</div>
                        <div class="zeroth-row-meta" id="zeroth-account-passkey-status" role="status" aria-live="polite">"Ready"</div>
                    </div>
                    <button
                        class="zeroth-action"
                        id="zeroth-account-passkey-login"
                        type="button"
                        data-client-id=config.client_id.clone()
                        data-return-to=login_return_to.clone()
                    >
                        "Use passkey"
                    </button>
                </div>
            </div>
        }
    });
    let more_options_section = (!signed_in && config.allow_local_login && !hide_more_options).then(|| {
        view! {
            <details class="zeroth-more-options">
                <summary>"More options"</summary>
                {login_passkey_section}
                <div class="zeroth-auth-group">
                    <div class="zeroth-divider">"Wallet"</div>
                    <div class="zeroth-login-actions">
                        <div>
                            <div class="zeroth-row-title">"Connect an existing wallet"</div>
                            <div class="zeroth-row-meta" id="zeroth-wallet-status" role="status" aria-live="polite">"MetaMask, Coinbase Wallet, Rabby"</div>
                        </div>
                        <button
                            class="zeroth-action"
                            id="zeroth-wallet-login"
                            type="button"
                            data-client-id=config.client_id.clone()
                            data-return-to=login_return_to.clone()
                            data-challenge-url=wallet_challenge_action
                            data-verify-url=wallet_verify_action
                        >
                            "Connect wallet"
                        </button>
                    </div>
                </div>
                <div class="zeroth-auth-group">
                    <div class="zeroth-divider">"Email and password"</div>
                    <form class="zeroth-form zeroth-login-form" method="post" action=password_login_action data-zeroth-local-auth="password-login">
                        <input type="hidden" name="clientId" value=config.client_id.clone() />
                        <input type="hidden" name="returnTo" value=login_return_to.clone() />
                        <div class="zeroth-field">
                            <label for="zeroth-login-email">"Email"</label>
                            <input id="zeroth-login-email" name="email" type="email" autocomplete="username webauthn" required=true />
                        </div>
                        <div class="zeroth-login-actions">
                            <div class="zeroth-field">
                                <label for="zeroth-login-password">"Password"</label>
                                <div class="zeroth-password-input-row">
                                    <input id="zeroth-login-password" name="password" type="password" autocomplete="current-password" required=true />
                                    <button class="zeroth-action" type="button" data-zeroth-toggle-password="zeroth-login-password" aria-label="Show password">"Show"</button>
                                </div>
                            </div>
                            <button class="zeroth-action zeroth-primary" type="submit">"Sign in"</button>
                        </div>
                    </form>
                    <details class="zeroth-forgot-password">
                        <summary class="zeroth-row-meta">"Forgot password?"</summary>
                        <form id="zeroth-password-reset-request-form" class="zeroth-form" method="post" action=password_reset_request_action>
                            <div class="zeroth-login-actions">
                                <div class="zeroth-field">
                                    <label for="zeroth-reset-email">"Account email"</label>
                                    <input id="zeroth-reset-email" name="email" type="email" autocomplete="email" placeholder="you@example.com" required=true />
                                </div>
                                <button class="zeroth-action" type="submit">"Send reset link"</button>
                            </div>
                        </form>
                    </details>
                </div>
            </details>
        }
    });

    let sidebar_brand_icon = theme.brand_icon.clone();
    let sidebar_brand_subtitle = theme
        .subtitle
        .clone()
        .unwrap_or_else(|| "Identity".to_owned());

    view! {
        <div class=shell_class>
            <a class="zeroth-skip-link" href="#zeroth-main">"Skip to main content"</a>
            <aside class="zeroth-sidebar">
                <div class="zeroth-brand">
                    {match sidebar_brand_icon {
                        Some(src) => view! {
                            <img class="zeroth-mark zeroth-mark-img" src=src alt="" />
                        }.into_any(),
                        None => view! {
                            <span class="zeroth-mark">"Z"</span>
                        }.into_any(),
                    }}
                    <span class="zeroth-brand-text">
                        <span class="zeroth-brand-name">{product_name.clone()}</span>
                        <span class="zeroth-brand-subtitle">{sidebar_brand_subtitle}</span>
                    </span>
                </div>
                <nav class=signed_out_nav_class aria-label="Sign in sections" data-zeroth-section-nav="true" data-zeroth-default-section="#login">
                    <a href="#login" aria-current="page">"Login"</a>
                </nav>
                <nav class=signed_in_nav_class aria-label="Account sections" data-zeroth-section-nav="true" data-zeroth-default-section="#profile">
                    <div class="zeroth-nav-section">"Account"</div>
                    <a href="#profile" aria-current="page">"Profile"</a>
                    <a href="#security">"Sign-in methods"</a>
                    <a href="#passkeys">"Passkeys"</a>
                    <a href="#password">"Password"</a>
                    <a href="#identities">"Identities"</a>
                    <a href="#sessions">"Sessions"</a>
                    <a href="#applications">"Applications"</a>
                    <a href="#danger">"Delete account"</a>
                    {show_admin_link.then(|| view! {
                        <div class="zeroth-nav-section">"Manage"</div>
                        <a href=admin_url.clone()>"Admin"</a>
                    })}
                </nav>
                <div class="zeroth-sidebar-footer">
                    {config.issuer_base_url.clone()}
                </div>
            </aside>

            <main id="zeroth-main" class="zeroth-main">
                <header class="zeroth-topbar">
                    <div>
                        <h1 class="zeroth-title">{product_name}</h1>
                        <div class="zeroth-subtitle">{config.issuer_base_url.clone()}</div>
                    </div>
                    <div class=account_actions_class>
                        <div
                            data-zeroth-profile-menu="true"
                            data-issuer=config.issuer_base_url.clone()
                            data-client-id=config.client_id.clone()
                            data-return-to=login_return_to.clone()
                            data-account-url=account_url
                            data-admin-url=admin_url
                            data-login-url=login_url.clone()
                            data-logout-url=logout_action.clone()
                            data-csrf-token=csrf_token.clone()
                            data-signed-out-url=login_url.clone()
                            data-show-admin=show_admin_attr
                        ></div>
                    </div>
                </header>

                <div id="zeroth-account-alert" class="zeroth-account-alert" role="alert" aria-live="assertive" hidden=true data-login-url=login_url.clone()></div>

                {login_intro}

                <div class="zeroth-grid">
                    <div class="zeroth-stack">
                        <section id=login_panel_id class=login_panel_class>
                            <div class="zeroth-panel-header">
                                <h2 class="zeroth-panel-title">{login_panel_title}</h2>
                                <span class=login_client_status_class>{config.client_id.clone()}</span>
                            </div>
                            <div class="zeroth-panel-body zeroth-local-auth">
                                <div class=continue_session_class>
                                    <div>
                                        <div class="zeroth-row-title">{profile_name.clone()}</div>
                                        <div class="zeroth-row-meta">{profile_email.clone()}</div>
                                    </div>
                                    <div class="zeroth-form-actions">
                                        <form class="zeroth-inline-form" method="post" action=logout_action.clone() data-zeroth-method="POST">
                                            <input type="hidden" name="_csrf" value=csrf_token.clone() />
                                            <button class="zeroth-action" type="submit">"Sign out"</button>
                                        </form>
                                        <a class="zeroth-action zeroth-primary" href=login_return_to.clone()>"Continue"</a>
                                    </div>
                                </div>

                                {magic_link_section}
                                <div class=provider_list_class>{provider_rows}</div>
                                {more_options_section}
                            </div>
                        </section>

                        {signed_in.then(|| view! {
                            <section id="passkeys" class="zeroth-panel">
                                <div class="zeroth-panel-header">
                                    <h2 class="zeroth-panel-title">"Passkeys"</h2>
                                    <span class="zeroth-status">{passkey_count_label}</span>
                                </div>
                                <div class="zeroth-panel-body zeroth-stack">
                                    <div class="zeroth-row-list">
                                        {has_passkeys.then_some(passkey_rows)}
                                        {(!has_passkeys).then(|| view! {
                                            <p class="zeroth-row-meta zeroth-empty">"No passkeys registered yet. Add one below for passwordless sign-in."</p>
                                        })}
                                    </div>
                                    <form class="zeroth-form zeroth-passkey-register-form" id="zeroth-account-passkey-register-form">
                                        <input type="hidden" name="clientId" value=config.client_id.clone() />
                                        <input type="hidden" name="returnTo" value=login_return_to.clone() />
                                        <input type="hidden" name="_csrf" value=csrf_token.clone() />
                                        <div class="zeroth-login-actions">
                                            <div class="zeroth-field">
                                                <label for="zeroth-account-passkey-label">"New passkey name"</label>
                                                <input id="zeroth-account-passkey-label" name="label" type="text" autocomplete="off" placeholder="e.g. MacBook Touch ID" />
                                            </div>
                                            <button class="zeroth-action zeroth-primary" type="submit">"Add passkey"</button>
                                        </div>
                                        <div class="zeroth-row-meta" id="zeroth-account-passkey-status" role="status" aria-live="polite">"Ready"</div>
                                    </form>
                                </div>
                            </section>

                            <section id="password" class="zeroth-panel">
                                <div class="zeroth-panel-header">
                                    <h2 class="zeroth-panel-title">"Password"</h2>
                                    <span class="zeroth-status">{password_status_label}</span>
                                </div>
                                <div class="zeroth-panel-body">
                                    <form id="zeroth-password-change-form" class="zeroth-form" method="post" action=password_change_action>
                                        <input type="hidden" name="_csrf" value=csrf_token.clone() />
                                        {has_password.then(|| view! {
                                            <div class="zeroth-field">
                                                <label for="zeroth-current-password">"Current password"</label>
                                                <div class="zeroth-password-input-row">
                                                    <input id="zeroth-current-password" name="currentPassword" type="password" autocomplete="current-password" required=true />
                                                    <button class="zeroth-action" type="button" data-zeroth-toggle-password="zeroth-current-password" aria-label="Show current password">"Show"</button>
                                                </div>
                                            </div>
                                        })}
                                        <div class="zeroth-field">
                                            <label for="zeroth-new-password">"New password"</label>
                                            <div class="zeroth-password-input-row">
                                                <input id="zeroth-new-password" name="newPassword" type="password" autocomplete="new-password" minlength="15" required=true />
                                                <button class="zeroth-action" type="button" data-zeroth-toggle-password="zeroth-new-password" aria-label="Show new password">"Show"</button>
                                            </div>
                                            <small class="zeroth-row-meta">"Use at least 15 characters. Saving a new password signs out all other active sessions."</small>
                                        </div>
                                        <div class="zeroth-field">
                                            <label for="zeroth-confirm-new-password">"Confirm new password"</label>
                                            <input id="zeroth-confirm-new-password" name="confirmNewPassword" type="password" autocomplete="new-password" minlength="15" required=true />
                                        </div>
                                        <div class="zeroth-form-actions">
                                            <button class="zeroth-action zeroth-primary" type="submit">{password_submit_label}</button>
                                        </div>
                                    </form>
                                </div>
                            </section>
                        })}

                        <section id="sessions" class=account_panel_class>
                            <div class="zeroth-panel-header">
                                <h2 class="zeroth-panel-title">"Sessions"</h2>
                                <div class="zeroth-status-row">
                                    {has_other_sessions.then(|| view! {
                                        <form class="zeroth-inline-form" method="post" action=sessions_others_action data-zeroth-method="DELETE">
                                            <input type="hidden" name="_csrf" value=csrf_token.clone() />
                                            <button class="zeroth-action zeroth-danger" type="submit">"Sign out other sessions"</button>
                                        </form>
                                    })}
                                    <span class="zeroth-status">{profile_subject.clone()}</span>
                                </div>
                            </div>
                            <div class="zeroth-panel-body">
                                <div class="zeroth-row-list">
                                    {has_sessions.then_some(session_rows)}
                                    {(!has_sessions).then(|| view! {
                                        <p class="zeroth-row-meta zeroth-empty">"No active sessions."</p>
                                    })}
                                </div>
                            </div>
                        </section>
                    </div>

                    <div class="zeroth-stack">
                        <section id="profile" class=account_panel_class>
                            <div class="zeroth-panel-header">
                                <h2 class="zeroth-panel-title">"Profile"</h2>
                                <span class=email_status_class>{email_status}</span>
                            </div>
                            <div class="zeroth-panel-body zeroth-stack">
                                <div class="zeroth-profile">
                                    <div class="zeroth-avatar">
                                        <img class=avatar_image_class src=avatar_src alt="" />
                                        <span class=avatar_text_class>{avatar_initial}</span>
                                    </div>
                                    <div>
                                        <div class="zeroth-row-title">{profile_name.clone()}</div>
                                        <div class="zeroth-row-meta">{profile_email.clone()}</div>
                                        <div class="zeroth-row-meta">{profile_subject}</div>
                                    </div>
                                </div>

                                <form class="zeroth-form" method="post" action=profile_action data-zeroth-method="PATCH">
                                    <input type="hidden" name="_csrf" value=csrf_token.clone() />
                                    <div class="zeroth-field">
                                        <label for="zeroth-profile-name">"Display name"</label>
                                        <input id="zeroth-profile-name" name="displayName" value=profile_name disabled=!signed_in />
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-profile-picture">"Picture URL"</label>
                                        <input id="zeroth-profile-picture" name="pictureUrl" value=profile_picture disabled=!signed_in />
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-profile-email">"Email"</label>
                                        <input id="zeroth-profile-email" name="email" value=profile_email disabled=true />
                                    </div>
                                    <div class="zeroth-form-actions">
                                        <button class="zeroth-action zeroth-primary" type="submit" disabled=!signed_in>"Save profile"</button>
                                    </div>
                                </form>
                                {(signed_in && (show_invite_field || has_unlocked_features)).then(|| view! {
                                    <div class="zeroth-profile-invite-section">
                                        {has_unlocked_features.then(|| view! {
                                            <div class="zeroth-unlocked-features">
                                                <span class="zeroth-row-meta">"Unlocked features:"</span>
                                                {unlocked_feature_badges}
                                            </div>
                                        })}
                                        {show_invite_field.then(|| view! {
                                            <form id="zeroth-invite-redeem-form" class="zeroth-form" method="post" action=invite_redeem_action.clone()>
                                                <input type="hidden" name="_csrf" value=csrf_token.clone() />
                                                <div class="zeroth-login-actions">
                                                    <div class="zeroth-field">
                                                        <label for="zeroth-account-invite-code">"Redeem invite code"</label>
                                                        <input
                                                            id="zeroth-account-invite-code"
                                                            class="zeroth-invite-input"
                                                            name="code"
                                                            type="text"
                                                            autocomplete="off"
                                                            autocapitalize="characters"
                                                            spellcheck="false"
                                                            maxlength="36"
                                                            placeholder="XXXX-XXXX"
                                                            required=true
                                                        />
                                                    </div>
                                                    <button class="zeroth-action" type="submit">"Redeem code"</button>
                                                </div>
                                            </form>
                                        })}
                                    </div>
                                })}
                            </div>
                        </section>

                        <section id="identities" class=account_panel_class>
                            <div class="zeroth-panel-header">
                                <h2 class="zeroth-panel-title">"Identities"</h2>
                                <span class="zeroth-status">"Linked providers"</span>
                            </div>
                            <div class="zeroth-panel-body">
                                <div class="zeroth-row-list">
                                    {has_identities.then_some(identity_rows)}
                                    {(!has_identities).then(|| view! {
                                        <p class="zeroth-row-meta zeroth-empty">"No linked identities found."</p>
                                    })}
                                </div>
                            </div>
                        </section>

                        <section id="applications" class=account_panel_class>
                            <div class="zeroth-panel-header">
                                <h2 class="zeroth-panel-title">"Applications"</h2>
                                <span class="zeroth-status">"OIDC"</span>
                            </div>
                            <div class="zeroth-table-scroll">
                                <table class="zeroth-table">
                                    <thead>
                                        <tr>
                                            <th>"Client"</th>
                                            <th>"Type"</th>
                                            <th>"Redirect URIs"</th>
                                            <th>"Origins"</th>
                                            <th>"Email domains"</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {has_applications.then_some(application_rows)}
                                        {(!has_applications).then(|| view! {
                                            <tr><td colspan="5" class="zeroth-empty">"No applications associated with this session."</td></tr>
                                        })}
                                    </tbody>
                                </table>
                            </div>
                        </section>

                        <section id="danger" class=danger_panel_class>
                            <div class="zeroth-panel-header">
                                <h2 class="zeroth-panel-title">"Danger zone"</h2>
                                <span class="zeroth-status zeroth-status-warn">"Permanent"</span>
                            </div>
                            <div class="zeroth-panel-body zeroth-stack">
                                <p class="zeroth-row-meta">"Deleting your account permanently removes your profile, passkeys, linked identities, and active sessions. This cannot be undone."</p>
                                <div class="zeroth-form-actions">
                                    <button id="zeroth-delete-account-open" class="zeroth-action zeroth-danger" type="button" disabled=!signed_in>"Delete account"</button>
                                </div>
                            </div>
                        </section>
                    </div>
                </div>

                {signed_in.then(|| view! {
                    <dialog id="zeroth-delete-account-dialog" class="zeroth-dialog" aria-labelledby="zeroth-delete-account-title">
                        <div class="zeroth-panel-header">
                            <h2 id="zeroth-delete-account-title" class="zeroth-panel-title">"Confirm account deletion"</h2>
                        </div>
                        <form id="zeroth-delete-account-form" class="zeroth-dialog-body" method="post" action=delete_account_action>
                            <input type="hidden" name="_csrf" value=csrf_token.clone() />
                            <p class="zeroth-dialog-message">"This permanently deletes your account, passkeys, linked sign-in methods, and active sessions. Type DELETE below to confirm."</p>
                            <div class="zeroth-field">
                                <label for="zeroth-delete-account-confirm">"Type DELETE to confirm"</label>
                                <input id="zeroth-delete-account-confirm" name="confirmation" type="text" autocomplete="off" required=true />
                            </div>
                            <div class="zeroth-form-actions">
                                <button id="zeroth-delete-account-cancel" class="zeroth-action" type="button">"Cancel"</button>
                                <button id="zeroth-delete-account-submit" class="zeroth-action zeroth-danger" type="submit">"Permanently delete account"</button>
                            </div>
                        </form>
                    </dialog>
                })}
            </main>
        </div>
    }
}

/// Default Zeroth registered-client management surface.
#[component]
pub fn ClientsAdminApp(state: ClientsAdminUiState) -> impl IntoView {
    let ClientsAdminUiState {
        issuer_base_url,
        product_name,
        brand_icon,
        subtitle,
        admin_login_url,
        csrf_token,
        clients,
        providers,
        local_auth,
        users,
        events,
        tenants,
        service_clients,
        invites,
        invite_location_stats,
        invite_codes_enabled,
        invite_code_required,
        initial_section,
    } = state;
    let client_count = clients.len().to_string();
    let user_count = users.len().to_string();
    let event_count = events.len().to_string();
    let active_invite_count = invites
        .iter()
        .filter(|invite| invite.status.eq_ignore_ascii_case("active"))
        .count()
        .to_string();
    let user_count_label = format!("{user_count} users");
    let event_count_label = format!("{event_count} events");
    let client_count_label = format!("{client_count} clients");
    let ready_provider_count = providers
        .iter()
        .filter(|provider| provider.enabled)
        .count()
        .to_string();
    let login_method_count = local_auth
        .iter()
        .filter(|method| method.enabled)
        .count()
        .to_string();
    let provider_rows = providers.into_iter().map(provider_admin_row).collect_view();
    let local_auth_rows = local_auth
        .into_iter()
        .map(local_auth_admin_row)
        .collect_view();
    let tenant_options = tenants
        .iter()
        .map(|tenant| {
            view! {
                <option value=tenant.id.clone()>{tenant.name.clone()}</option>
            }
        })
        .collect_view();
    let service_client_tenants = tenants.clone();
    let invite_clients = clients.clone();
    let tenant_rows = tenants.into_iter().map(tenant_admin_row).collect_view();
    let user_rows = users.into_iter().map(user_admin_row).collect_view();
    let event_rows = events.into_iter().map(event_admin_row).collect_view();
    let client_rows = clients.into_iter().map(client_admin_row).collect_view();
    let tenant_callback_url = format!("{}/oauth2/callback", issuer_base_url.trim_end_matches('/'));
    let tenant_initial = initial_section == "#tenants";
    let service_clients_initial = initial_section == "#service-clients";
    let clients_initial = initial_section == "#clients";
    let invites_initial = initial_section == "#invites";
    let initial_title = if tenant_initial {
        "Tenants"
    } else if service_clients_initial {
        "Service clients"
    } else if clients_initial {
        "Applications"
    } else if invites_initial {
        "Invites"
    } else {
        "Overview"
    };

    view! {
        <div class="zeroth-shell zeroth-admin">
            <a class="zeroth-skip-link" href="#zeroth-main">"Skip to main content"</a>
            <aside class="zeroth-sidebar">
                <div class="zeroth-brand">
                    {match brand_icon {
                        Some(src) => view! {
                            <img class="zeroth-mark zeroth-mark-img" src=src alt="" />
                        }.into_any(),
                        None => view! {
                            <span class="zeroth-mark">"Z"</span>
                        }.into_any(),
                    }}
                    <span class="zeroth-brand-text">
                        <span class="zeroth-brand-name">{product_name.clone()}</span>
                        <span class="zeroth-brand-subtitle">
                            {subtitle.unwrap_or_else(|| "Identity administration".to_owned())}
                        </span>
                    </span>
                </div>
                <nav class="zeroth-nav" aria-label="Management sections" data-zeroth-section-nav="true" data-zeroth-tabs="true" data-zeroth-default-section=initial_section>
                    <div class="zeroth-nav-section">"Workspace"</div>
                    <a href="#overview" aria-current=(!tenant_initial && !service_clients_initial && !clients_initial && !invites_initial).then_some("page")>"Overview"</a>
                    <div class="zeroth-nav-section">"User Management"</div>
                    <a href="#users">"Users"</a>
                    <a href="#invites" aria-current=invites_initial.then_some("page")>"Invites"</a>
                    <a href="#tenants" aria-current=tenant_initial.then_some("page")>"Tenants"</a>
                    <div class="zeroth-nav-section">"Applications"</div>
                    <a href="#clients" aria-current=clients_initial.then_some("page")>"Applications"</a>
                    <a href="#service-clients" aria-current=service_clients_initial.then_some("page")>"Service clients"</a>
                    <div class="zeroth-nav-section">"Authentication"</div>
                    <a href="#providers">"Connections"</a>
                    <a href="#local-auth">"Login methods"</a>
                    <div class="zeroth-nav-section">"Monitoring"</div>
                    <a href="#events">"Audit history"</a>
                    <a href="#database">"System"</a>
                    <div class="zeroth-nav-section">"Account"</div>
                    <a href="/account">"My account"</a>
                </nav>
                <div class="zeroth-sidebar-footer">
                    {issuer_base_url.clone()}
                </div>
            </aside>

            <main id="zeroth-main" class="zeroth-main">
                <header class="zeroth-topbar">
                    <div>
                        <h1 class="zeroth-title" id="zeroth-page-title">{initial_title}</h1>
                        <div class="zeroth-subtitle" id="zeroth-admin-issuer">{issuer_base_url.clone()}</div>
                    </div>
                    <div class="zeroth-status-row">
                        <span class="zeroth-status" id="zeroth-user-count">{user_count_label}</span>
                        <span class="zeroth-status" id="zeroth-event-count">{event_count_label}</span>
                        <span class="zeroth-status" id="zeroth-client-count">{client_count_label}</span>
                        <div
                            data-zeroth-profile-menu="true"
                            data-issuer=issuer_base_url.clone()
                            data-account-url="/account"
                            data-admin-url="/admin"
                            data-login-url="/login"
                            data-logout-url="/logout"
                            data-csrf-token=csrf_token.unwrap_or_default()
                            data-signed-out-url="/login"
                            data-show-admin="false"
                        ></div>
                    </div>
                </header>

                <div class="zeroth-message zeroth-admin-notice" id="zeroth-admin-message" role="status" aria-live="polite"></div>

                <section id="overview" class="zeroth-overview-grid" aria-label="Overview">
                    <div class="zeroth-metric">
                        <div class="zeroth-metric-label">"Users"</div>
                        <div class="zeroth-metric-value" id="zeroth-metric-users">{user_count}</div>
                        <div class="zeroth-metric-meta">"Recently loaded deployment accounts"</div>
                    </div>
                    <div class="zeroth-metric">
                        <div class="zeroth-metric-label">"Applications"</div>
                        <div class="zeroth-metric-value" id="zeroth-metric-clients">{client_count}</div>
                        <div class="zeroth-metric-meta">"Registered OIDC clients"</div>
                    </div>
                    <div class="zeroth-metric">
                        <div class="zeroth-metric-label">"Connections"</div>
                        <div class="zeroth-metric-value" id="zeroth-metric-providers">{ready_provider_count}</div>
                        <div class="zeroth-metric-meta">"Configured deployment providers"</div>
                    </div>
                    <div class="zeroth-metric">
                        <div class="zeroth-metric-label">"Login methods"</div>
                        <div class="zeroth-metric-value" id="zeroth-metric-local-auth">{login_method_count}</div>
                        <div class="zeroth-metric-meta">"Enabled local methods"</div>
                    </div>
                    <div class="zeroth-metric">
                        <div class="zeroth-metric-label">"Events"</div>
                        <div class="zeroth-metric-value" id="zeroth-metric-events">{event_count}</div>
                        <div class="zeroth-metric-meta">"Recent audit entries"</div>
                    </div>
                    <div class="zeroth-metric">
                        <div class="zeroth-metric-label">"Invite codes"</div>
                        <div class="zeroth-metric-value" id="zeroth-metric-invites">{active_invite_count}</div>
                        <div class="zeroth-metric-meta">"Active codes with location tracking"</div>
                    </div>
                </section>

                <div class="zeroth-client-layout">
                    <div class="zeroth-stack">
                        <section class="zeroth-panel" data-zeroth-panel-for="#overview">
                            <div class="zeroth-panel-header">
                                <h2 class="zeroth-panel-title">"Admin access"</h2>
                                <span class="zeroth-status" id="zeroth-admin-status">"Checking session"</span>
                            </div>
                            <div class="zeroth-panel-body">
                                <p class="zeroth-help">"Use your administrator session to manage this deployment."</p>
                                <a class="zeroth-action" href=admin_login_url>"Sign in as administrator"</a>
                                <details class="zeroth-advanced"><summary>"Operator recovery: bootstrap token"</summary>
                                <form class="zeroth-toolbar" id="zeroth-admin-token-form">
                                    <div class="zeroth-field">
                                        <label for="zeroth-admin-token">"Bootstrap token"</label>
                                        <input id="zeroth-admin-token" name="token" type="password" autocomplete="off" />
                                    </div>
                                    <button class="zeroth-action zeroth-primary" type="submit">"Connect"</button>
                                    <button class="zeroth-action" id="zeroth-admin-clear" type="button">"Clear"</button>
                                </form></details>
                            </div>
                        </section>

                        <section class="zeroth-panel" data-zeroth-panel-for="#overview">
                            <div class="zeroth-panel-header">
                                <h2 class="zeroth-panel-title">"Admin passkey"</h2>
                                <span class="zeroth-status" id="zeroth-passkey-status" role="status" aria-live="polite">"Ready"</span>
                            </div>
                            <div class="zeroth-panel-body zeroth-stack">
                                <form class="zeroth-form" id="zeroth-passkey-register-form">
                                    <div class="zeroth-field">
                                        <label for="zeroth-passkey-email">"Email"</label>
                                        <input id="zeroth-passkey-email" name="email" type="email" autocomplete="email" />
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-passkey-display-name">"Name"</label>
                                        <input id="zeroth-passkey-display-name" name="displayName" type="text" autocomplete="name" />
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-passkey-label">"Label"</label>
                                        <input id="zeroth-passkey-label" name="label" type="text" autocomplete="off" />
                                    </div>
                                    <div class="zeroth-form-actions">
                                        <button class="zeroth-action" id="zeroth-passkey-login" type="button">"Sign in"</button>
                                        <button class="zeroth-action zeroth-primary" type="submit">"Register"</button>
                                    </div>
                                </form>
                            </div>
                        </section>

                        <section id="database" class="zeroth-panel">
                            <div class="zeroth-panel-header">
                                <h2 class="zeroth-panel-title">"Database & keys"</h2>
                                <div class="zeroth-status-row">
                                    <span class="zeroth-status" id="zeroth-db-status">"Unknown"</span>
                                    <span class="zeroth-status" id="zeroth-db-client-count">"0 clients"</span>
                                    <button class="zeroth-action zeroth-primary" id="zeroth-db-ensure" type="button" hidden=true>"Apply migrations"</button>
                                    <button class="zeroth-action" id="zeroth-db-cleanup" type="button">"Run cleanup"</button>
                                    <button class="zeroth-action" id="zeroth-db-refresh" type="button">"Refresh"</button>
                                </div>
                            </div>
                            <div id="zeroth-signing-keys" class="zeroth-panel-body" hidden=true></div>
                            <div class="zeroth-table-scroll"><table class="zeroth-table">
                                <thead>
                                    <tr>
                                        <th>"Item"</th>
                                        <th>"Type"</th>
                                        <th>"Status"</th>
                                    </tr>
                                </thead>
                                <tbody id="zeroth-db-status-rows"></tbody>
                            </table></div>
                        </section>

                        <section id="providers" class="zeroth-panel">
                            <div class="zeroth-panel-header">
                                <div><h2 class="zeroth-panel-title">"Providers"</h2><p class="zeroth-section-description">"Deployment connection configuration. Configuration presence does not prove a successful sign-in. Manage tenant corporate connections in Tenants."</p></div>
                                <button class="zeroth-action" id="zeroth-providers-refresh" type="button">"Refresh"</button>
                            </div>
                            <div class="zeroth-table-scroll"><table class="zeroth-table">
                                <thead>
                                    <tr>
                                        <th>"Provider"</th>
                                        <th>"Status"</th>
                                        <th>"Client ID"</th>
                                        <th>"Client secret"</th>
                                        <th>"Setup"</th>
                                        <th>"Last failure"</th>
                                        <th>"Notes"</th>
                                    </tr>
                                </thead>
                                <tbody id="zeroth-provider-rows">{provider_rows}</tbody>
                            </table></div>
                        </section>

                        <section id="local-auth" class="zeroth-panel">
                            <div class="zeroth-panel-header">
                                <h2 class="zeroth-panel-title">"Login methods"</h2>
                                <button class="zeroth-action" id="zeroth-local-auth-refresh" type="button">"Refresh"</button>
                            </div>
                            <div class="zeroth-table-scroll"><table class="zeroth-table">
                                <thead>
                                    <tr>
                                        <th>"Method"</th>
                                        <th>"Status"</th>
                                        <th>"Storage"</th>
                                        <th>"Delivery"</th>
                                        <th>"Evidence"</th>
                                        <th>"Notes"</th>
                                    </tr>
                                </thead>
                                <tbody id="zeroth-local-auth-rows">{local_auth_rows}</tbody>
                            </table></div>
                        </section>

                        <section id="users" class="zeroth-panel">
                            <div class="zeroth-panel-header">
                                <div><h2 class="zeroth-panel-title">"Users"</h2><p class="zeroth-section-description">"Review accounts, manage access, and inspect active sessions."</p></div>
                                <button class="zeroth-action" id="zeroth-users-refresh" type="button">"Refresh users"</button>
                            </div>
                            <form class="zeroth-panel-body zeroth-filter-grid" id="zeroth-users-filter-form" role="search">
                                <div class="zeroth-field"><label for="zeroth-user-search">"Search users"</label><input id="zeroth-user-search" name="search" type="search" placeholder="Name, email, or user ID" /></div>
                                <div class="zeroth-field"><label for="zeroth-user-tenant">"Tenant"</label><select id="zeroth-user-tenant" name="tenant_id"><option value="">"All tenants"</option>{tenant_options}</select></div>
                                <div class="zeroth-field"><label for="zeroth-user-status-filter">"Account status"</label><select id="zeroth-user-status-filter" name="status"><option value="">"All statuses"</option><option value="active">"Active"</option><option value="disabled">"Disabled"</option></select></div>
                                <div class="zeroth-field"><label for="zeroth-user-role-filter">"Deployment role"</label><select id="zeroth-user-role-filter" name="role"><option value="">"All roles"</option><option value="admin">"Administrator"</option><option value="member">"Member"</option></select></div>
                                <div class="zeroth-field" id="zeroth-user-tenant-access-field" hidden=true><label for="zeroth-user-tenant-access">"Tenant lifecycle access"</label><select id="zeroth-user-tenant-access" name="tenant_access"><option value="">"All lifecycle states"</option><option value="active">"Active membership"</option><option value="inactive">"Inactive"</option><option value="deleted">"Deleted"</option><option value="unprovisioned">"Not provisioned"</option><option value="stale">"Directory stale"</option><option value="unmanaged">"Not managed"</option><option value="tenant_disabled">"Tenant disabled"</option></select></div>
                            </form>
                            <div class="zeroth-list-summary" id="zeroth-users-summary" role="status">"Showing matching deployment users."</div>
                            <div class="zeroth-table-scroll"><table class="zeroth-table">
                                <thead><tr><th>"User"</th><th>"Account / tenant access"</th><th>"Deployment role"</th><th>"Identities"</th><th>"Sessions"</th><th>"Updated"</th><th>"Manage access"</th></tr></thead>
                                <tbody id="zeroth-user-rows">{user_rows}</tbody>
                            </table></div>
                            <div class="zeroth-pagination"><span id="zeroth-users-page-status" role="status">"Page 1"</span><div class="zeroth-actions"><button class="zeroth-action" id="zeroth-users-first" type="button" disabled=true>"First page"</button><button class="zeroth-action" id="zeroth-users-next" type="button" disabled=true>"More users →"</button></div></div>
                        </section>

                        <section id="tenants" class="zeroth-panel">
                            <div class="zeroth-panel-header">
                                <div><h2 class="zeroth-panel-title">"Tenants"</h2><p class="zeroth-section-description">"Connect each organization to its corporate identity provider and applications."</p></div>
                                <div class="zeroth-actions"><button class="zeroth-action" id="zeroth-tenants-refresh" type="button">"Refresh tenants"</button><button class="zeroth-action zeroth-primary" id="zeroth-tenant-new" type="button">"Add tenant"</button></div>
                            </div>
                            <div class="zeroth-table-scroll"><table class="zeroth-table"><thead><tr><th>"Organization"</th><th>"Corporate sign-in"</th><th>"Applications"</th><th>"Audit readers"</th><th>"Actions"</th></tr></thead><tbody id="zeroth-tenant-rows">{tenant_rows}</tbody></table></div>
                            <div class="zeroth-list-summary">"Tenant settings are managed by deployment administrators. Audit readers receive access only to their assigned tenant."</div>
                            <div class="zeroth-tenant-editor" id="zeroth-tenant-editor" hidden=true>
                                <div class="zeroth-panel-header"><div><h3 class="zeroth-panel-title" id="zeroth-tenant-editor-title">"Add tenant"</h3><p class="zeroth-section-description">"Save a draft now, then connect credentials when they are available."</p></div><button class="zeroth-action" id="zeroth-tenant-close" type="button">"Close editor"</button></div>
                                <form id="zeroth-tenant-form" class="zeroth-panel-body zeroth-settings-form">
                                    <fieldset><legend>"1. Organization"</legend><div class="zeroth-settings-fields">
                                        <div class="zeroth-field"><label for="zeroth-tenant-id">"Tenant ID"</label><input id="zeroth-tenant-id" name="id" required=true autocomplete="off" placeholder="acme" /><small>"Stable ID used to isolate accounts and audit history."</small></div>
                                        <div class="zeroth-field"><label for="zeroth-tenant-name">"Organization name"</label><input id="zeroth-tenant-name" name="name" required=true autocomplete="organization" placeholder="Acme Ltd" /></div>
                                    </div></fieldset>
                                    <fieldset><legend>"2. Corporate connection"</legend><p class="zeroth-help">"Each tenant supports one Microsoft Entra or Google Workspace connection. Personal Google accounts do not qualify."</p><div class="zeroth-settings-fields">
                                        <div class="zeroth-field"><label for="zeroth-tenant-provider">"Identity provider"</label><select id="zeroth-tenant-provider" name="enterpriseProvider"><option value="">"Choose later (draft)"</option><option value="entra">"Microsoft Entra"</option><option value="google_workspace">"Google Workspace"</option></select></div>
                                        <div class="zeroth-field" data-tenant-provider="entra"><label for="zeroth-tenant-entra">"Entra directory tenant ID"</label><input id="zeroth-tenant-entra" name="entraTenantId" autocomplete="off" placeholder="Directory tenant UUID" /></div>
                                        <div class="zeroth-field" data-tenant-provider="google_workspace"><label for="zeroth-tenant-domains">"Google Workspace domains"</label><textarea id="zeroth-tenant-domains" name="googleWorkspaceDomains" placeholder="acme.com" rows="3"></textarea><small>"One verified Workspace domain per line."</small></div>
                                        <div class="zeroth-field"><label for="zeroth-tenant-oidc-client">"Provider application client ID"</label><input id="zeroth-tenant-oidc-client" name="oidcClientId" autocomplete="off" /><small>"The public client ID from the provider application."</small></div>
                                        <div class="zeroth-field"><label for="zeroth-tenant-secret-binding">"Client secret environment binding"</label><input id="zeroth-tenant-secret-binding" name="clientSecretBinding" autocomplete="off" spellcheck="false" placeholder="TENANT_ACME_CLIENT_SECRET" /><small>"Enter the environment secret name. Never paste the secret value. An operator must configure this binding on the deployment."</small></div>
                                    </div><p class="zeroth-help">"Register this redirect URI in the provider application: "<code class="zeroth-code">{tenant_callback_url}</code></p><p class="zeroth-connection-note" id="zeroth-tenant-connection-status" role="status">"Awaiting provider settings and credentials."</p><a href="/admin/setup" target="_blank" rel="noopener">"Provider setup guide ↗"</a></fieldset>
                                    <fieldset><legend>"3. Application bindings"</legend><div class="zeroth-toolbar zeroth-binding-picker"><div class="zeroth-field"><label for="zeroth-tenant-client-picker">"Add a registered application"</label><select id="zeroth-tenant-client-picker"><option value="">"Choose an application"</option></select></div><button class="zeroth-action" id="zeroth-tenant-add-client" type="button">"Add binding"</button><a class="zeroth-action" href="#clients">"Manage applications"</a></div><div class="zeroth-field"><label for="zeroth-tenant-clients">"Application client IDs"</label><textarea id="zeroth-tenant-clients" name="clientIds" rows="3" placeholder="acme-portal"></textarea><small>"One registered client ID per line. Binding applies this tenant's account isolation and required corporate provider. Choose a provider before binding clients. Existing bindings cannot be removed; disable the application to withdraw access."</small></div></fieldset>
                                    <fieldset><legend>"4. Audit access and retention"</legend><div class="zeroth-settings-fields">
                                        <div class="zeroth-field"><label for="zeroth-tenant-readers">"Users who can read audit history"</label><textarea id="zeroth-tenant-readers" name="auditReaderIds" rows="3" placeholder="User ID, one per line"></textarea></div>
                                        <div class="zeroth-field"><label for="zeroth-tenant-exporters">"Users who can read and export"</label><textarea id="zeroth-tenant-exporters" name="auditExportReaderIds" rows="3" placeholder="User ID, one per line"></textarea><small>"Export permission includes read access. These grants do not give deployment administrator access."</small></div>
                                        <div class="zeroth-field"><label for="zeroth-tenant-retention">"Retention policy (days)"</label><input id="zeroth-tenant-retention" name="retentionDays" type="number" min="1" max="3650" placeholder="No tenant override" /><small>"Policy metadata only; automatic deletion is not enabled. Leave blank for no tenant override."</small></div>
                                    </div></fieldset>
                                    <div class="zeroth-form-footer"><label class="zeroth-checkbox-field"><input name="disabled" type="checkbox" />"Disable this tenant"</label><div class="zeroth-form-actions"><button class="zeroth-action" id="zeroth-tenant-cancel" type="button">"Cancel"</button><button class="zeroth-action zeroth-primary" type="submit">"Save tenant"</button></div></div>
                                </form>
                                <TenantProvisioningPanel />
                            </div>
                        </section>

                        <section id="events" class="zeroth-panel">
                            <div class="zeroth-panel-header"><div><h2 class="zeroth-panel-title">"Audit history"</h2><p class="zeroth-section-description">"Recorded activity, ordered newest first. Tenant scope comes from the stored event."</p></div><div class="zeroth-actions"><button class="zeroth-action" id="zeroth-events-refresh" type="button">"Latest events"</button><button class="zeroth-action" id="zeroth-events-export" type="button" disabled=true>"Export this page as CSV"</button></div></div>
                            <form class="zeroth-panel-body zeroth-audit-filter" id="zeroth-events-filter-form">
                                <div class="zeroth-filter-grid">
                                    <div class="zeroth-field"><label for="zeroth-event-org-filter">"Tenant ID"</label><input id="zeroth-event-org-filter" name="organization_id" autocomplete="off" placeholder="All deployment events" /></div>
                                    <div class="zeroth-field"><label for="zeroth-event-type-filter">"Event type"</label><input id="zeroth-event-type-filter" name="event_type" autocomplete="off" placeholder="e.g. user.disable" /></div>
                                    <div class="zeroth-field"><label for="zeroth-event-actor-filter">"Actor ID"</label><input id="zeroth-event-actor-filter" name="actor_id" autocomplete="off" /></div>
                                    <div class="zeroth-field"><label for="zeroth-event-outcome-filter">"Outcome"</label><select id="zeroth-event-outcome-filter" name="outcome"><option value="">"All outcomes"</option><option value="success">"Success"</option><option value="failure">"Failure"</option><option value="denied">"Denied"</option><option value="error">"Error"</option><option value="unknown">"Unknown (legacy)"</option></select></div>
                                </div>
                                <details class="zeroth-advanced"><summary>"Time range and more filters"</summary><div class="zeroth-filter-grid">
                                    <div class="zeroth-field"><label for="zeroth-event-from-filter">"Recorded from"</label><input id="zeroth-event-from-filter" name="from" type="datetime-local" /></div>
                                    <div class="zeroth-field"><label for="zeroth-event-until-filter">"Recorded before"</label><input id="zeroth-event-until-filter" name="until" type="datetime-local" /></div>
                                    <div class="zeroth-field"><label for="zeroth-event-target-filter">"Target ID"</label><input id="zeroth-event-target-filter" name="target_id" autocomplete="off" /></div>
                                    <div class="zeroth-field"><label for="zeroth-event-user-filter">"Subject user ID"</label><input id="zeroth-event-user-filter" name="user_id" autocomplete="off" /></div>
                                    <div class="zeroth-field"><label for="zeroth-event-client-filter">"Application client ID"</label><input id="zeroth-event-client-filter" name="client_id" autocomplete="off" /></div>
                                    <div class="zeroth-field"><label for="zeroth-event-provider-filter">"Provider ID"</label><input id="zeroth-event-provider-filter" name="provider_id" autocomplete="off" /></div>
                                </div><p class="zeroth-help">"Times use your browser's local timezone. The end time is exclusive. Legacy events may have no recorded actor or tenant."</p></details>
                                <div class="zeroth-form-footer"><div class="zeroth-field zeroth-page-size"><label for="zeroth-event-limit">"Events per page"</label><select id="zeroth-event-limit" name="limit"><option value="25">"25"</option><option value="50">"50"</option><option value="100">"100"</option></select></div><div class="zeroth-form-actions"><button class="zeroth-action" id="zeroth-events-filter-reset" type="button">"Clear filters"</button><button class="zeroth-action zeroth-primary" type="submit">"Apply filters"</button></div></div>
                            </form>
                            <div class="zeroth-table-scroll"><table class="zeroth-table"><thead><tr><th>"Recorded event"</th><th>"Actor / subject"</th><th>"Tenant / application"</th><th>"Outcome"</th><th>"Evidence"</th></tr></thead><tbody id="zeroth-event-rows">{event_rows}</tbody></table></div>
                            <div class="zeroth-pagination"><span id="zeroth-events-page-status" role="status">"Latest loaded events"</span><div class="zeroth-actions"><button class="zeroth-action" id="zeroth-events-latest" type="button">"Back to latest"</button><button class="zeroth-action" id="zeroth-events-next" type="button" disabled=true>"Older events →"</button></div></div>
                        </section>

                        <InvitesAdminPanel
                            invites=invites
                            location_stats=invite_location_stats
                            clients=invite_clients
                            invite_codes_enabled=invite_codes_enabled
                            invite_code_required=invite_code_required
                        />

                        <ServiceClientsAdminPanel clients=service_clients tenants=service_client_tenants />

                        <section id="clients" class="zeroth-panel">
                            <div class="zeroth-panel-header">
                                <h2 class="zeroth-panel-title">"Applications"</h2>
                                <div class="zeroth-actions">
                                    <button class="zeroth-action zeroth-primary" id="zeroth-client-new" type="button">"New application"</button>
                                    <button class="zeroth-action" id="zeroth-clients-refresh" type="button">"Refresh"</button>
                                </div>
                            </div>
                            <div class="zeroth-table-scroll"><table class="zeroth-table">
                                <thead>
                                    <tr>
                                        <th>"Client"</th>
                                        <th>"Type"</th>
                                        <th>"Status"</th>
                                        <th>"Redirect URIs"</th>
                                        <th>"Origins"</th>
                                        <th>"Email domains"</th>
                                        <th>"Enterprise sign-in"</th>
                                        <th>"Account"</th>
                                        <th>"Login"</th>
                                        <th>"Issuer token"</th>
                                        <th>"Actions"</th>
                                    </tr>
                                </thead>
                                <tbody id="zeroth-client-rows">{client_rows}</tbody>
                            </table></div>
                        </section>
                    </div>

                    <aside class="zeroth-stack" data-zeroth-panel-for="#clients">
                        <section class="zeroth-panel">
                            <div class="zeroth-panel-header">
                                <h2 class="zeroth-panel-title">"Client editor"</h2>
                                <span class="zeroth-status" id="zeroth-editor-mode">"New"</span>
                            </div>
                            <div class="zeroth-panel-body">
                                <form class="zeroth-form" id="zeroth-client-form">
                                    <div class="zeroth-field">
                                        <label for="zeroth-client-id">"Client ID"</label>
                                        <input id="zeroth-client-id" name="id" autocomplete="off" required=true />
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-client-name">"Name"</label>
                                        <input id="zeroth-client-name" name="name" autocomplete="off" required=true />
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-client-type">"Type"</label>
                                        <select id="zeroth-client-type" name="type">
                                            <option value="public">"Public"</option>
                                            <option value="confidential">"Confidential"</option>
                                        </select>
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-client-redirects">"Redirect URIs"</label>
                                        <textarea id="zeroth-client-redirects" name="redirectUris" spellcheck="false"></textarea>
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-client-origins">"Allowed origins"</label>
                                        <textarea id="zeroth-client-origins" name="allowedOrigins" spellcheck="false"></textarea>
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-client-email-domains">"Email domains"</label>
                                        <textarea id="zeroth-client-email-domains" name="allowedEmailDomains" spellcheck="false"></textarea>
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-client-account-sharing">"Account sharing"</label>
                                        <select id="zeroth-client-account-sharing" name="accountSharingMode">
                                            <option value="global">"Global"</option>
                                            <option value="tenant">"Tenant"</option>
                                            <option value="client">"Client"</option>
                                        </select>
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-client-enterprise-provider">"Required enterprise sign-in"</label>
                                        <select id="zeroth-client-enterprise-provider" name="enterpriseProvider">
                                            <option value="">"None"</option>
                                            <option value="entra">"Microsoft Entra"</option>
                                            <option value="google_workspace">"Google Workspace"</option>
                                        </select>
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-client-account-tenant">"Tenant ID"</label>
                                        <input id="zeroth-client-account-tenant" name="accountTenantId" autocomplete="off" />
                                    </div>
                                    <div class="zeroth-field">
                                        <label>"Visible login methods"</label>
                                        <div class="zeroth-checkbox-field">
                                            <input id="zeroth-client-show-passkey" name="visibleLoginMethods" value="passkey" type="checkbox" />
                                            <label for="zeroth-client-show-passkey">"Passkey"</label>
                                        </div>
                                        <div class="zeroth-checkbox-field">
                                            <input id="zeroth-client-show-magic-link" name="visibleLoginMethods" value="magic_link" type="checkbox" />
                                            <label for="zeroth-client-show-magic-link">"Magic link"</label>
                                        </div>
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-client-issuer-token-audience">"Issuer token audience"</label>
                                        <input id="zeroth-client-issuer-token-audience" name="issuerTokenAudience" autocomplete="off" />
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-client-issuer-token-ttl">"Issuer token TTL (seconds)"</label>
                                        <input id="zeroth-client-issuer-token-ttl" name="issuerTokenTtlSeconds" inputmode="numeric" autocomplete="off" />
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-client-secret">"Client secret"</label>
                                        <input id="zeroth-client-secret" name="clientSecret" type="password" autocomplete="new-password" />
                                        <small id="zeroth-client-previous-secret-note">"Leave blank to keep the current secret."</small>
                                    </div>
                                    <div class="zeroth-field">
                                        <label for="zeroth-client-secret-grace">"Secret rotation overlap"</label>
                                        <select id="zeroth-client-secret-grace" name="rotateSecretGraceSeconds">
                                            <option value="0">"Replace immediately (no overlap)"</option>
                                            <option value="3600">"Keep previous secret for 1 hour"</option>
                                            <option value="86400">"Keep previous secret for 24 hours"</option>
                                            <option value="604800">"Keep previous secret for 7 days"</option>
                                        </select>
                                    </div>
                                    <div class="zeroth-field zeroth-checkbox-field">
                                        <input id="zeroth-client-clear-previous-secret" name="clearPreviousSecret" type="checkbox" />
                                        <label for="zeroth-client-clear-previous-secret">"Revoke previous rotated secret now"</label>
                                    </div>
                                    <div class="zeroth-field zeroth-checkbox-field">
                                        <input id="zeroth-client-disabled" name="disabled" type="checkbox" />
                                        <label for="zeroth-client-disabled">"Disabled"</label>
                                    </div>
                                    <div class="zeroth-form-actions">
                                        <button class="zeroth-action" id="zeroth-client-reset" type="button">"Reset"</button>
                                        <button class="zeroth-action zeroth-primary" type="submit">"Save client"</button>
                                    </div>

                                </form>
                            </div>
                        </section>
                    </aside>
                </div>
                <dialog id="zeroth-user-detail" class="zeroth-dialog" aria-labelledby="zeroth-user-detail-title"><div class="zeroth-panel-header"><h2 class="zeroth-panel-title" id="zeroth-user-detail-title">"User details"</h2><form method="dialog"><button class="zeroth-action" type="submit" autofocus=true>"Close"</button></form></div><div class="zeroth-panel-body" id="zeroth-user-detail-body"></div></dialog>
                <dialog id="zeroth-confirm-dialog" class="zeroth-dialog" aria-labelledby="zeroth-confirm-dialog-title">
                    <div class="zeroth-panel-header">
                        <h2 class="zeroth-panel-title" id="zeroth-confirm-dialog-title">"Confirm action"</h2>
                    </div>
                    <form id="zeroth-confirm-dialog-form" class="zeroth-dialog-body" method="dialog">
                        <p class="zeroth-dialog-message" id="zeroth-confirm-dialog-message"></p>
                        <div class="zeroth-field" id="zeroth-confirm-dialog-input-wrap" hidden=true>
                            <label for="zeroth-confirm-dialog-input" id="zeroth-confirm-dialog-input-label">"Value"</label>
                            <input id="zeroth-confirm-dialog-input" type="text" autocomplete="off" />
                        </div>
                        <div class="zeroth-form-actions">
                            <button class="zeroth-action" id="zeroth-confirm-dialog-cancel" type="button">"Cancel"</button>
                            <button class="zeroth-action zeroth-primary" id="zeroth-confirm-dialog-ok" type="submit">"Confirm"</button>
                        </div>
                    </form>
                </dialog>
            </main>
        </div>
    }
}

fn provider_row(config: &ZerothUiConfig, provider: ProviderUi, signed_in: bool) -> impl IntoView {
    let linking = signed_in && config.link_identities;
    let login_mode = !signed_in && !config.link_identities;
    let action = if provider.connected && linking {
        "Connected".to_owned()
    } else if linking {
        "Link".to_owned()
    } else if login_mode {
        format!("Continue with {}", provider.label)
    } else {
        "Continue".to_owned()
    };
    let status = if provider.connected {
        "Connected"
    } else if provider.enabled {
        "Enabled"
    } else {
        "Disabled"
    };
    let class = format!(
        "zeroth-provider {}",
        provider_kind_class(&provider.kind, provider.connected)
    );
    let initial = provider_initial(&provider);
    let disabled = !provider.enabled || (provider.connected && linking);
    let csrf_token = config.csrf_token.clone().unwrap_or_default();
    let link_action = provider_link_url(config, &provider.id);
    let href = if provider.enabled {
        provider_authorize_url(config, &provider.id)
    } else {
        "#".to_owned()
    };

    let action_view = if linking {
        view! {
            <form method="post" action=link_action>
                <input type="hidden" name="_csrf" value=csrf_token />
                <button class="zeroth-action" type="submit" disabled=disabled>{action}</button>
            </form>
        }
        .into_any()
    } else if disabled {
        view! {
            <span class="zeroth-action" aria-disabled="true">{action}</span>
        }
        .into_any()
    } else {
        view! {
            <a class="zeroth-action" href=href>{action}</a>
        }
        .into_any()
    };

    view! {
        <div class=class>
            <span class="zeroth-provider-badge">{initial}</span>
            <div>
                <div class="zeroth-provider-name">{provider.label}</div>
                <div class="zeroth-provider-meta">{status}</div>
            </div>
            {action_view}
        </div>
    }
}

fn identity_row(
    config: &ZerothUiConfig,
    identity: IdentityUi,
    csrf_token: String,
) -> impl IntoView {
    let action = identity_action_url(config, &identity);
    let verification = if identity.email_verified {
        "Verified"
    } else {
        "Unverified"
    };
    let email = identity.email.unwrap_or_else(|| "No email".to_owned());
    let provider_label = match identity.provider_id.as_str() {
        "magic_link" => "Magic link".to_owned(),
        _ => identity.provider_id.clone(),
    };

    view! {
        <div class="zeroth-row">
            <span class="zeroth-provider-badge">{provider_initial_by_id(&identity.provider_id)}</span>
            <div>
                <div class="zeroth-row-title">{provider_label}</div>
                <div class="zeroth-row-meta">{identity.provider_subject}</div>
                <div class="zeroth-row-meta">{email} " · " {verification}</div>
            </div>
            <form method="post" action=action data-zeroth-method="DELETE">
                <input type="hidden" name="_csrf" value=csrf_token />
                <button class="zeroth-action zeroth-danger" type="submit" disabled=identity.unlink_disabled>"Unlink"</button>
            </form>
        </div>
    }
}

fn session_row(
    logout_action: &str,
    sessions_action: &str,
    csrf_token: &str,
    session: SessionUi,
) -> impl IntoView {
    let client = session.client_id.unwrap_or_else(|| "Browser".to_owned());
    let status = if session.current { "Current" } else { "Active" };
    let created_at = session.created_at.unwrap_or_else(|| "-".to_owned());
    let created_at_attr = created_at.clone();
    let expires_at = session.expires_at.unwrap_or_else(|| "-".to_owned());
    let expires_at_attr = expires_at.clone();
    let last_used_at = session.last_used_at;
    let user_agent = session.user_agent;
    let (action, method, label) = if session.current {
        (logout_action.to_owned(), "POST", "Sign out")
    } else {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("session_id", &session.id)
            .finish();
        let separator = if sessions_action.contains('?') {
            '&'
        } else {
            '?'
        };
        (
            format!("{sessions_action}{separator}{query}"),
            "DELETE",
            "Revoke",
        )
    };

    view! {
        <div class="zeroth-row">
            <span class="zeroth-provider-badge">"S"</span>
            <div>
                <div class="zeroth-row-title">{client}</div>
                <div class="zeroth-row-meta zeroth-code">{session.id}</div>
                <div class="zeroth-row-meta">
                    <time data-zeroth-time=created_at_attr>{created_at}</time>
                    " to "
                    <time data-zeroth-time=expires_at_attr>{expires_at}</time>
                    " · "
                    {status}
                    {last_used_at.map(|last_used| {
                        let attr = last_used.clone();
                        view! {
                            " · Last active "
                            <time data-zeroth-time=attr>{last_used}</time>
                        }
                    })}
                </div>
                {user_agent.map(|ua| view! {
                    <div class="zeroth-row-meta">{ua}</div>
                })}
            </div>
            <form method="post" action=action data-zeroth-method=method>
                <input type="hidden" name="_csrf" value=csrf_token.to_owned() />
                <button class="zeroth-action" type="submit">{label}</button>
            </form>
        </div>
    }
}

fn passkey_row(passkeys_action: &str, csrf_token: &str, passkey: PasskeyUi) -> impl IntoView {
    let display_label = passkey
        .label
        .clone()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "Unnamed passkey".to_owned());
    let input_value = passkey.label.unwrap_or_default();
    let backup_summary = if passkey.backup_state {
        "Synced passkey"
    } else if passkey.backup_eligible {
        "Sync-eligible passkey"
    } else {
        "Device-bound passkey"
    };
    let transports = if passkey.transports.is_empty() {
        None
    } else {
        Some(passkey.transports.join(", "))
    };
    let created_at = passkey.created_at;
    let last_used_at = passkey.last_used_at;
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("credential_id", &passkey.credential_id)
        .finish();
    let separator = if passkeys_action.contains('?') { '&' } else { '?' };
    let delete_action = format!("{passkeys_action}{separator}{query}");
    let rename_action = passkeys_action.to_owned();
    let credential_id = passkey.credential_id;

    view! {
        <div class="zeroth-row">
            <span class="zeroth-provider-badge">"P"</span>
            <div>
                <div class="zeroth-row-title">{display_label}</div>
                <div class="zeroth-row-meta">
                    {backup_summary}
                    {transports.map(|t| format!(" · {t}"))}
                    {created_at.map(|ts| {
                        let attr = ts.clone();
                        view! {
                            " · Added "
                            <time data-zeroth-time=attr>{ts}</time>
                        }
                    })}
                    {last_used_at.map(|ts| {
                        let attr = ts.clone();
                        view! {
                            " · Used "
                            <time data-zeroth-time=attr>{ts}</time>
                        }
                    })}
                </div>
            </div>
            <div class="zeroth-passkey-actions">
                <form class="zeroth-passkey-rename" method="post" action=rename_action data-zeroth-passkey-rename="true">
                    <input type="hidden" name="_csrf" value=csrf_token.to_owned() />
                    <input type="hidden" name="credentialId" value=credential_id />
                    <input name="label" type="text" value=input_value aria-label="Passkey name" placeholder="Passkey name" />
                    <button class="zeroth-action" type="submit">"Rename"</button>
                </form>
                <form class="zeroth-inline-form" method="post" action=delete_action data-zeroth-method="DELETE">
                    <input type="hidden" name="_csrf" value=csrf_token.to_owned() />
                    <button class="zeroth-action zeroth-danger" type="submit">"Delete"</button>
                </form>
            </div>
        </div>
    }
}

fn application_row(application: ApplicationUi) -> impl IntoView {
    let kind = if application.public_client {
        "Public"
    } else {
        "Confidential"
    };
    let redirects = join_or_dash(application.redirect_uris);
    let origins = join_or_dash(application.allowed_origins);
    let email_domains = join_or_dash(application.allowed_email_domains);

    view! {
        <tr>
            <td>
                <div class="zeroth-row-title">{application.name}</div>
                <div class="zeroth-row-meta">{application.client_id}</div>
            </td>
            <td>{kind}</td>
            <td>{redirects}</td>
            <td>{origins}</td>
            <td>{email_domains}</td>
        </tr>
    }
}

fn provider_admin_row(provider: ProviderAdminUi) -> impl IntoView {
    let disabled = provider
        .notes
        .iter()
        .any(|note| note == "disabled_by_deployment");
    let status = if disabled {
        "Disabled"
    } else if provider.enabled {
        "Configured"
    } else {
        "Missing config"
    };
    let status_class = if provider.enabled {
        "zeroth-status zeroth-status-ok"
    } else {
        "zeroth-status zeroth-status-warn"
    };
    let client_id = if provider.client_id_configured {
        "Configured"
    } else {
        "Missing"
    };
    let client_secret = if provider.client_secret_configured {
        "Configured"
    } else {
        "Missing"
    };
    let notes = provider_notes_text(&provider.notes, &provider.activation_requirements);
    let last_failure = provider_failure_text(provider.last_failure.as_ref());
    let initial = provider_initial_by_id(&provider.id);
    let setup = provider_setup_text(
        provider.web_domain.as_deref(),
        &provider.callback_url,
        &provider.client_id_binding,
        &provider.secret_binding_sets,
    );

    view! {
        <tr>
            <td>
                <div class="zeroth-row-title">{provider.label}</div>
                <div class="zeroth-row-meta zeroth-code">{provider.id} " · " {provider.kind}</div>
            </td>
            <td><span class=status_class>{status}</span></td>
            <td>{client_id}</td>
            <td>{client_secret}</td>
            <td class="zeroth-code">{setup}</td>
            <td>{last_failure}</td>
            <td>
                <span class="zeroth-provider-badge">{initial}</span>
                " "
                {notes}
            </td>
        </tr>
    }
}

fn provider_notes_text(notes: &[String], activation_requirements: &[String]) -> String {
    let mut parts = notes.to_vec();
    parts.extend(
        activation_requirements
            .iter()
            .filter(|requirement| !requirement.is_empty())
            .map(|requirement| format!("requires: {requirement}")),
    );
    join_or_dash(parts)
}

fn provider_failure_text(failure: Option<&ProviderFailureAdminUi>) -> String {
    let Some(failure) = failure else {
        return "-".to_owned();
    };

    let mut parts = Vec::new();
    if !failure.created_at.is_empty() {
        parts.push(failure.created_at.as_str());
    }
    if !failure.event_type.is_empty() {
        parts.push(failure.event_type.as_str());
    }
    if let Some(code) = failure.code.as_deref().filter(|code| !code.is_empty()) {
        parts.push(code);
    }
    if let Some(description) = failure
        .description
        .as_deref()
        .filter(|description| !description.is_empty())
    {
        parts.push(description);
    }

    if parts.is_empty() {
        "-".to_owned()
    } else {
        parts.join(" · ")
    }
}

fn local_auth_admin_row(method: LocalAuthAdminUi) -> impl IntoView {
    let degraded = local_auth_delivery_degraded(&method.notes);
    let status = if !method.enabled {
        "Needs setup"
    } else if degraded {
        "Needs attention"
    } else {
        "Ready"
    };
    let status_class = if method.enabled && !degraded {
        "zeroth-status zeroth-status-ok"
    } else {
        "zeroth-status zeroth-status-warn"
    };
    let notes = join_or_dash(method.notes);
    let evidence = local_auth_delivery_evidence(method.delivery_status.as_ref());

    view! {
        <tr>
            <td>
                <div class="zeroth-row-title">{method.label}</div>
                <div class="zeroth-row-meta zeroth-code">{method.id}</div>
            </td>
            <td><span class=status_class>{status}</span></td>
            <td class="zeroth-code">{method.credential_storage}</td>
            <td>{method.delivery}</td>
            <td class="zeroth-code">{evidence}</td>
            <td>{notes}</td>
        </tr>
    }
}

fn local_auth_delivery_degraded(notes: &[String]) -> bool {
    notes.iter().any(|note| {
        matches!(
            note.as_str(),
            "delivery_failed_recently" | "delivery_not_proven"
        )
    })
}

fn local_auth_delivery_evidence(status: Option<&LocalAuthDeliveryAdminUi>) -> String {
    let Some(status) = status else {
        return "-".to_owned();
    };
    let mut parts = Vec::new();
    if let Some(value) = status.last_issue_at.as_deref() {
        parts.push(format!("issued {value}"));
    }
    if let Some(value) = status.last_sent_at.as_deref() {
        parts.push(format!("sent {value}"));
    }
    if let Some(value) = status.last_failed_at.as_deref() {
        parts.push(format!("failed {value}"));
    }
    if let Some(value) = status.last_error.as_deref() {
        parts.push(format!("error {value}"));
    }
    if let Some(value) = status.last_error_detail.as_deref() {
        parts.push(format!("detail {value}"));
    }
    join_or_dash(parts)
}

fn provider_setup_text(
    web_domain: Option<&str>,
    callback_url: &str,
    client_id_binding: &str,
    secret_binding_sets: &[Vec<String>],
) -> String {
    let mut parts = Vec::new();
    if let Some(web_domain) = web_domain.filter(|value| !value.trim().is_empty()) {
        parts.push(format!("Domain {web_domain}"));
    }
    if !callback_url.trim().is_empty() {
        parts.push(format!("Callback {callback_url}"));
    }
    if !client_id_binding.trim().is_empty() {
        parts.push(format!("Client ID {client_id_binding}"));
    }
    let secret_sets = secret_binding_sets
        .iter()
        .filter(|set| !set.is_empty())
        .map(|set| set.join(" + "))
        .collect::<Vec<_>>();
    if !secret_sets.is_empty() {
        parts.push(format!("Secrets {}", secret_sets.join(" or ")));
    }
    join_or_dash(parts)
}

fn user_admin_row(user: UserAdminUi) -> impl IntoView {
    let status = if user.disabled { "Disabled" } else { "Active" };
    let status_class = if user.disabled {
        "zeroth-status zeroth-status-warn"
    } else {
        "zeroth-status zeroth-status-ok"
    };
    let admin_status = if user.admin { "Admin" } else { "Member" };
    let admin_status_class = if user.admin {
        "zeroth-status zeroth-status-ok"
    } else {
        "zeroth-status"
    };
    let admin_action = if user.admin {
        "Revoke admin"
    } else {
        "Grant admin"
    };
    let admin_action_class = if user.admin {
        "zeroth-action zeroth-danger"
    } else {
        "zeroth-action"
    };
    let action = if user.disabled {
        "Enable user"
    } else {
        "Disable user"
    };
    let action_class = if user.disabled {
        "zeroth-action"
    } else {
        "zeroth-action zeroth-danger"
    };
    let name = user
        .display_name
        .clone()
        .or_else(|| user.email.clone())
        .unwrap_or_else(|| "Unnamed user".to_owned());
    let email = user.email.unwrap_or_else(|| "No email".to_owned());
    let updated_at = user.updated_at.unwrap_or_else(|| "-".to_owned());
    let created_at = user.created_at.unwrap_or_else(|| "-".to_owned());
    let disabled = user.disabled.to_string();
    let admin = user.admin.to_string();
    let user_id = user.user_id;
    let user_id_attr = user_id.clone();

    view! {
        <tr data-user-id=user_id_attr data-user-disabled=disabled data-user-admin=admin>
            <td>
                <div class="zeroth-row-title">{name}</div>
                <div class="zeroth-row-meta">{email}</div>
                <div class="zeroth-row-meta zeroth-code">{user_id}</div>
            </td>
            <td><span class=status_class>{status}</span></td>
            <td><span class=admin_status_class>{admin_status}</span></td>
            <td>{user.identity_count.to_string()}</td>
            <td>{user.active_session_count.to_string()}</td>
            <td>
                <div>{updated_at}</div>
                <div class="zeroth-row-meta">"Created " {created_at}</div>
            </td>
            <td>
                <button class="zeroth-action" type="button" data-zeroth-view-user="true">"View details"</button>
                " "
                <button class=action_class type="button" data-zeroth-toggle-user="true">{action}</button>
                " "
                <button class=admin_action_class type="button" data-zeroth-toggle-admin="true">{admin_action}</button>
            </td>
        </tr>
    }
}

fn tenant_admin_row(tenant: TenantAdminUi) -> impl IntoView {
    let tenant_id = tenant.id.clone();
    let provider = match tenant.enterprise_provider.as_deref() {
        Some("entra") => "Microsoft Entra",
        Some("google_workspace") => "Google Workspace",
        _ => "No provider selected",
    };
    let readiness = if tenant.disabled {
        "Tenant disabled"
    } else if tenant.connection_configured {
        "Credentials configured"
    } else {
        "Awaiting configuration"
    };
    let readiness_class = if tenant.connection_configured && !tenant.disabled {
        "zeroth-row-meta zeroth-text-success"
    } else {
        "zeroth-row-meta zeroth-text-warning"
    };
    view! {
        <tr data-tenant-id=tenant_id>
            <td><div class="zeroth-row-title">{tenant.name}</div><div class="zeroth-row-meta zeroth-code">{tenant.id}</div></td>
            <td><div>{provider}</div><div class=readiness_class>{readiness}</div></td>
            <td>{join_or_dash(tenant.client_ids)}</td>
            <td>{tenant.audit_readers.len().to_string()}</td>
            <td class="zeroth-row-actions"><button class="zeroth-action" type="button" data-zeroth-edit-tenant="true">"Edit tenant"</button>" "<button class="zeroth-action" type="button" data-zeroth-tenant-audit="true">"Audit history"</button></td>
        </tr>
    }
}

fn event_admin_row(event: EventAdminUi) -> impl IntoView {
    let created_at = event.created_at.unwrap_or_else(|| "-".to_owned());
    let user_id = event.user_id.unwrap_or_else(|| "-".to_owned());
    let client_id = event.client_id.unwrap_or_else(|| "-".to_owned());
    let provider_id = event.provider_id.unwrap_or_else(|| "-".to_owned());
    let details = event.details.unwrap_or_else(|| "{}".to_owned());

    view! {
        <tr>
            <td>
                <div class="zeroth-row-title">{event.event_type}</div>
                <div class="zeroth-row-meta zeroth-code">{event.event_id}</div>
                <div class="zeroth-row-meta">{created_at}</div>
            </td>
            <td class="zeroth-code">{user_id}</td>
            <td class="zeroth-code">{client_id}</td>
            <td>{provider_id}</td>
            <td class="zeroth-code">{details}</td>
        </tr>
    }
}

fn client_admin_row(client: ClientAdminUi) -> impl IntoView {
    let kind = if client.confidential {
        "Confidential"
    } else {
        "Public"
    };
    let status = if client.disabled {
        "Disabled"
    } else {
        "Active"
    };
    let status_class = if client.disabled {
        "zeroth-status zeroth-status-warn"
    } else {
        "zeroth-status zeroth-status-ok"
    };
    let secret = if client.confidential && client.has_secret && client.has_previous_secret {
        "Secret set (rotating)"
    } else if client.confidential && client.has_secret {
        "Secret set"
    } else if client.confidential {
        "No secret"
    } else {
        "-"
    };
    let has_previous_secret = client.has_previous_secret.to_string();
    let previous_secret_expires_at = client.previous_secret_expires_at.clone().unwrap_or_default();
    let redirects = join_or_dash(client.redirect_uris.clone());
    let origins = join_or_dash(client.allowed_origins.clone());
    let email_domains = join_or_dash(client.allowed_email_domains.clone());
    let enterprise_provider = client.enterprise_provider.clone().unwrap_or_default();
    let enterprise_label = match enterprise_provider.as_str() {
        "entra" => "Microsoft Entra",
        "google_workspace" => "Google Workspace",
        _ => "None",
    };
    let account = format!(
        "{} / {}",
        client.account_sharing_mode, client.account_namespace
    );
    let visible_login_methods = join_or_dash(client.visible_login_methods.clone());
    let issuer_token = client
        .issuer_token_audience
        .as_ref()
        .map(|audience| {
            let ttl_seconds = client.issuer_token_ttl_seconds.unwrap_or(300);
            format!("{audience} / {ttl_seconds}s")
        })
        .unwrap_or_else(|| "-".to_owned());
    let redirect_lines = client.redirect_uris.join("\n");
    let origin_lines = client.allowed_origins.join("\n");
    let email_domain_lines = client.allowed_email_domains.join("\n");
    let visible_login_method_lines = client.visible_login_methods.join("\n");
    let issuer_token_audience = client.issuer_token_audience.clone().unwrap_or_default();
    let issuer_token_ttl_seconds = client
        .issuer_token_ttl_seconds
        .map(|seconds| seconds.to_string())
        .unwrap_or_default();
    let account_sharing_mode = client.account_sharing_mode.clone();
    let account_tenant_id = client.account_tenant_id.clone();
    let account_namespace = client.account_namespace.clone();
    let disabled = client.disabled.to_string();
    let confidential = client.confidential.to_string();
    let client_id = client.client_id;
    let client_name = client.name;
    let client_id_attr = client_id.clone();
    let client_name_attr = client_name.clone();

    view! {
        <tr
            data-client-id=client_id_attr
            data-client-name=client_name_attr
            data-client-confidential=confidential
            data-client-disabled=disabled
            data-client-redirects=redirect_lines
            data-client-origins=origin_lines
            data-client-email-domains=email_domain_lines
            data-client-enterprise-provider=enterprise_provider
            data-client-account-sharing-mode=account_sharing_mode
            data-client-account-tenant-id=account_tenant_id
            data-client-account-namespace=account_namespace
            data-client-visible-login-methods=visible_login_method_lines
            data-client-issuer-token-audience=issuer_token_audience
            data-client-issuer-token-ttl-seconds=issuer_token_ttl_seconds
            data-client-has-previous-secret=has_previous_secret
            data-client-previous-secret-expires-at=previous_secret_expires_at
        >
            <td>
                <div class="zeroth-row-title">{client_name}</div>
                <div class="zeroth-row-meta zeroth-code">{client_id}</div>
            </td>
            <td>
                <div>{kind}</div>
                <div class="zeroth-row-meta">{secret}</div>
            </td>
            <td><span class=status_class>{status}</span></td>
            <td>{redirects}</td>
            <td>{origins}</td>
            <td>{email_domains}</td>
            <td>{enterprise_label}</td>
            <td>{account}</td>
            <td>{visible_login_methods}</td>
            <td>{issuer_token}</td>
            <td>
                <button class="zeroth-action" type="button" data-zeroth-edit-client="true">"Edit"</button>
                " "
                <button class="zeroth-action" type="button" data-zeroth-clone-client="true">"Clone with env"</button>
            </td>
        </tr>
    }
}

fn build_provider_authorize_url(config: &ZerothUiConfig, provider_id: &str) -> Option<String> {
    let mut url = Url::parse(&endpoint_url(config, &config.provider_authorize_path)).ok()?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("client_id", &config.client_id);
        pairs.append_pair("provider", provider_id);

        if config.provider_authorize_path == "/login" {
            pairs.append_pair(
                "return_to",
                config.return_to.as_deref().unwrap_or(&config.redirect_uri),
            );
            if let Some(state) = &config.state {
                pairs.append_pair("state", state);
            }
        } else {
            pairs.append_pair("redirect_uri", &config.redirect_uri);
            pairs.append_pair("response_type", "code");
            pairs.append_pair("scope", &config.scope);

            if let Some(state) = &config.state {
                pairs.append_pair("state", state);
            }
            if let Some(nonce) = &config.nonce {
                pairs.append_pair("nonce", nonce);
            }
            if let Some(max_age) = config.max_age {
                pairs.append_pair("max_age", &max_age.to_string());
            }
            if let Some(code_challenge) = &config.code_challenge {
                pairs.append_pair("code_challenge", code_challenge);
                if let Some(method) = &config.code_challenge_method {
                    pairs.append_pair("code_challenge_method", method);
                }
            }
            if let Some(return_to) = &config.return_to {
                pairs.append_pair("return_to", return_to);
            }
        }
    }
    Some(url.to_string())
}

fn build_provider_link_url(config: &ZerothUiConfig, provider_id: &str) -> Option<String> {
    let mut url = Url::parse(&endpoint_url(config, "/identities/link")).ok()?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("provider", provider_id);
        pairs.append_pair(
            "return_to",
            config.return_to.as_deref().unwrap_or(&config.redirect_uri),
        );

        if let Some(state) = &config.state {
            pairs.append_pair("state", state);
        }
    }
    Some(url.to_string())
}

fn endpoint_url(config: &ZerothUiConfig, path: &str) -> String {
    let base = config.issuer_base_url.trim_end_matches('/');
    if base.is_empty() {
        path.to_owned()
    } else {
        format!("{base}{path}")
    }
}

fn hosted_login_url(issuer_base_url: &str, return_to_path: &str) -> String {
    let base = issuer_base_url.trim_end_matches('/');
    let return_to = if base.is_empty() {
        return_to_path.to_owned()
    } else {
        format!("{base}{return_to_path}")
    };
    let encoded_return_to =
        form_urlencoded::byte_serialize(return_to.as_bytes()).collect::<String>();
    if base.is_empty() {
        format!("/login?return_to={encoded_return_to}")
    } else {
        format!("{base}/login?return_to={encoded_return_to}")
    }
}

fn identity_action_url(config: &ZerothUiConfig, identity: &IdentityUi) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("provider_id", &identity.provider_id)
        .append_pair("provider_subject", &identity.provider_subject)
        .finish();
    format!("{}?{}", endpoint_url(config, "/identities"), query)
}

fn provider_kind_class(kind: &ProviderKind, connected: bool) -> &'static str {
    if connected {
        return "provider-connected";
    }

    match kind {
        ProviderKind::Apple => "provider-apple",
        ProviderKind::Google => "provider-google",
        ProviderKind::Entra => "provider-custom",
        ProviderKind::Spotify => "provider-spotify",
        ProviderKind::Custom => "provider-custom",
    }
}

fn provider_initial(provider: &ProviderUi) -> String {
    provider_initial_by_id(&provider.id)
}

fn provider_initial_by_id(provider_id: &str) -> String {
    match provider_id {
        well_known::APPLE => "A".to_owned(),
        well_known::GOOGLE => "G".to_owned(),
        well_known::ENTRA => "E".to_owned(),
        well_known::GOOGLE_WORKSPACE => "G".to_owned(),
        well_known::SPOTIFY => "S".to_owned(),
        _ => provider_id
            .chars()
            .next()
            .map(|ch| ch.to_uppercase().to_string())
            .unwrap_or_else(|| "?".to_owned()),
    }
}

fn avatar_initial(display_name: &str) -> String {
    display_name
        .chars()
        .find(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_uppercase().to_string())
        .unwrap_or_else(|| "Z".to_owned())
}

fn join_or_dash(values: Vec<String>) -> String {
    if values.is_empty() {
        "-".to_owned()
    } else {
        values.join(", ")
    }
}

fn escape_text(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn normalized_hex_color(value: &str) -> Option<String> {
    let value = value.trim();
    let hex = value.strip_prefix('#')?;
    if !matches!(hex.len(), 3 | 6 | 8) {
        return None;
    }
    if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("#{hex}"))
}

/// Client-side script for the default Zeroth login and account surfaces.
pub const ZEROTH_UI_SCRIPT: &str = r#"
const zerothPasskeyRegisterOptionsEndpoint = "/passkeys/register/options";
const zerothPasskeyRegisterVerifyEndpoint = "/passkeys/register/verify";
const zerothPasskeyAuthenticateOptionsEndpoint = "/passkeys/authenticate/options";
const zerothPasskeyAuthenticateVerifyEndpoint = "/passkeys/authenticate/verify";
const zerothWalletChallengeEndpoint = "/wallet/challenge";
const zerothWalletVerifyEndpoint = "/wallet/verify";
let zerothConditionalPasskeyAbortController = null;

function zerothShowBanner(message, options = {}) {
  const banner = document.getElementById("zeroth-account-alert");
  if (!banner) return;
  if (!message) {
    banner.replaceChildren();
    banner.hidden = true;
    banner.removeAttribute("data-tone");
    return;
  }
  const error = options.error !== false;
  banner.setAttribute("role", error ? "alert" : "status");
  banner.setAttribute("aria-live", error ? "assertive" : "polite");
  banner.dataset.tone = error ? "error" : "ok";
  banner.replaceChildren();
  const text = document.createElement("span");
  text.textContent = message;
  banner.appendChild(text);
  if (options.reauth) {
    const loginBase = banner.dataset.loginUrl || "/login";
    const reauthUrl = new URL(loginBase, window.location.href);
    reauthUrl.searchParams.set("prompt", "login");
    reauthUrl.searchParams.set("return_to", window.location.href);
    const link = document.createElement("a");
    link.className = "zeroth-action zeroth-primary";
    link.href = reauthUrl.toString();
    link.textContent = "Re-authenticate";
    banner.appendChild(link);
  }
  banner.hidden = false;
  banner.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

function zerothApiError(body, fallback) {
  const err = new Error(zerothErrorMessage(body, fallback));
  err.code = body && typeof body === "object" ? body.error || "" : "";
  return err;
}

function zerothFormatTimes() {
  for (const el of document.querySelectorAll("time[data-zeroth-time]")) {
    const raw = (el.getAttribute("data-zeroth-time") || "").trim();
    if (!raw || raw === "-") continue;
    const numeric = Number(raw);
    const date = /^\d+$/.test(raw) && Number.isFinite(numeric)
      ? new Date(numeric * 1000)
      : new Date(raw);
    if (!Number.isNaN(date.getTime())) {
      el.setAttribute("datetime", date.toISOString());
      el.textContent = date.toLocaleString();
    }
  }
}

function zerothSetBusy(button, busy, busyLabel) {
  if (!(button instanceof HTMLButtonElement)) return;
  if (busy) {
    if (!button.dataset.zerothLabel) button.dataset.zerothLabel = button.textContent || "";
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    if (busyLabel) button.textContent = busyLabel;
  } else {
    button.disabled = false;
    button.removeAttribute("aria-busy");
    if (button.dataset.zerothLabel) {
      button.textContent = button.dataset.zerothLabel;
      delete button.dataset.zerothLabel;
    }
  }
}

function zerothSetPasskeyStatus(value, error = false) {
  const status = document.getElementById("zeroth-account-passkey-status");
  if (!status) return;
  status.textContent = value;
  status.setAttribute("aria-invalid", error ? "true" : "false");
}

function zerothSetWalletStatus(value, error = false) {
  const status = document.getElementById("zeroth-wallet-status");
  if (!status) return;
  status.textContent = value;
  status.setAttribute("aria-invalid", error ? "true" : "false");
}

function zerothPasskeysAvailable() {
  return Boolean(window.PublicKeyCredential && navigator.credentials);
}

function zerothEthereumProvider() {
  const provider = window.ethereum;
  return provider && typeof provider.request === "function" ? provider : null;
}

function zerothBufferToBase64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function zerothBase64urlToBuffer(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes.buffer;
}

function zerothErrorMessage(body, fallback) {
  if (!body || typeof body !== "object") return fallback;
  return body.errorDescription || body.error_description || body.description || body.error || fallback;
}

function zerothCreationOptionsFromServer(options) {
  const publicKey = Object.assign({}, options.publicKey);
  publicKey.challenge = zerothBase64urlToBuffer(publicKey.challenge);
  publicKey.user = Object.assign({}, publicKey.user, {
    id: zerothBase64urlToBuffer(publicKey.user.id)
  });
  publicKey.excludeCredentials = (publicKey.excludeCredentials || []).map((credential) => {
    const descriptor = {
      type: credential.type,
      id: zerothBase64urlToBuffer(credential.id)
    };
    if (Array.isArray(credential.transports) && credential.transports.length > 0) {
      descriptor.transports = credential.transports;
    }
    return descriptor;
  });
  return publicKey;
}

function zerothRequestOptionsFromServer(options) {
  const publicKey = Object.assign({}, options.publicKey);
  publicKey.challenge = zerothBase64urlToBuffer(publicKey.challenge);
  publicKey.allowCredentials = (publicKey.allowCredentials || []).map((credential) => ({
    type: credential.type,
    id: zerothBase64urlToBuffer(credential.id)
  }));
  return publicKey;
}

function zerothRegistrationCredentialPayload(credential) {
  return {
    id: credential.id,
    rawId: zerothBufferToBase64url(credential.rawId),
    response: {
      clientDataJSON: zerothBufferToBase64url(credential.response.clientDataJSON),
      attestationObject: zerothBufferToBase64url(credential.response.attestationObject),
      transports: typeof credential.response.getTransports === "function"
        ? credential.response.getTransports()
        : []
    }
  };
}

function zerothAuthenticationCredentialPayload(credential) {
  return {
    id: credential.id,
    rawId: zerothBufferToBase64url(credential.rawId),
    response: {
      clientDataJSON: zerothBufferToBase64url(credential.response.clientDataJSON),
      authenticatorData: zerothBufferToBase64url(credential.response.authenticatorData),
      signature: zerothBufferToBase64url(credential.response.signature),
      userHandle: credential.response.userHandle
        ? zerothBufferToBase64url(credential.response.userHandle)
        : null
    }
  };
}

async function zerothPasskeyApi(path, payload) {
  const headers = {
    "Accept": "application/json",
    "Content-Type": "application/json"
  };
  const csrf = zerothCsrfToken();
  if (csrf) {
    headers["X-Zeroth-CSRF"] = csrf;
  }
  const response = await fetch(path, {
    method: "POST",
    credentials: "include",
    headers,
    body: JSON.stringify(payload)
  });
  let body = {};
  try {
    body = await response.json();
  } catch (_) {}
  if (!response.ok) {
    throw zerothApiError(body, `HTTP ${response.status}`);
  }
  return body;
}

async function zerothWalletApi(path, payload) {
  const response = await fetch(path, {
    method: "POST",
    credentials: "include",
    headers: {
      "Accept": "application/json",
      "Content-Type": "application/json"
    },
    body: JSON.stringify(payload)
  });
  let body = {};
  try {
    body = await response.json();
  } catch (_) {}
  if (!response.ok) {
    throw zerothApiError(body, `HTTP ${response.status}`);
  }
  return body;
}

function zerothCsrfToken(form) {
  if (form instanceof HTMLFormElement) {
    const token = form.querySelector("input[name='_csrf']");
    if (token instanceof HTMLInputElement && token.value.trim()) {
      return token.value.trim();
    }
  }
  const token = document.querySelector("input[name='_csrf']");
  if (token instanceof HTMLInputElement && token.value.trim()) {
    return token.value.trim();
  }
  const host = document.querySelector("[data-zeroth-profile-menu]");
  if (host instanceof HTMLElement) {
    const value = host.dataset.csrfToken || host.getAttribute("data-csrf-token") || "";
    if (value.trim()) {
      return value.trim();
    }
  }
  return "";
}

async function zerothRegisterPasskey(form) {
  if (!zerothPasskeysAvailable()) {
    throw new Error("Passkeys are not available in this browser");
  }
  const data = new FormData(form);
  const payload = {
    clientId: String(data.get("clientId") || "").trim(),
    returnTo: String(data.get("returnTo") || "").trim()
  };
  const label = String(data.get("label") || "").trim();
  if (label) payload.label = label;
  zerothSetPasskeyStatus("Registering…");
  const options = await zerothPasskeyApi(zerothPasskeyRegisterOptionsEndpoint, payload);
  const credential = await navigator.credentials.create({
    publicKey: zerothCreationOptionsFromServer(options)
  });
  if (!credential) throw new Error("Passkey registration was cancelled");
  await zerothPasskeyApi(
    zerothPasskeyRegisterVerifyEndpoint,
    zerothRegistrationCredentialPayload(credential)
  );
  zerothSetPasskeyStatus("Saved");
  window.location.reload();
}

async function zerothSignInWithPasskey(button) {
  if (!zerothPasskeysAvailable()) {
    throw new Error("Passkeys are not available in this browser");
  }
  if (zerothConditionalPasskeyAbortController) {
    zerothConditionalPasskeyAbortController.abort();
    zerothConditionalPasskeyAbortController = null;
  }
  const payload = {
    clientId: String(button.dataset.clientId || "").trim(),
    returnTo: String(button.dataset.returnTo || "").trim()
  };
  zerothSetPasskeyStatus("Signing in…");
  const options = await zerothPasskeyApi(zerothPasskeyAuthenticateOptionsEndpoint, payload);
  const credential = await navigator.credentials.get({
    publicKey: zerothRequestOptionsFromServer(options)
  });
  if (!credential) throw new Error("Passkey sign in was cancelled");
  const result = await zerothPasskeyApi(
    zerothPasskeyAuthenticateVerifyEndpoint,
    zerothAuthenticationCredentialPayload(credential)
  );
  zerothSetPasskeyStatus("Signed in");
  window.location.assign((result && result.returnTo) || payload.returnTo || "/");
}

async function zerothStartConditionalPasskeySignIn() {
  const button = document.getElementById("zeroth-account-passkey-login");
  if (!(button instanceof HTMLButtonElement) || !zerothPasskeysAvailable()) return;
  if (typeof PublicKeyCredential.isConditionalMediationAvailable !== "function") return;
  if (!(await PublicKeyCredential.isConditionalMediationAvailable())) return;

  const controller = new AbortController();
  zerothConditionalPasskeyAbortController = controller;
  const payload = {
    clientId: String(button.dataset.clientId || "").trim(),
    returnTo: String(button.dataset.returnTo || "").trim()
  };
  try {
    const options = await zerothPasskeyApi(zerothPasskeyAuthenticateOptionsEndpoint, payload);
    if (controller.signal.aborted) return;
    const credential = await navigator.credentials.get({
      publicKey: zerothRequestOptionsFromServer(options),
      mediation: "conditional",
      signal: controller.signal
    });
    if (!credential || controller.signal.aborted) return;
    zerothSetPasskeyStatus("Signing in…");
    const result = await zerothPasskeyApi(
      zerothPasskeyAuthenticateVerifyEndpoint,
      zerothAuthenticationCredentialPayload(credential)
    );
    zerothSetPasskeyStatus("Signed in");
    window.location.assign((result && result.returnTo) || payload.returnTo || "/");
  } catch (error) {
    if (controller.signal.aborted || (error && error.name === "AbortError")) return;
    if (error && error.name === "NotAllowedError") return;
    zerothSetPasskeyStatus("Passkey autofill unavailable", true);
  } finally {
    if (zerothConditionalPasskeyAbortController === controller) {
      zerothConditionalPasskeyAbortController = null;
    }
  }
}

async function zerothSignInWithWallet(button) {
  const provider = zerothEthereumProvider();
  if (!provider) {
    throw new Error("No Ethereum wallet found");
  }
  zerothSetWalletStatus("Connecting…");
  const accounts = await provider.request({ method: "eth_requestAccounts" });
  const address = String(Array.isArray(accounts) && accounts[0] ? accounts[0] : "").trim();
  if (!address) {
    throw new Error("Wallet did not return an account");
  }
  const chainId = String(await provider.request({ method: "eth_chainId" }) || "").trim();
  if (!chainId) {
    throw new Error("Wallet did not return a chain");
  }
  const payload = {
    address,
    chainId,
    clientId: String(button.dataset.clientId || "").trim(),
    returnTo: String(button.dataset.returnTo || "").trim()
  };
  zerothSetWalletStatus("Preparing…");
  const challenge = await zerothWalletApi(
    button.dataset.challengeUrl || zerothWalletChallengeEndpoint,
    payload
  );
  zerothSetWalletStatus("Confirm signature");
  const signature = await provider.request({
    method: "personal_sign",
    params: [challenge.message, challenge.address || address]
  });
  if (!signature) {
    throw new Error("Wallet signature was cancelled");
  }
  zerothSetWalletStatus("Verifying…");
  const result = await zerothWalletApi(
    button.dataset.verifyUrl || zerothWalletVerifyEndpoint,
    {
      address: challenge.address || address,
      chainId: challenge.chainId || chainId,
      nonce: challenge.nonce,
      message: challenge.message,
      signature: String(signature)
    }
  );
  zerothSetWalletStatus("Signed in");
  window.location.assign((result && result.returnTo) || payload.returnTo || "/");
}

function zerothSubmitAction(form, submitter) {
  if (
    submitter instanceof HTMLButtonElement &&
    submitter.hasAttribute("formaction") &&
    submitter.getAttribute("formaction")
  ) {
    return submitter.formAction;
  }
  const action = form.getAttribute("action");
  return action ? new URL(action, window.location.href).toString() : form.action;
}

let zerothMagicLinkPollTimer = null;
let zerothMagicLinkPollToken = null;
let zerothMagicLinkReturnTo = null;

function zerothMagicLinkSetCodeDisabled(disabled) {
  const input = document.getElementById("zeroth-magic-code");
  const button = document.getElementById("zeroth-magic-link-code-submit");
  if (input instanceof HTMLInputElement) input.disabled = disabled;
  if (button instanceof HTMLButtonElement) button.disabled = disabled;
}

function zerothMagicLinkShowExpired(message) {
  zerothMagicLinkSetCodeDisabled(true);
  const text = document.getElementById("zeroth-magic-link-waiting-text");
  if (text) {
    text.textContent = message || "This sign-in link has expired or was already used. Request a new email link below.";
  }
}

function zerothMagicLinkStartPolling(returnTo, pollToken) {
  zerothMagicLinkStopPolling();
  zerothMagicLinkPollToken = pollToken || null;
  zerothMagicLinkReturnTo = returnTo;
  zerothMagicLinkSetCodeDisabled(false);
  const codeInput = document.getElementById("zeroth-magic-code");
  if (codeInput instanceof HTMLInputElement) codeInput.value = "";
  const poll = async () => {
    try {
      let url, resp, data;
      if (pollToken) {
        url = new URL("/magic-links/poll", window.location.href);
        resp = await fetch(url.toString(), {
          method: "POST",
          credentials: "include",
          headers: { Accept: "application/json", "Content-Type": "application/json" },
          body: JSON.stringify({ pollToken })
        });
        if (resp.status === 403 || resp.status === 409) {
          zerothMagicLinkStopPolling();
          zerothMagicLinkShowExpired();
          return;
        }
        if (resp.ok) {
          data = await resp.json();
          if (data && data.status === "complete") {
            zerothMagicLinkStopPolling();
            window.location.assign(data.returnTo || returnTo);
            return;
          }
          if (data && data.status === "verification_required") {
            zerothMagicLinkStopPolling();
            const text = document.getElementById("zeroth-magic-link-waiting-text");
            if (text) {
              text.textContent = "Sign-in link opened on another device. Enter the 6-digit verification code from your email to sign in on this browser.";
            }
            const input = document.getElementById("zeroth-magic-code");
            if (input instanceof HTMLInputElement) input.focus();
            return;
          }
          if (data && (data.status === "expired" || data.status === "not_found" || data.status === "locked")) {
            zerothMagicLinkStopPolling();
            zerothMagicLinkShowExpired();
            return;
          }
        }
      } else {
        resp = await fetch("/session", { credentials: "include", headers: { Accept: "application/json" } });
        if (resp.ok) {
          data = await resp.json();
          if (data && data.authenticated) {
            zerothMagicLinkStopPolling();
            window.location.assign(returnTo);
            return;
          }
        }
      }
    } catch (_) {}
    zerothMagicLinkPollTimer = window.setTimeout(poll, 2000);
  };
  zerothMagicLinkPollTimer = window.setTimeout(poll, 2000);
}

function zerothMagicLinkStopPolling() {
  if (zerothMagicLinkPollTimer !== null) {
    window.clearTimeout(zerothMagicLinkPollTimer);
    zerothMagicLinkPollTimer = null;
  }
}

function zerothBindSectionNav() {
  for (const nav of document.querySelectorAll("[data-zeroth-section-nav]")) {
    const links = Array.from(nav.querySelectorAll("a[href^='#']"));
    if (links.length === 0) continue;
    const defaultHash = nav.getAttribute("data-zeroth-default-section") || links[0].getAttribute("href");
    const tabbed = nav.getAttribute("data-zeroth-tabs") === "true";
    const panels = links.map((link) => {
      const hash = link.getAttribute("href");
      return hash ? document.getElementById(hash.slice(1)) : null;
    });
    const relatedPanels = Array.from(document.querySelectorAll("[data-zeroth-panel-for]"));
    const update = () => {
      const requestedHash = window.location.hash || defaultHash;
      const activeHash = links.some((link) => link.getAttribute("href") === requestedHash)
        ? requestedHash
        : defaultHash;
      for (const link of links) {
        if (link.getAttribute("href") === activeHash) {
          link.setAttribute("aria-current", "page");
        } else {
          link.removeAttribute("aria-current");
        }
      }
      if (tabbed) {
        const activeLink = links.find((link) => link.getAttribute("href") === activeHash);
        const pageTitle = document.getElementById("zeroth-page-title");
        if (pageTitle && activeLink) pageTitle.textContent = activeLink.textContent.trim();
        panels.forEach((panel, index) => {
          if (panel) panel.hidden = links[index].getAttribute("href") !== activeHash;
        });
        for (const panel of relatedPanels) {
          panel.hidden = panel.getAttribute("data-zeroth-panel-for") !== activeHash;
        }
      }
    };
    nav.addEventListener("click", (event) => {
      const target = event.target;
      if (!(target instanceof Element)) return;
      const link = target.closest("a[href^='#']");
      if (link) window.setTimeout(update, 0);
    });
    window.addEventListener("hashchange", update);
    update();
  }
}

function zerothBindAccountControls() {
  zerothBindSectionNav();
  zerothFormatTimes();

  const magicReset = document.getElementById("zeroth-magic-link-reset");
  if (magicReset instanceof HTMLButtonElement) {
    magicReset.addEventListener("click", () => {
      zerothMagicLinkStopPolling();
      zerothMagicLinkPollToken = null;
      zerothMagicLinkReturnTo = null;
      zerothMagicLinkSetCodeDisabled(false);
      zerothShowBanner("");
      const formEl = document.getElementById("zeroth-magic-link-form");
      const waitEl = document.getElementById("zeroth-magic-link-waiting");
      const text = document.getElementById("zeroth-magic-link-waiting-text");
      const codeInput = document.getElementById("zeroth-magic-code");
      if (codeInput instanceof HTMLInputElement) codeInput.value = "";
      if (text) text.textContent = text.dataset.defaultText || "Check your email and tap the sign-in link on any device — this page will sign you in automatically.";
      if (waitEl) waitEl.hidden = true;
      if (formEl) {
        formEl.hidden = false;
        const email = formEl.querySelector("input[type='email']");
        if (email instanceof HTMLInputElement) email.focus();
      }
    });
  }

  const deleteOpen = document.getElementById("zeroth-delete-account-open");
  const deleteDialog = document.getElementById("zeroth-delete-account-dialog");
  const deleteCancel = document.getElementById("zeroth-delete-account-cancel");
  if (deleteOpen instanceof HTMLButtonElement && deleteDialog instanceof HTMLDialogElement) {
    deleteOpen.addEventListener("click", () => {
      const input = document.getElementById("zeroth-delete-account-confirm");
      if (input instanceof HTMLInputElement) input.value = "";
      deleteDialog.showModal();
    });
    if (deleteCancel instanceof HTMLButtonElement) {
      deleteCancel.addEventListener("click", () => deleteDialog.close());
    }
    deleteDialog.addEventListener("close", () => deleteOpen.focus());
  }
}

document.addEventListener("DOMContentLoaded", zerothBindAccountControls);

document.addEventListener("submit", async (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement)) return;
  const submitButton = event.submitter instanceof HTMLButtonElement
    ? event.submitter
    : form.querySelector("button[type='submit']");

  if (form.dataset.zerothMagicCode) {
    event.preventDefault();
    zerothShowBanner("");
    const codeInput = document.getElementById("zeroth-magic-code");
    const code = codeInput instanceof HTMLInputElement ? codeInput.value.trim() : "";
    if (!zerothMagicLinkPollToken || !code) {
      zerothShowBanner("Enter the 6-digit verification code from your email.", { error: true });
      return;
    }
    zerothSetBusy(submitButton, true, "Verifying…");
    try {
      const url = new URL("/magic-links/poll", window.location.href);
      const response = await fetch(url.toString(), {
        method: "POST",
        credentials: "include",
        headers: { "Accept": "application/json", "Content-Type": "application/json" },
        body: JSON.stringify({ pollToken: zerothMagicLinkPollToken, code })
      });
      let body = {};
      try {
        body = await response.json();
      } catch (_) {}
      if (response.ok && body && body.status === "complete") {
        zerothMagicLinkStopPolling();
        window.location.assign(body.returnTo || zerothMagicLinkReturnTo || window.location.href);
        return;
      }
      if (response.status === 403 || response.status === 409 || (body && (body.status === "locked" || body.status === "expired" || body.status === "not_found"))) {
        zerothMagicLinkStopPolling();
        const lockedMessage = zerothErrorMessage(body, "This verification code is no longer valid. Request a new sign-in link.");
        zerothMagicLinkShowExpired(lockedMessage);
        zerothShowBanner(lockedMessage, { error: true });
        return;
      }
      const remaining = body && typeof body.remainingAttempts === "number"
        ? ` (${body.remainingAttempts} ${body.remainingAttempts === 1 ? "attempt" : "attempts"} left)`
        : "";
      zerothShowBanner(zerothErrorMessage(body, "Invalid verification code.") + remaining, { error: true });
      if (codeInput instanceof HTMLInputElement) {
        codeInput.focus();
        codeInput.select();
      }
    } catch (error) {
      zerothShowBanner(error instanceof Error ? error.message : "Network error during verification", { error: true });
    } finally {
      if (!(codeInput instanceof HTMLInputElement && codeInput.disabled)) {
        zerothSetBusy(submitButton, false);
      }
    }
    return;
  }

  if (form.dataset.zerothLocalAuth) {
    event.preventDefault();
    zerothShowBanner("");
    const submitter = event.submitter;
    const mode = submitter instanceof HTMLElement && submitter.dataset.zerothLocalMode
      ? submitter.dataset.zerothLocalMode
      : form.dataset.zerothLocalAuth;
    const data = new FormData(form);
    const payload = {
      email: String(data.get("email") || "").trim(),
      clientId: String(data.get("clientId") || "").trim(),
      returnTo: String(data.get("returnTo") || "").trim()
    };
    const inviteCode = String(data.get("inviteCode") || "").trim();
    if (inviteCode) {
      payload.inviteCode = inviteCode;
    }
    if (mode !== "magic-link") {
      payload.password = String(data.get("password") || "");
    }
    const action = zerothSubmitAction(form, submitter);
    const headers = {
      "Accept": "application/json",
      "Content-Type": "application/json"
    };
    const csrf = zerothCsrfToken(form);
    if (csrf) {
      headers["X-Zeroth-CSRF"] = csrf;
    }
    zerothSetBusy(submitButton, true, mode === "magic-link" ? "Sending…" : "Signing in…");
    try {
      const response = await fetch(action, {
        method: "POST",
        credentials: "include",
        headers,
        body: JSON.stringify(payload)
      });
      let body = {};
      try {
        body = await response.json();
      } catch (_) {}
      if (response.ok && body.returnTo) {
        window.location.assign(body.returnTo);
        return;
      }
      if (response.ok) {
        if (mode === "magic-link") {
          const formEl = document.getElementById("zeroth-magic-link-form");
          const waitEl = document.getElementById("zeroth-magic-link-waiting");
          if (formEl) formEl.hidden = true;
          if (waitEl) waitEl.hidden = false;
          const returnTo = payload.returnTo || window.location.href;
          const pollToken = body && body.pollToken;
          zerothMagicLinkStartPolling(returnTo, pollToken);
        }
        return;
      }
      zerothShowBanner(zerothErrorMessage(body, "Sign in failed"), {
        error: true,
        reauth: body && body.error === "reauth_required"
      });
    } catch (error) {
      zerothShowBanner(error instanceof Error ? error.message : "Network error during sign in", { error: true });
    } finally {
      zerothSetBusy(submitButton, false);
    }
    return;
  }

  if (form.id === "zeroth-invite-redeem-form") {
    event.preventDefault();
    zerothShowBanner("");
    const data = new FormData(form);
    const code = String(data.get("code") || "").trim();
    if (!code) {
      zerothShowBanner("Enter an invite code.", { error: true });
      return;
    }
    const headers = {
      "Accept": "application/json",
      "Content-Type": "application/json"
    };
    const csrf = zerothCsrfToken(form);
    if (csrf) headers["X-Zeroth-CSRF"] = csrf;
    zerothSetBusy(submitButton, true, "Redeeming…");
    try {
      const response = await fetch(form.action, {
        method: "POST",
        credentials: "include",
        headers,
        body: JSON.stringify({ code })
      });
      let body = {};
      try { body = await response.json(); } catch (_) {}
      if (response.ok) {
        form.reset();
        const where = body.location && body.location.summary ? ` (${body.location.summary})` : "";
        const unlocked = Array.isArray(body.unlockedFeatures) && body.unlockedFeatures.length > 0
          ? ` Unlocked: ${body.unlockedFeatures.join(", ")}.`
          : "";
        zerothShowBanner(
          body.alreadyRedeemed
            ? `Invite code ${body.code || code} was already redeemed on your account.${unlocked}`
            : `Invite code ${body.code || code} redeemed${where}.${unlocked}`,
          { error: false }
        );
        return;
      }
      zerothShowBanner(zerothErrorMessage(body, "Could not redeem invite code."), {
        error: true,
        reauth: body && body.error === "reauth_required"
      });
    } catch (error) {
      zerothShowBanner(error instanceof Error ? error.message : "Network error", { error: true });
    } finally {
      zerothSetBusy(submitButton, false);
    }
    return;
  }

  if (form.id === "zeroth-account-passkey-register-form") {
    event.preventDefault();
    zerothShowBanner("");
    zerothSetBusy(submitButton, true, "Adding…");
    try {
      await zerothRegisterPasskey(form);
    } catch (error) {
      zerothSetPasskeyStatus("Failed", true);
      zerothShowBanner(error instanceof Error ? error.message : "Passkey registration failed", {
        error: true,
        reauth: error && error.code === "reauth_required"
      });
    } finally {
      zerothSetBusy(submitButton, false);
    }
    return;
  }

  if (form.dataset.zerothPasskeyRename) {
    event.preventDefault();
    zerothShowBanner("");
    const data = new FormData(form);
    const payload = {
      credentialId: String(data.get("credentialId") || "").trim(),
      label: String(data.get("label") || "").trim() || null
    };
    const headers = {
      "Accept": "application/json",
      "Content-Type": "application/json"
    };
    const csrf = zerothCsrfToken(form);
    if (csrf) headers["X-Zeroth-CSRF"] = csrf;
    zerothSetBusy(submitButton, true, "Saving…");
    try {
      const response = await fetch(form.action, {
        method: "PATCH",
        credentials: "include",
        headers,
        body: JSON.stringify(payload)
      });
      let body = {};
      try { body = await response.json(); } catch (_) {}
      if (response.ok) {
        window.location.reload();
        return;
      }
      zerothShowBanner(zerothErrorMessage(body, "Could not rename passkey"), {
        error: true,
        reauth: body && body.error === "reauth_required"
      });
    } catch (error) {
      zerothShowBanner(error instanceof Error ? error.message : "Network error", { error: true });
    } finally {
      zerothSetBusy(submitButton, false);
    }
    return;
  }

  if (form.id === "zeroth-password-reset-request-form") {
    event.preventDefault();
    zerothShowBanner("");
    const data = new FormData(form);
    const email = String(data.get("email") || "").trim();
    if (!email) {
      zerothShowBanner("Enter your account email address.", { error: true });
      return;
    }
    zerothSetBusy(submitButton, true, "Sending…");
    try {
      const response = await fetch(form.action, {
        method: "POST",
        credentials: "include",
        headers: { "Accept": "application/json", "Content-Type": "application/json" },
        body: JSON.stringify({ email })
      });
      let body = {};
      try { body = await response.json(); } catch (_) {}
      if (response.ok) {
        form.reset();
        zerothShowBanner(
          body.message || "If an account with a password exists for that email, a reset link has been sent.",
          { error: false }
        );
        return;
      }
      zerothShowBanner(zerothErrorMessage(body, "Could not request password reset"), { error: true });
    } catch (error) {
      zerothShowBanner(error instanceof Error ? error.message : "Network error", { error: true });
    } finally {
      zerothSetBusy(submitButton, false);
    }
    return;
  }

  if (form.id === "zeroth-password-change-form") {
    event.preventDefault();
    zerothShowBanner("");
    const data = new FormData(form);
    const currentPassword = String(data.get("currentPassword") || "");
    const newPassword = String(data.get("newPassword") || "");
    const confirmNewPassword = String(data.get("confirmNewPassword") || "");
    if (newPassword !== confirmNewPassword) {
      zerothShowBanner("New password and confirmation do not match.", { error: true });
      return;
    }
    const payload = { newPassword };
    if (currentPassword) payload.currentPassword = currentPassword;
    const headers = {
      "Accept": "application/json",
      "Content-Type": "application/json"
    };
    const csrf = zerothCsrfToken(form);
    if (csrf) headers["X-Zeroth-CSRF"] = csrf;
    zerothSetBusy(submitButton, true, "Saving…");
    try {
      const response = await fetch(form.action, {
        method: "POST",
        credentials: "include",
        headers,
        body: JSON.stringify(payload)
      });
      let body = {};
      try { body = await response.json(); } catch (_) {}
      if (response.ok) {
        form.reset();
        zerothShowBanner("Password updated. Other active sessions were signed out.", { error: false });
        return;
      }
      zerothShowBanner(zerothErrorMessage(body, "Could not update password"), {
        error: true,
        reauth: body && body.error === "reauth_required"
      });
    } catch (error) {
      zerothShowBanner(error instanceof Error ? error.message : "Network error", { error: true });
    } finally {
      zerothSetBusy(submitButton, false);
    }
    return;
  }

  if (form.id === "zeroth-delete-account-form") {
    event.preventDefault();
    zerothShowBanner("");
    const data = new FormData(form);
    if (String(data.get("confirmation") || "").trim() !== "DELETE") {
      zerothShowBanner("Type DELETE in all caps to confirm account deletion.", { error: true });
      return;
    }
    const headers = { "Accept": "application/json" };
    const csrf = zerothCsrfToken(form);
    if (csrf) headers["X-Zeroth-CSRF"] = csrf;
    zerothSetBusy(submitButton, true, "Deleting…");
    try {
      const response = await fetch(form.action, {
        method: "DELETE",
        credentials: "include",
        headers
      });
      let body = {};
      try { body = await response.json(); } catch (_) {}
      if (response.ok) {
        window.location.assign("/login");
        return;
      }
      const dialog = document.getElementById("zeroth-delete-account-dialog");
      if (dialog instanceof HTMLDialogElement && dialog.open) dialog.close();
      zerothShowBanner(zerothErrorMessage(body, "Could not delete account"), {
        error: true,
        reauth: body && body.error === "reauth_required"
      });
    } catch (error) {
      zerothShowBanner(error instanceof Error ? error.message : "Network error", { error: true });
    } finally {
      zerothSetBusy(submitButton, false);
    }
    return;
  }

  if (!form.dataset.zerothMethod) {
    return;
  }
  event.preventDefault();
  zerothShowBanner("");
  const method = form.dataset.zerothMethod.toUpperCase();
  const options = {
    method,
    credentials: "include",
    headers: { "Accept": "application/json" }
  };
  const csrf = zerothCsrfToken(form);
  if (csrf) {
    options.headers["X-Zeroth-CSRF"] = csrf;
  }
  if (method === "POST") {
    options.body = new FormData(form);
  }
  if (method === "PATCH") {
    const data = new FormData(form);
    const payload = {};
    const displayName = String(data.get("displayName") || "").trim();
    const pictureUrl = String(data.get("pictureUrl") || "").trim();
    const pictureInput = form.elements.pictureUrl;
    if (displayName) payload.displayName = displayName;
    if (pictureUrl) {
      payload.pictureUrl = pictureUrl;
    } else if (pictureInput instanceof HTMLInputElement && pictureInput.defaultValue.trim()) {
      payload.pictureUrl = null;
    }
    if (Object.keys(payload).length === 0) {
      window.location.reload();
      return;
    }
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(payload);
  }
  zerothSetBusy(submitButton, true, "Working…");
  try {
    const response = await fetch(form.action, options);
    if (response.ok) {
      window.location.reload();
      return;
    }
    let body = {};
    try {
      body = await response.json();
    } catch (_) {}
    zerothShowBanner(zerothErrorMessage(body, "Request failed"), {
      error: true,
      reauth: body && body.error === "reauth_required"
    });
  } catch (error) {
    zerothShowBanner(error instanceof Error ? error.message : "Network error", { error: true });
  } finally {
    zerothSetBusy(submitButton, false);
  }
});

document.addEventListener("click", (event) => {
  const target = event.target;
  if (!(target instanceof Element)) return;
  const toggleBtn = target.closest("[data-zeroth-toggle-password]");
  if (toggleBtn instanceof HTMLButtonElement) {
    const input = document.getElementById(toggleBtn.dataset.zerothTogglePassword || "");
    if (input instanceof HTMLInputElement) {
      const showing = input.type === "text";
      input.type = showing ? "password" : "text";
      toggleBtn.textContent = showing ? "Show" : "Hide";
      toggleBtn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
    }
    return;
  }
  const walletButton = document.getElementById("zeroth-wallet-login");
  if (
    walletButton instanceof HTMLButtonElement &&
    (target === walletButton || walletButton.contains(target))
  ) {
    event.preventDefault();
    zerothShowBanner("");
    zerothSetBusy(walletButton, true, "Connecting…");
    zerothSignInWithWallet(walletButton).catch((error) => {
      zerothSetWalletStatus("Failed", true);
      zerothShowBanner(error instanceof Error ? error.message : "Wallet sign in failed", { error: true });
    }).finally(() => {
      zerothSetBusy(walletButton, false);
    });
    return;
  }
  const button = document.getElementById("zeroth-account-passkey-login");
  if (!(button instanceof HTMLButtonElement) || (target !== button && !button.contains(target))) return;
  event.preventDefault();
  zerothShowBanner("");
  zerothSetBusy(button, true, "Signing in…");
  zerothSignInWithPasskey(button).catch((error) => {
    zerothSetPasskeyStatus("Failed", true);
    zerothShowBanner(error instanceof Error ? error.message : "Passkey sign in failed", { error: true });
  }).finally(() => {
    zerothSetBusy(button, false);
  });
});

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", () => {
    zerothStartConditionalPasskeySignIn();
  }, { once: true });
} else {
  zerothStartConditionalPasskeySignIn();
}
"#;

/// Client-side script for the Zeroth administration surface.
pub const ZEROTH_CLIENTS_ADMIN_SCRIPT: &str = include_str!("admin.js");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_url_preserves_authorize_context() {
        let mut config = ZerothUiConfig::new(
            "https://id.example.com",
            "ios-client",
            "wavey://auth/callback",
        );
        config.state = Some("state-1".to_owned());
        config.nonce = Some("nonce-1".to_owned());
        config.max_age = Some(300);
        config.code_challenge = Some("challenge-1".to_owned());

        let url = Url::parse(&provider_authorize_url(&config, well_known::APPLE)).unwrap();

        assert_eq!(url.path(), "/authorize");
        assert_eq!(query(&url, "client_id"), Some("ios-client".to_owned()));
        assert_eq!(
            query(&url, "redirect_uri"),
            Some("wavey://auth/callback".to_owned())
        );
        assert_eq!(query(&url, "provider"), Some("apple".to_owned()));
        assert_eq!(query(&url, "state"), Some("state-1".to_owned()));
        assert_eq!(query(&url, "nonce"), Some("nonce-1".to_owned()));
        assert_eq!(query(&url, "max_age"), Some("300".to_owned()));
        assert_eq!(
            query(&url, "code_challenge_method"),
            Some("S256".to_owned())
        );
    }

    #[test]
    fn provider_url_can_target_hosted_login() {
        let mut config = ZerothUiConfig::new(
            "https://id.example.com",
            "browser-client",
            "https://app.example.com/home",
        );
        config.provider_authorize_path = "/login".to_owned();
        config.return_to = Some("https://app.example.com/home".to_owned());

        let url = Url::parse(&provider_authorize_url(&config, well_known::GOOGLE)).unwrap();

        assert_eq!(url.path(), "/login");
        assert_eq!(query(&url, "client_id"), Some("browser-client".to_owned()));
        assert_eq!(
            query(&url, "return_to"),
            Some("https://app.example.com/home".to_owned())
        );
        assert_eq!(query(&url, "provider"), Some("google".to_owned()));
        assert_eq!(query(&url, "response_type"), None);
        assert_eq!(query(&url, "code_challenge"), None);
    }

    #[test]
    fn provider_link_url_preserves_return_context() {
        let mut config = ZerothUiConfig::new(
            "https://id.example.com",
            "web-client",
            "https://app.example.com/auth/callback",
        );
        config.state = Some("state-1".to_owned());
        config.return_to = Some("https://app.example.com/settings".to_owned());

        let url = Url::parse(&provider_link_url(&config, well_known::SPOTIFY)).unwrap();

        assert_eq!(url.path(), "/identities/link");
        assert_eq!(query(&url, "provider"), Some("spotify".to_owned()));
        assert_eq!(
            query(&url, "return_to"),
            Some("https://app.example.com/settings".to_owned())
        );
        assert_eq!(query(&url, "state"), Some("state-1".to_owned()));
        assert_eq!(query(&url, "code_challenge"), None);
    }

    #[test]
    fn enterprise_provider_choices_keep_distinct_oauth_routing() {
        let config = ZerothUiConfig::new(
            "https://id.example.com",
            "enterprise-app",
            "https://app.example.com/callback",
        );
        for (provider, id, label) in [
            (ProviderUi::entra(false), "entra", "Microsoft Entra"),
            (
                ProviderUi::google_workspace(false),
                "google_workspace",
                "Google Workspace",
            ),
        ] {
            assert_eq!(provider.label, label);
            let url = Url::parse(&provider_authorize_url(&config, &provider.id)).unwrap();
            assert_eq!(query(&url, "provider").as_deref(), Some(id));
            assert_eq!(query(&url, "client_id").as_deref(), Some("enterprise-app"));
            assert_ne!(provider.id, ProviderUi::google(false).id);
        }
    }

    #[test]
    fn enterprise_only_login_omits_local_authentication_forms_and_keeps_provider() {
        for provider in [
            ProviderUi::entra(false),
            ProviderUi::google_workspace(false),
        ] {
            for login_style in [None, Some("yl-vin")] {
                let mut state = ZerothUiState::new(ZerothUiConfig::new(
                    "https://id.example.com",
                    "enterprise-app",
                    "https://app.example.com/callback",
                ));
                state.config.provider_authorize_path = "/login".into();
                state.config.link_identities = false;
                state.config.allow_local_login = false;
                // The global local-login gate wins even if method flags or a
                // specialized social-login theme were enabled elsewhere.
                state.config.show_passkey_login = true;
                state.config.show_magic_link_login = true;
                state.theme.login_style = login_style.map(str::to_owned);
                state.providers = vec![provider.clone()];
                let html = render_account_html(state);
                assert!(html.contains(&format!("Continue with {}", provider.label)));
                assert!(html.contains(&format!("provider={}", provider.id)));
                for forbidden in [
                    "Connect wallet",
                    "Email and password",
                    "Use passkey",
                    "Continue with email",
                    "zeroth-magic-link-form",
                    "zeroth-account-passkey-register-form",
                    "zeroth-more-options",
                ] {
                    assert!(!html.contains(forbidden), "{forbidden} in enterprise login");
                }
            }
        }
    }

    #[test]
    fn login_mode_keeps_connected_providers_clickable() {
        let mut state = ZerothUiState::new(ZerothUiConfig::new(
            "https://id.example.com",
            "ios-client",
            "wavey://auth/callback",
        ));
        state.config.link_identities = false;
        state.profile = Some(ProfileUi {
            sub: "usr_123".to_owned(),
            email: Some("user@example.com".to_owned()),
            email_verified: true,
            display_name: Some("Example User".to_owned()),
            picture_url: None,
        });
        state.providers = vec![ProviderUi::google(true)];

        let html = render_account_html(state);

        assert!(html.contains("Continue"));
        assert!(html.contains("/authorize"));
        assert!(!html.contains("Connected</a>"));
    }

    #[test]
    fn hosted_login_html_uses_z_branding() {
        let mut state = ZerothUiState::new(ZerothUiConfig::new(
            "https://id.example.com",
            "browser-client",
            "https://id.example.com/admin",
        ));
        state.config.provider_authorize_path = "/login".to_owned();
        state.config.return_to = Some("https://id.example.com/admin".to_owned());
        state.config.link_identities = false;
        state.providers = vec![ProviderUi::apple(false), ProviderUi::google(false)];

        let html = render_account_html(state);
        let provider_index = html.find("zeroth-provider-list").unwrap();
        let password_index = html.find("zeroth-login-form").unwrap();

        assert!(html.contains("zeroth-login-mode"));
        assert!(html.contains("zeroth-brand"));
        assert!(html.contains(">Z<"));
        assert!(html.contains("Identity"));
        assert!(!html.contains("zeroth-hero-mark"));
        assert!(!html.contains("zeroth-login-intro-copy"));
        assert!(!html.contains(">SSO<"));
        assert!(html.contains("Sign in"));
        assert!(provider_index < password_index);
        assert!(html.contains("Continue with Apple"));
        assert!(html.contains("Continue with Google"));
        assert!(html.contains("Email and password"));
        assert!(!html.contains("Create account"));
        assert!(!html.contains("Create password"));
        assert!(html.contains("zeroth-status zeroth-hidden"));
        assert!(html.contains("/password/login"));
        assert!(html.contains("/wallet/challenge"));
        assert!(html.contains("/wallet/verify"));
        assert!(html.contains("zeroth-wallet-login"));
        assert!(html.contains("Connect wallet"));
        assert!(!html.contains("/magic-links"));
        assert!(!html.contains("Continue with email"));
        assert!(!html.contains("zeroth-account-passkey-login"));
        assert!(!html.contains("Use passkey"));
        assert!(html.contains("zeroth-login-card"));
        assert!(html.contains("zeroth-panel zeroth-hidden"));
        assert!(html.contains("provider=apple"));
        assert!(!html.contains("appleid.cdn-apple.com/appleid/button"));
    }

    #[test]
    fn yl_vin_login_is_a_dedicated_icon_apple_and_email_surface() {
        let mut state = ZerothUiState::new(ZerothUiConfig::new(
            "https://id.yl.vin",
            "yl-web",
            "https://yl.vin/auth/callback",
        ))
        .with_product_name("YL.VIN")
        .with_theme(ZerothUiTheme {
            brand_icon: Some("https://yl.vin/appicon.png".to_owned()),
            login_style: Some("yl-vin".to_owned()),
            ..ZerothUiTheme::default()
        });
        state.config.link_identities = false;
        state.config.return_to = Some("https://yl.vin/admin/".to_owned());
        state.config.show_magic_link_login = true;
        state.providers = vec![ProviderUi::apple(false)];

        let html = render_account_document(state);

        assert!(html.contains("class=\"yl-login\""));
        assert!(html.contains("class=\"yl-login-icon\""));
        assert!(html.contains("src=\"https://yl.vin/appicon.png\""));
        assert!(html.contains("rel=\"icon\" href=\"https://yl.vin/appicon.png\""));
        assert!(html.contains("<title>Sign in</title>"));
        assert!(html.contains("aria-label=\"Sign in with Apple\""));
        assert!(html.contains("appleid.cdn-apple.com/appleid/button"));
        assert!(html.contains("placeholder=\"Email\""));
        assert!(html.contains("Continue with email"));
        assert!(!html.contains("zeroth-shell"));
        assert!(!html.contains("zeroth-sidebar"));
        assert!(!html.contains("zeroth-topbar"));
        assert!(!html.contains("YL.VIN</title>"));
        assert!(!html.contains(">yl.vin<"));
        assert!(!html.contains("Continue with Google"));
        assert!(!html.contains("More options"));
        assert!(!html.contains("Email and password"));
        assert!(!html.contains("Use passkey"));
        assert!(!html.contains("Connect wallet"));
        assert!(!html.contains("profile-menu.js"));
    }

    #[test]
    fn product_name_does_not_implicitly_enable_yl_vin_layout() {
        let mut state = ZerothUiState::new(ZerothUiConfig::new(
            "https://id.yl.vin",
            "yl-web",
            "https://yl.vin/auth/callback",
        ))
        .with_product_name("YL.VIN");
        state.config.link_identities = false;
        state.providers = vec![ProviderUi::apple(false)];

        let html = render_account_html(state);

        assert!(html.contains("zeroth-login-mode"));
        assert!(!html.contains("zeroth-yl-login"));
        assert!(!html.contains("zeroth-yl-app-icon"));
    }

    #[test]
    fn hosted_login_html_can_show_configured_passkey_and_magic_link_methods() {
        let mut state = ZerothUiState::new(ZerothUiConfig::new(
            "https://id.example.com",
            "browser-client",
            "https://id.example.com/admin",
        ));
        state.config.provider_authorize_path = "/login".to_owned();
        state.config.return_to = Some("https://id.example.com/admin".to_owned());
        state.config.link_identities = false;
        state.config.show_passkey_login = true;
        state.config.show_magic_link_login = true;

        let html = render_account_html(state);

        assert!(html.contains("/magic-links"));
        assert!(html.contains("Continue with email"));
        assert!(html.contains("Continue"));
        assert!(html.contains("zeroth-account-passkey-login"));
        assert!(html.contains("Use passkey"));
        assert!(html.contains("autocomplete=\"username webauthn\""));
        assert!(html.find("More options").unwrap() < html.find("Email and password").unwrap());
    }

    #[test]
    fn hosted_authorize_html_uses_normal_login_surface() {
        let mut state = ZerothUiState::new(ZerothUiConfig::new(
            "https://id.example.com",
            "browser-client",
            "https://app.example.com/auth/callback",
        ));
        state.config.link_identities = false;
        state.config.state = Some("state-1".to_owned());
        state.config.code_challenge = Some("challenge-1".to_owned());
        state.providers = vec![ProviderUi::apple(false), ProviderUi::google(false)];

        let html = render_account_html(state);
        let provider_index = html.find("zeroth-provider-list").unwrap();
        let password_index = html.find("zeroth-login-form").unwrap();

        assert!(html.contains("zeroth-login-mode"));
        assert!(provider_index < password_index);
        assert!(html.contains("Continue with Apple"));
        assert!(html.contains("Continue with Google"));
        assert!(html.contains("/authorize"));
        assert!(html.contains("code_challenge=challenge-1"));
        assert!(html.contains("state=state-1"));
    }

    #[test]
    fn account_document_omits_blank_profile_patch_fields() {
        let document = render_account_document(ZerothUiState::new(ZerothUiConfig::new(
            "https://id.example.com",
            "browser-client",
            "https://app.example.com/callback",
        )));

        assert!(document.contains("/favicon.svg"));
        assert!(document.contains("href=\"/ui.css\""));
        assert!(document.contains("src=\"/profile-menu.js\" defer"));
        assert!(document.contains("src=\"/ui.js\" defer"));
        assert!(!document.contains("<script>"));
        assert!(!document.contains("onclick="));
        assert!(!document.contains("src=\"\""));
        assert!(ZEROTH_UI_SCRIPT.contains("const payload = {};"));
        assert!(ZEROTH_UI_SCRIPT.contains("if (displayName) payload.displayName = displayName;"));
        assert!(ZEROTH_UI_SCRIPT.contains("payload.pictureUrl = null;"));
        assert!(ZEROTH_UI_SCRIPT.contains("JSON.stringify(payload)"));
        assert!(ZEROTH_UI_SCRIPT.contains("function zerothSignInWithWallet(button)"));
        assert!(ZEROTH_UI_SCRIPT.contains("personal_sign"));
        assert!(ZEROTH_UI_SCRIPT.contains("navigator.credentials.get"));
        assert!(ZEROTH_UI_SCRIPT.contains("isConditionalMediationAvailable"));
        assert!(ZEROTH_UI_SCRIPT.contains("mediation: \"conditional\""));
        assert!(ZEROTH_UI_SCRIPT.contains("zerothConditionalPasskeyAbortController"));
        assert!(ZEROTH_UI_SCRIPT.contains("/passkeys/authenticate/options"));
        assert!(ZEROTH_UI_SCRIPT.contains("function zerothSubmitAction(form, submitter)"));
        assert!(ZEROTH_UI_SCRIPT.contains("submitter.hasAttribute(\"formaction\")"));
        assert!(ZEROTH_UI_SCRIPT.contains("zerothSubmitAction(form, submitter)"));
        assert!(ZEROTH_UI_SCRIPT.contains("function zerothBindSectionNav()"));
        assert!(ZEROTH_UI_SCRIPT.contains("new URL(\"/magic-links/poll\""));
        assert!(ZEROTH_UI_SCRIPT.contains("method: \"POST\""));
        assert!(ZEROTH_UI_SCRIPT.contains("JSON.stringify({ pollToken })"));
        assert!(!ZEROTH_UI_SCRIPT.contains("url.searchParams.set(\"token\", pollToken)"));
        assert!(!ZEROTH_UI_SCRIPT.contains("window.alert("));
        assert!(!YL_VIN_LOGIN_SCRIPT.contains("window.alert("));
    }

    #[test]
    fn account_document_injects_login_theme_css() {
        let document = render_account_document(
            ZerothUiState::new(ZerothUiConfig::new(
                "https://id.example.com",
                "browser-client",
                "https://app.example.com/callback",
            ))
            .with_product_name("Acme")
            .with_theme(ZerothUiTheme {
                brand_icon: Some("https://assets.example.com/acme.avif".to_owned()),
                login_style: Some("minimal".to_owned()),
                header_background_from: Some("#101820".to_owned()),
                header_background_to: Some("#203a43".to_owned()),
                header_text_color: Some("#f7fafc".to_owned()),
                page_background_from: Some("#0b0a0f".to_owned()),
                page_background_to: Some("#000000".to_owned()),
                panel_background: Some("#15121a".to_owned()),
                panel_border_color: Some("#2d2635".to_owned()),
                text_color: Some("#f8f7fb".to_owned()),
                muted_text_color: Some("#a9a6b4".to_owned()),
                accent_color: Some("#ff2582".to_owned()),
                accent_hover_color: Some("#e61d72".to_owned()),
                accent_text_color: Some("#060609".to_owned()),
                ..ZerothUiTheme::default()
            }),
        );

        assert!(document.contains("<title>Acme</title>"));
        assert!(document.contains("--z-login-header-from: #101820;"));
        assert!(document.contains("--z-login-header-to: #203a43;"));
        assert!(document.contains("--z-login-header-text: #f7fafc;"));
        assert!(document.contains("--z-login-page-from: #0b0a0f;"));
        assert!(document.contains("--z-login-accent: #ff2582;"));
        assert!(document.contains("zeroth-login-minimal"));
        assert!(document.contains("https://assets.example.com/acme.avif"));
    }

    #[test]
    fn account_document_rejects_unsafe_theme_css() {
        let document = render_account_document(
            ZerothUiState::new(ZerothUiConfig::new(
                "https://id.example.com",
                "browser-client",
                "https://app.example.com/callback",
            ))
            .with_theme(ZerothUiTheme {
                header_background_from: Some("red;background:url(javascript:alert(1))".to_owned()),
                header_background_to: Some("#f60".to_owned()),
                header_text_color: Some("var(--unsafe-login-text)".to_owned()),
                accent_color: Some("#fff;position:fixed".to_owned()),
                ..ZerothUiTheme::default()
            }),
        );

        assert!(document.contains("--z-login-header-to: #f60;"));
        assert!(!document.contains("javascript"));
        assert!(!document.contains("red;background"));
        assert!(!document.contains("var(--unsafe-login-text)"));
    }

    #[test]
    fn default_css_uses_subtle_black_brand_mark() {
        assert!(ZEROTH_UI_CSS.contains("--z-ink-deep: #0b0f19"));
        assert!(ZEROTH_UI_CSS.contains("#2d333b 0%, var(--z-ink)"));
        assert!(ZEROTH_UI_CSS.contains("rgba(31, 35, 40"));
        assert!(ZEROTH_UI_CSS.contains(":focus-visible"));
        assert!(ZEROTH_UI_CSS.contains("prefers-reduced-motion: reduce"));
        assert!(!ZEROTH_UI_CSS.contains("#ff7c12 0%, var(--z-orange)"));
        assert!(!ZEROTH_UI_CSS.contains("#0550ae 55%, #1a7f37"));
    }

    #[test]
    fn account_document_prefers_camel_case_error_descriptions() {
        let document = render_account_document(ZerothUiState::new(ZerothUiConfig::new(
            "https://id.example.com",
            "browser-client",
            "https://app.example.com/callback",
        )));

        assert!(document.contains("src=\"/ui.js\" defer"));
        assert!(ZEROTH_UI_SCRIPT.contains("function zerothErrorMessage(body, fallback)"));
        assert!(ZEROTH_UI_SCRIPT.contains("body.errorDescription || body.error_description"));
        assert!(ZEROTH_UI_SCRIPT.contains("zerothErrorMessage(body, \"Sign in failed\")"));
    }

    #[test]
    fn account_html_contains_core_surfaces() {
        let mut state = ZerothUiState::new(ZerothUiConfig::new(
            "https://id.example.com",
            "browser-client",
            "https://app.example.com/callback",
        ));
        state.profile = Some(ProfileUi {
            sub: "usr_123".to_owned(),
            email: Some("user@example.com".to_owned()),
            email_verified: true,
            display_name: Some("Example User".to_owned()),
            picture_url: None,
        });
        state.identities.push(IdentityUi {
            provider_id: well_known::GOOGLE.to_owned(),
            provider_subject: "google-user".to_owned(),
            email: Some("user@example.com".to_owned()),
            email_verified: true,
            unlink_disabled: true,
        });
        state.sessions.push(SessionUi {
            id: "ses_123".to_owned(),
            client_id: Some("browser-client".to_owned()),
            current: true,
            created_at: None,
            expires_at: None,
            last_used_at: None,
            user_agent: None,
        });
        state.sessions.push(SessionUi {
            id: "ses_other&device".to_owned(),
            client_id: Some("cli-client".to_owned()),
            current: false,
            created_at: None,
            expires_at: None,
            last_used_at: None,
            user_agent: None,
        });
        state.applications.push(ApplicationUi {
            client_id: "browser-client".to_owned(),
            name: "Browser".to_owned(),
            public_client: true,
            redirect_uris: vec!["https://app.example.com/callback".to_owned()],
            allowed_origins: vec!["https://app.example.com".to_owned()],
            allowed_email_domains: vec!["example.com".to_owned()],
        });

        let html = render_account_html(state);

        assert!(html.contains("Link"));
        assert!(html.contains("/identities/link"));
        assert!(html.contains("Profile"));
        assert!(html.contains("Identities"));
        assert!(html.contains("Sessions"));
        assert!(html.contains("Sign out other sessions"));
        assert!(html.contains("Passkeys"));
        assert!(html.contains("Password"));
        assert!(html.contains("Danger zone"));
        assert!(html.contains("Applications"));
        assert!(html.contains("Sign-in methods"));
        assert!(html.contains("https://id.example.com/admin"));
        assert!(html.contains("data-zeroth-profile-menu"));
        assert!(html.contains("Sign out"));
        assert!(html.contains("Revoke"));
        assert!(html.contains("/sessions?session_id=ses_other%26device"));
        assert!(html.contains("data-zeroth-method=\"DELETE\""));
        assert!(html.contains("id=\"security\""));
        assert!(!html.contains("zeroth-more-options"));
        assert!(!html.contains("zeroth-magic-link-form"));
        assert!(!html.contains("id=\"login\""));
        assert!(html.contains("Example User"));
        assert!(html.contains("google-user"));
    }

    #[test]
    fn account_html_hides_admin_link_when_disabled() {
        let mut state = ZerothUiState::new(ZerothUiConfig::new(
            "https://id.example.com",
            "browser-client",
            "https://app.example.com/callback",
        ));
        state.show_admin_link = false;
        state.profile = Some(ProfileUi {
            sub: "usr_member".to_owned(),
            email: Some("member@example.com".to_owned()),
            email_verified: true,
            display_name: Some("Member".to_owned()),
            picture_url: None,
        });
        let html = render_account_html(state);
        assert!(!html.contains(">Admin</a>"));
        assert!(html.contains("data-show-admin=\"false\""));
    }

    #[test]
    fn clients_admin_html_contains_management_surfaces_without_token() {
        let mut state =
            ClientsAdminUiState::new("https://id.example.com").with_product_name("Zeroth");
        state.clients.push(ClientAdminUi {
            client_id: "wavey-ios".to_owned(),
            name: "Wavey iOS".to_owned(),
            confidential: false,
            redirect_uris: vec!["wavey://auth/callback".to_owned()],
            allowed_origins: Vec::new(),
            allowed_email_domains: Vec::new(),
            enterprise_provider: Some("entra".to_owned()),
            issuer_token_audience: Some("yl-record-issuer".to_owned()),
            issuer_token_ttl_seconds: Some(300),
            account_sharing_mode: "global".to_owned(),
            account_tenant_id: "global".to_owned(),
            account_namespace: "global".to_owned(),
            visible_login_methods: vec!["passkey".to_owned()],
            disabled: false,
            has_secret: false,
            has_previous_secret: false,
            previous_secret_expires_at: None,
        });
        state.providers.push(ProviderAdminUi {
            id: well_known::APPLE.to_owned(),
            label: "Apple".to_owned(),
            kind: "oidc".to_owned(),
            enabled: true,
            client_id_configured: true,
            client_secret_configured: true,
            client_id_binding: "APPLE_CLIENT_ID".to_owned(),
            secret_binding_sets: vec![vec![
                "APPLE_TEAM_ID".to_owned(),
                "APPLE_KEY_ID".to_owned(),
                "APPLE_PRIVATE_KEY".to_owned(),
            ]],
            callback_url: "https://id.example.com/oauth2/callback".to_owned(),
            web_domain: Some("id.example.com".to_owned()),
            notes: Vec::new(),
            activation_requirements: Vec::new(),
            last_failure: None,
        });
        state.providers.push(ProviderAdminUi {
            id: well_known::SPOTIFY.to_owned(),
            label: "Spotify".to_owned(),
            kind: "oauth2".to_owned(),
            enabled: false,
            client_id_configured: true,
            client_secret_configured: true,
            client_id_binding: "SPOTIFY_CLIENT_ID".to_owned(),
            secret_binding_sets: vec![vec!["SPOTIFY_CLIENT_SECRET".to_owned()]],
            callback_url: "https://id.example.com/oauth2/callback".to_owned(),
            web_domain: None,
            notes: vec![
                "disabled_by_deployment".to_owned(),
                "spotify_development_mode_owner_premium_required".to_owned(),
                "spotify_development_mode_users_must_be_allowlisted".to_owned(),
            ],
            activation_requirements: vec![
                "Spotify app owner account has Premium while the app is in development mode"
                    .to_owned(),
                "Spotify test login user is allowlisted in the Spotify app Users Management tab"
                    .to_owned(),
                "Spotify current-user profile endpoint /v1/me returns HTTP 200 for an authorized user"
                    .to_owned(),
            ],
            last_failure: Some(ProviderFailureAdminUi {
                event_type: "provider.profile.failed".to_owned(),
                created_at: "1780000400".to_owned(),
                code: Some("invalid_response".to_owned()),
                description: Some("Spotify profile endpoint returned HTTP 403".to_owned()),
            }),
        });
        state.local_auth.push(LocalAuthAdminUi {
            id: "magic_link".to_owned(),
            label: "Magic link".to_owned(),
            enabled: true,
            credential_storage: "zeroth_magic_links".to_owned(),
            delivery: "cloudflare_email".to_owned(),
            delivery_status: Some(LocalAuthDeliveryAdminUi {
                last_issue_at: Some("1780000300".to_owned()),
                last_sent_at: None,
                last_failed_at: Some("1780000300".to_owned()),
                last_error: Some("email_internal_server_error".to_owned()),
                last_error_detail: Some(
                    "email.sending.error.internal_server [code: 10002]".to_owned(),
                ),
            }),
            notes: vec!["delivery_failed_recently".to_owned()],
        });
        state.users.push(UserAdminUi {
            user_id: "usr_123".to_owned(),
            email: Some("user@example.com".to_owned()),
            display_name: Some("Example User".to_owned()),
            disabled: false,
            admin: true,
            identity_count: 1,
            active_session_count: 1,
            created_at: Some("1780000000".to_owned()),
            updated_at: Some("1780000100".to_owned()),
        });
        state.events.push(EventAdminUi {
            event_id: "evt_123".to_owned(),
            event_type: "session.login".to_owned(),
            user_id: Some("usr_123".to_owned()),
            client_id: Some("wavey-ios".to_owned()),
            provider_id: Some(well_known::APPLE.to_owned()),
            created_at: Some("1780000200".to_owned()),
            details: Some(r#"{"mode":"hosted"}"#.to_owned()),
        });

        let html = render_clients_admin_html(state);

        assert!(html.contains("Identity administration"));
        assert!(html.contains("User Management"));
        assert!(html.contains("Authentication"));
        assert!(html.contains("Monitoring"));
        assert!(html.contains("My account"));
        assert!(html.contains("data-zeroth-tabs=\"true\""));
        assert!(html.contains("data-zeroth-panel-for=\"#overview\""));
        assert!(html.contains("data-zeroth-panel-for=\"#clients\""));
        assert!(html.contains("zeroth-overview-grid"));
        assert!(html.contains("Admin access"));
        assert!(html.contains("Bootstrap token"));
        assert!(html.contains("Sign in"));
        assert!(html.contains("data-zeroth-profile-menu"));
        assert!(html.contains("data-show-admin=\"false\""));
        assert!(!html.contains("zeroth-admin-logout"));
        assert!(html.contains(
            "https://id.example.com/login?return_to=https%3A%2F%2Fid.example.com%2Fadmin"
        ));
        assert!(html.contains("Providers"));
        assert!(html.contains("Login methods"));
        assert!(html.contains("Database"));
        assert!(html.contains("zeroth-db-status-rows"));
        assert!(html.contains("zeroth-local-auth-rows"));
        assert!(html.contains("Users"));
        assert!(html.contains("Audit history"));
        assert!(html.contains("Needs attention"));
        assert!(html.contains("email_internal_server_error"));
        assert!(html.contains("zeroth-events-filter-form"));
        assert!(html.contains("Event type"));
        assert!(html.contains("Provider ID"));
        assert!(html.contains("Applications"));
        assert!(html.contains("Client editor"));
        assert!(html.contains("Required enterprise sign-in"));
        assert!(html.contains("name=\"enterpriseProvider\""));
        assert!(html.contains("data-client-enterprise-provider=\"entra\""));
        assert!(html.contains("Google Workspace"));
        assert!(html.contains("Visible login methods"));
        assert!(html.contains("Issuer token audience"));
        assert!(html.contains("Issuer token TTL (seconds)"));
        assert!(html.contains("zeroth-client-show-passkey"));
        assert!(html.contains("zeroth-client-show-magic-link"));
        assert!(html.contains("Apple"));
        assert!(html.contains("Spotify"));
        assert!(html.contains("Disabled"));
        assert!(html.contains("disabled_by_deployment"));
        assert!(html.contains("spotify_development_mode_owner_premium_required"));
        assert!(html.contains("Spotify current-user profile endpoint /v1/me returns HTTP 200"));
        assert!(html.contains("provider.profile.failed"));
        assert!(html.contains("Spotify profile endpoint returned HTTP 403"));
        assert!(html.contains("Magic link"));
        assert!(html.contains("zeroth_magic_links"));
        assert!(html.contains("usr_123"));
        assert!(html.contains("session.login"));
        assert!(html.contains("wavey-ios"));
        assert!(html.contains("passkey"));
        assert!(html.contains("wavey://auth/callback"));
        assert!(!html.contains("super-secret-admin-token"));
    }

    #[test]
    fn clients_admin_document_includes_client_management_script() {
        let document = render_clients_admin_document(
            ClientsAdminUiState::new("https://id.example.com").with_product_name("Zeroth"),
        );

        assert!(document.contains("/favicon.svg"));
        assert!(document.contains("href=\"/ui.css\""));
        assert!(document.contains("href=\"/admin.css\""));
        assert!(document.contains("src=\"/profile-menu.js\" defer"));
        assert!(document.contains("src=\"/admin.js\" defer"));
        assert!(!document.contains("<script>"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("zeroth.adminToken"));
        assert!(!ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("sessionStorage.setItem("));
        assert!(!ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("window.confirm("));
        assert!(!ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("window.prompt("));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("fetch(path"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("loadAdmin().catch"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("/__zeroth/db/status"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("/__zeroth/db/ensure"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("/local-auth/status"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("allowError"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("Database setup incomplete"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("renderDbStatus"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("/clients"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("/users"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("/providers/status"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("/events"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("URLSearchParams"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("event_type"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("function bindSectionNav()"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("panel.hidden ="));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("zeroth-page-title"));
    }

    #[test]
    fn clients_admin_state_builds_hosted_login_url() {
        let state = ClientsAdminUiState::new("https://id.example.com/");

        assert_eq!(
            state.admin_login_url,
            "https://id.example.com/login?return_to=https%3A%2F%2Fid.example.com%2Fadmin"
        );

        let state = ClientsAdminUiState::new("https://id.example.com")
            .with_admin_login_url("https://id.example.com/login?return_to=custom");
        assert_eq!(
            state.admin_login_url,
            "https://id.example.com/login?return_to=custom"
        );
    }

    #[test]
    fn branded_obsidian_login_renders_lockup_verification_code_and_hides_more_options() {
        let mut config = ZerothUiConfig::new(
            "https://id.wavey.io",
            "wavey-io",
            "https://app.wavey.io/auth/callback",
        );
        config.show_magic_link_login = true;
        let mut default_state = ZerothUiState::new(config.clone())
            .with_product_name("WAVEY")
            .with_theme(ZerothUiTheme {
                brand_icon: Some("https://wavey.io/assets/brand/needletail-mark-128.png".to_owned()),
                login_style: Some("branded".to_owned()),
                page_background_from: Some("#07070b".to_owned()),
                page_background_to: Some("#0b0c14".to_owned()),
                panel_background: Some("#11131e".to_owned()),
                panel_border_color: Some("#262b42".to_owned()),
                text_color: Some("#f5f6fb".to_owned()),
                muted_text_color: Some("#8f98b8".to_owned()),
                accent_color: Some("#ff2582".to_owned()),
                accent_hover_color: Some("#ff4898".to_owned()),
                accent_text_color: Some("#ffffff".to_owned()),
                subtitle: Some("NEEDLETAIL MEDIA MESH".to_owned()),
                tagline: Some("Enter your email for a one-time sign-in link.".to_owned()),
                wordmark_color: Some("#ff2582".to_owned()),
                hide_more_options: true,
                ..ZerothUiTheme::default()
            });
        default_state.providers.clear();

        let default_doc = render_account_document(default_state);
        assert!(default_doc.contains("zeroth-login-branded"));
        assert!(default_doc.contains("Continue with Magic Link"));
        assert!(!default_doc.contains("zeroth-magic-link-code-form"));
        assert!(!default_doc.contains("zeroth-magic-code"));

        config.show_magic_link_verification_code = true;
        let mut state = ZerothUiState::new(config)
            .with_product_name("WAVEY")
            .with_theme(ZerothUiTheme {
                brand_icon: Some("https://wavey.io/assets/brand/needletail-mark-128.png".to_owned()),
                login_style: Some("branded".to_owned()),
                page_background_from: Some("#07070b".to_owned()),
                page_background_to: Some("#0b0c14".to_owned()),
                panel_background: Some("#11131e".to_owned()),
                panel_border_color: Some("#262b42".to_owned()),
                text_color: Some("#f5f6fb".to_owned()),
                muted_text_color: Some("#8f98b8".to_owned()),
                accent_color: Some("#ff2582".to_owned()),
                accent_hover_color: Some("#ff4898".to_owned()),
                accent_text_color: Some("#ffffff".to_owned()),
                subtitle: Some("NEEDLETAIL MEDIA MESH".to_owned()),
                tagline: Some("Enter your email for a one-time sign-in link.".to_owned()),
                wordmark_color: Some("#ff2582".to_owned()),
                hide_more_options: true,
                ..ZerothUiTheme::default()
            });
        state.providers.clear();

        let doc = render_account_document(state);
        assert!(doc.contains("zeroth-login-branded"));
        assert!(doc.contains("needletail-mark-128.png"));
        assert!(doc.contains("NEEDLETAIL MEDIA MESH"));
        assert!(doc.contains("--z-login-wordmark: #ff2582;"));
        assert!(doc.contains("Continue with Magic Link"));
        assert!(doc.contains("zeroth-magic-link-code-form"));
        assert!(doc.contains("zeroth-magic-code"));
        assert!(!doc.contains("zeroth-more-options"));
        assert!(!doc.contains("Connect wallet"));
        assert!(!doc.contains(r#"<span class="zeroth-mark">Z</span>"#));
        assert!(!doc.contains(r#"<span class="zeroth-brand-subtitle">Identity</span>"#));
        assert!(doc.contains("zeroth-mark-img"));
    }

    #[test]
    fn invite_code_field_renders_on_login_surfaces_without_links() {
        let mut config = ZerothUiConfig::new(
            "https://id.wavey.baby",
            "wavey-baby",
            "https://wavey.baby/auth/callback",
        );
        config.show_magic_link_login = true;
        config.show_invite_code = true;
        config.invite_code_required = true;

        let mut yl_state = ZerothUiState::new(config.clone())
            .with_product_name("wavey.baby")
            .with_theme(ZerothUiTheme {
                login_style: Some("yl-vin".to_owned()),
                ..ZerothUiTheme::default()
            });
        yl_state.providers.clear();
        let yl_html = render_account_html(yl_state);
        assert!(yl_html.contains("id=\"zeroth-invite-code\""));
        assert!(yl_html.contains("name=\"inviteCode\""));
        assert!(yl_html.contains("Invite code (new accounts)"));
        assert!(!yl_html.contains("/invite/"));
        assert!(YL_VIN_LOGIN_SCRIPT.contains("payload.inviteCode = inviteCode"));

        config.invite_code_required = false;
        let standard_state = ZerothUiState::new(config);
        let standard_html = render_account_html(standard_state);
        assert!(standard_html.contains("id=\"zeroth-invite-code\""));
        assert!(standard_html.contains("Invite code (optional)"));
        assert!(standard_html.contains("placeholder=\"XXXX-XXXX\""));
        let magic_form_html = &standard_html[standard_html.find("id=\"zeroth-magic-link-form\"").unwrap()..];
        assert!(
            magic_form_html.find("id=\"zeroth-magic-email\"").unwrap()
                < magic_form_html.find("id=\"zeroth-invite-code\"").unwrap()
        );
        assert!(
            magic_form_html.find("id=\"zeroth-invite-code\"").unwrap()
                < magic_form_html.find("type=\"submit\"").unwrap()
        );
        assert!(ZEROTH_UI_SCRIPT.contains("payload.inviteCode = inviteCode"));
        assert!(ZEROTH_UI_SCRIPT.contains("zeroth-invite-redeem-form"));
        assert!(ZEROTH_CLIENTS_ADMIN_SCRIPT.contains("const invitesEndpoint = \"/invites\";"));
    }

    fn query(url: &Url, key: &str) -> Option<String> {
        url.query_pairs()
            .find_map(|(name, value)| (name == key).then(|| value.into_owned()))
    }
}
