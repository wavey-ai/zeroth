import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../../..");

function readRepoFile(relativePath) {
  return fs.readFileSync(path.join(repoRoot, relativePath), "utf8");
}

function extractRustRawString(source, constName) {
  const regex = new RegExp(`const\\s+${constName}:\\s*&str\\s*=\\s*r(#*)"([\\s\\S]*?)"\\1;`);
  const match = source.match(regex);
  assert.ok(match, `expected to find Rust raw string constant ${constName}`);
  return match[2];
}

test("all served browser scripts parse cleanly as valid JavaScript", () => {
  const adminJs = readRepoFile("crates/zeroth-ui/src/admin.js");
  const uiLib = readRepoFile("crates/zeroth-ui/src/lib.rs");
  const workerLib = readRepoFile("crates/zeroth-worker/src/lib.rs");

  const scripts = [
    ["admin.js", adminJs],
    ["ui.js", extractRustRawString(uiLib, "ZEROTH_UI_SCRIPT")],
    ["yl-login.js", extractRustRawString(uiLib, "YL_VIN_LOGIN_SCRIPT")],
    ["profile-menu.js", extractRustRawString(workerLib, "ZEROTH_PROFILE_MENU_JS")],
    ["profile-panel.js", extractRustRawString(workerLib, "ZEROTH_PROFILE_PANEL_JS")],
  ];

  for (const [name, source] of scripts) {
    assert.doesNotThrow(
      () => new vm.Script(source, { filename: name }),
      `${name} must parse without JavaScript syntax errors`,
    );
  }
});

test("hosted UI and admin scripts avoid native blocking dialogs and unsafe token storage", () => {
  const adminJs = readRepoFile("crates/zeroth-ui/src/admin.js");
  const uiLib = readRepoFile("crates/zeroth-ui/src/lib.rs");
  const uiJs = extractRustRawString(uiLib, "ZEROTH_UI_SCRIPT");
  const ylJs = extractRustRawString(uiLib, "YL_VIN_LOGIN_SCRIPT");

  for (const [name, source] of [
    ["admin.js", adminJs],
    ["ui.js", uiJs],
    ["yl-login.js", ylJs],
  ]) {
    assert.equal(source.includes("window.alert("), false, `${name} must not call window.alert`);
    assert.equal(source.includes("window.confirm("), false, `${name} must not call window.confirm`);
    assert.equal(source.includes("window.prompt("), false, `${name} must not call window.prompt`);
  }

  assert.equal(
    adminJs.includes("sessionStorage.setItem("),
    false,
    "admin.js must not persist bootstrap tokens in sessionStorage",
  );
  const uiProductionCode = uiLib.split("#[cfg(test)]")[0];
  assert.equal(
    uiProductionCode.includes("onclick="),
    false,
    "zeroth-ui must not emit inline onclick handlers",
  );
});

test("worker CSP disallows unsafe-inline scripts and audit view has no inline script tag", () => {
  const workerLib = readRepoFile("crates/zeroth-worker/src/lib.rs");
  const cspMatch = workerLib.match(/const\s+HTML_CONTENT_SECURITY_POLICY:\s*&str\s*=\s*"([^"]+)";/);
  assert.ok(cspMatch, "HTML_CONTENT_SECURITY_POLICY constant must exist");
  const csp = cspMatch[1];
  assert.ok(csp.includes("script-src 'self';"), "CSP must lock script-src to 'self'");
  assert.equal(
    csp.includes("script-src 'self' 'unsafe-inline'"),
    false,
    "CSP must not allow unsafe-inline scripts",
  );
  assert.equal(
    workerLib.includes("document.querySelectorAll('[data-audit-time]')"),
    false,
    "audit history HTML should format timestamps server-side without an inline script",
  );
});
