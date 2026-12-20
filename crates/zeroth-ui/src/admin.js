(() => {
  const tokenKey = "zeroth.adminToken";
  const clientsEndpoint = "/clients";
  const usersEndpoint = "/users";
  const tenantsEndpoint = "/tenants";
  const serviceClientsEndpoint = "/service-clients";
  const invitesEndpoint = "/invites";
  const providersEndpoint = "/providers/status";
  const localAuthEndpoint = "/local-auth/status";
  const eventsEndpoint = "/events";
  const dbStatusEndpoint = "/__zeroth/db/status";
  const dbEnsureEndpoint = "/__zeroth/db/ensure";
  const dbCleanupEndpoint = "/__zeroth/db/cleanup";
  const passkeyRegisterOptionsEndpoint = "/passkeys/register/options";
  const passkeyRegisterVerifyEndpoint = "/passkeys/register/verify";
  const passkeyAuthenticateOptionsEndpoint = "/passkeys/authenticate/options";
  const passkeyAuthenticateVerifyEndpoint = "/passkeys/authenticate/verify";
  const $ = (id) => document.getElementById(id);
  const rows = $("zeroth-client-rows");
  const userRows = $("zeroth-user-rows");
  const providerRows = $("zeroth-provider-rows");
  const localAuthRows = $("zeroth-local-auth-rows");
  const eventRows = $("zeroth-event-rows");
  const dbStatusRows = $("zeroth-db-status-rows");
  const count = $("zeroth-client-count");
  const userCount = $("zeroth-user-count");
  const eventCount = $("zeroth-event-count");
  const dbClientCount = $("zeroth-db-client-count");
  const dbStatus = $("zeroth-db-status");
  const status = $("zeroth-admin-status");
  const passkeyStatus = $("zeroth-passkey-status");
  const message = $("zeroth-admin-message");
  const tokenInput = $("zeroth-admin-token");
  const form = $("zeroth-client-form");
  const passkeyForm = $("zeroth-passkey-register-form");
  const eventFilterForm = $("zeroth-events-filter-form");
  const editorMode = $("zeroth-editor-mode");
  const tenantRows = $("zeroth-tenant-rows");
  const tenantForm = $("zeroth-tenant-form");
  const tenantEditor = $("zeroth-tenant-editor");
  const userFilterForm = $("zeroth-users-filter-form");
  let loadedUsers = [];
  let loadedUsersTenantId = "";
  let usersLoading = false;
  let userCursor = null;
  let nextUserCursor = null;
  let userPage = 1;
  let userSearchTimer = null;
  let loadedClients = [];
  let loadedTenants = [];
  let eventCursor = null;
  let nextEventCursor = null;
  let eventPage = 1;
  let eventRequestId = 0;
  let appliedEventParams = null;
  let userRequestId = 0;
  let editingTenant = null;
  let provisioningEpoch = 0;
  let scimStatus = null;
  let directoryStatus = null;
  const scimForm = $("zeroth-scim-form");
  const directoryForm = $("zeroth-google-directory-form");
  const serviceRows = $("zeroth-service-rows");
  const serviceForm = $("zeroth-service-form");
  const serviceEditor = $("zeroth-service-editor");
  const serviceTenantFilter = $("zeroth-service-tenant-filter");
  const inviteRows = $("zeroth-invite-rows");
  const inviteForm = $("zeroth-invite-form");
  const inviteEditor = $("zeroth-invite-editor");
  const inviteFilterForm = $("zeroth-invites-filter-form");
  const inviteDetail = $("zeroth-invite-detail");
  const inviteRedemptionRows = $("zeroth-invite-redemption-rows");
  let loadedInvites = [];
  let activeInviteDetail = null;
  let inviteRequestId = 0;
  let loadedServiceClients = [];
  let editingServiceClient = null;
  let serviceRequestId = 0;
  let serviceBusy = false;
  let inMemoryAdminToken = "";

  function setMessage(value, error = false) {
    if (!message) return;
    message.textContent = value;
    message.setAttribute("role", error ? "alert" : "status");
    message.setAttribute("aria-live", error ? "assertive" : "polite");
    if (error) {
      message.dataset.tone = "error";
    } else {
      delete message.dataset.tone;
    }
  }

  function setMetric(id, value) {
    const el = $(id);
    if (el) el.textContent = String(value);
  }

  function setButtonBusy(button, busy, busyLabel) {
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

  function openConfirmDialog({ title = "Confirm action", message: text, confirmLabel = "Confirm", danger = false, inputLabel = null, defaultValue = "" }) {
    const dialog = $("zeroth-confirm-dialog");
    const formEl = $("zeroth-confirm-dialog-form");
    const titleEl = $("zeroth-confirm-dialog-title");
    const msgEl = $("zeroth-confirm-dialog-message");
    const inputWrap = $("zeroth-confirm-dialog-input-wrap");
    const inputLabelEl = $("zeroth-confirm-dialog-input-label");
    const inputEl = $("zeroth-confirm-dialog-input");
    const okBtn = $("zeroth-confirm-dialog-ok");
    const cancelBtn = $("zeroth-confirm-dialog-cancel");
    if (!(dialog instanceof HTMLDialogElement) || !formEl) {
      return Promise.resolve(inputLabel ? null : false);
    }
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    titleEl.textContent = title;
    msgEl.textContent = text;
    okBtn.textContent = confirmLabel;
    okBtn.className = danger ? "zeroth-action zeroth-danger" : "zeroth-action zeroth-primary";
    if (inputLabel) {
      inputWrap.hidden = false;
      inputLabelEl.textContent = inputLabel;
      inputEl.value = defaultValue;
      inputEl.required = true;
    } else {
      inputWrap.hidden = true;
      inputEl.value = "";
      inputEl.required = false;
    }
    return new Promise((resolve) => {
      let settled = false;
      const finish = (result) => {
        if (settled) return;
        settled = true;
        formEl.removeEventListener("submit", onSubmit);
        cancelBtn.removeEventListener("click", onCancel);
        dialog.removeEventListener("cancel", onCancel);
        dialog.removeEventListener("close", onClose);
        if (dialog.open) dialog.close();
        if (previousFocus && previousFocus.isConnected) previousFocus.focus();
        resolve(result);
      };
      const onSubmit = (event) => {
        event.preventDefault();
        finish(inputLabel ? inputEl.value : true);
      };
      const onCancel = () => finish(inputLabel ? null : false);
      const onClose = () => finish(inputLabel ? null : false);
      formEl.addEventListener("submit", onSubmit);
      cancelBtn.addEventListener("click", onCancel);
      dialog.addEventListener("cancel", onCancel);
      dialog.addEventListener("close", onClose);
      dialog.showModal();
      if (inputLabel) {
        inputEl.focus();
        inputEl.select();
      } else {
        okBtn.focus();
      }
    });
  }

  function setPasskeyStatus(value, error = false) {
    if (!passkeyStatus) return;
    passkeyStatus.textContent = value;
    passkeyStatus.className = error ? "zeroth-status zeroth-status-warn" : "zeroth-status zeroth-status-ok";
  }

  function token() {
    return (tokenInput && tokenInput.value.trim()) || inMemoryAdminToken || "";
  }

  function bindSectionNav() {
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

  function splitLines(value) {
    return value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  }

  function bufferToBase64url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function base64urlToBuffer(value) {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }
    return bytes.buffer;
  }

  function creationOptionsFromServer(options) {
    const publicKey = Object.assign({}, options.publicKey);
    publicKey.challenge = base64urlToBuffer(publicKey.challenge);
    publicKey.user = Object.assign({}, publicKey.user, {
      id: base64urlToBuffer(publicKey.user.id)
    });
    publicKey.excludeCredentials = (publicKey.excludeCredentials || []).map((credential) => {
      const descriptor = {
        type: credential.type,
        id: base64urlToBuffer(credential.id)
      };
      if (Array.isArray(credential.transports) && credential.transports.length > 0) {
        descriptor.transports = credential.transports;
      }
      return descriptor;
    });
    return publicKey;
  }

  function requestOptionsFromServer(options) {
    const publicKey = Object.assign({}, options.publicKey);
    publicKey.challenge = base64urlToBuffer(publicKey.challenge);
    publicKey.allowCredentials = (publicKey.allowCredentials || []).map((credential) => ({
      type: credential.type,
      id: base64urlToBuffer(credential.id)
    }));
    return publicKey;
  }

  function registrationCredentialPayload(credential) {
    return {
      id: credential.id,
      rawId: bufferToBase64url(credential.rawId),
      response: {
        clientDataJSON: bufferToBase64url(credential.response.clientDataJSON),
        attestationObject: bufferToBase64url(credential.response.attestationObject),
        transports: typeof credential.response.getTransports === "function"
          ? credential.response.getTransports()
          : []
      }
    };
  }

  function authenticationCredentialPayload(credential) {
    return {
      id: credential.id,
      rawId: bufferToBase64url(credential.rawId),
      response: {
        clientDataJSON: bufferToBase64url(credential.response.clientDataJSON),
        authenticatorData: bufferToBase64url(credential.response.authenticatorData),
        signature: bufferToBase64url(credential.response.signature),
        userHandle: credential.response.userHandle
          ? bufferToBase64url(credential.response.userHandle)
          : null
      }
    };
  }

  function passkeysAvailable() {
    return Boolean(window.PublicKeyCredential && navigator.credentials);
  }

  function setText(parent, value, className) {
    const node = document.createElement("div");
    if (className) node.className = className;
    node.textContent = value;
    parent.appendChild(node);
    return node;
  }

  function setCountLabel(element, value, label) {
    if (!element) return;
    element.textContent = `${value} ${label}`;
  }

  function renderEmptyRows(target, colSpan) {
    target.replaceChildren();
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = colSpan;
    cell.className = "zeroth-empty";
    cell.textContent = "No matching records. Adjust the filters or refresh the list.";
    row.appendChild(cell);
    target.appendChild(row);
  }

  async function api(path, options = {}) {
    const allowError = Boolean(options.allowError);
    const bearer = token();
    const headers = Object.assign({ "Accept": "application/json" }, options.headers || {});
    if (bearer) headers.Authorization = `Bearer ${bearer}`;
    const method = String(options.method || "GET").toUpperCase();
    if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
      const host = document.querySelector("[data-zeroth-profile-menu]");
      const csrf = host && host.dataset.csrfToken;
      if (csrf) headers["X-Zeroth-CSRF"] = csrf;
    }
    const fetchOptions = Object.assign({}, options, { headers, credentials: "same-origin" });
    delete fetchOptions.allowError;
    const response = await fetch(path, fetchOptions);
    let body = null;
    try {
      body = await response.json();
    } catch (_) {}
    if (!response.ok && !allowError) {
      if (body && body.error === "reauth_required") {
        throw new Error("Recent authentication is required for this sensitive action. Click 'Sign in as administrator' in Overview to re-authenticate, then try again.");
      }
      throw new Error((body && (body.error_description || body.errorDescription || body.error)) || `HTTP ${response.status}`);
    }
    return body;
  }

  function clientFromRow(row) {
    return {
      id: row.dataset.clientId || "",
      name: row.dataset.clientName || "",
      confidential: row.dataset.clientConfidential === "true",
      disabled: row.dataset.clientDisabled === "true",
      redirectUris: splitLines(row.dataset.clientRedirects || ""),
      allowedOrigins: splitLines(row.dataset.clientOrigins || ""),
      allowedEmailDomains: splitLines(row.dataset.clientEmailDomains || ""),
      enterpriseProvider: row.dataset.clientEnterpriseProvider || "",
      accountSharingMode: row.dataset.clientAccountSharingMode || "global",
      accountTenantId: row.dataset.clientAccountTenantId || "global",
      accountNamespace: row.dataset.clientAccountNamespace || "global",
      visibleLoginMethods: splitLines(row.dataset.clientVisibleLoginMethods || ""),
      issuerTokenAudience: row.dataset.clientIssuerTokenAudience || "",
      issuerTokenTtlSeconds: row.dataset.clientIssuerTokenTtlSeconds || "",
      hasPreviousSecret: row.dataset.clientHasPreviousSecret === "true",
      previousSecretExpiresAt: row.dataset.clientPreviousSecretExpiresAt || ""
    };
  }

  function visibleLoginMethodsForClient(client) {
    return client.visibleLoginMethods || client.visible_login_methods || [];
  }

  function visibleLoginMethodLabel(client) {
    const methods = visibleLoginMethodsForClient(client);
    return methods.length > 0 ? methods.join(", ") : "-";
  }

  function hostWithSubdomain(hostname, subdomain) {
    const clean = String(subdomain || "").trim().toLowerCase().replace(/[^a-z0-9-]/g, "");
    if (!clean) return hostname;
    if (!hostname || hostname === "localhost" || /^[\d.]+$/.test(hostname)) return hostname;
    const labels = hostname.split(".");
    if (labels.length < 3) return `${clean}.${hostname}`;
    labels[0] = clean;
    return labels.join(".");
  }

  function rewriteUrlSubdomain(value, subdomain) {
    try {
      const url = new URL(value);
      url.hostname = hostWithSubdomain(url.hostname, subdomain);
      return url.toString();
    } catch (_) {
      return value;
    }
  }

  function cloneClient(client, subdomain) {
    const suffix = String(subdomain || "").trim().toLowerCase().replace(/[^a-z0-9-]/g, "");
    if (!suffix) return null;
    const id = String(client.id || "").trim();
    const name = String(client.name || "").trim();
    return {
      id: id ? `${id}-${suffix}` : suffix,
      name: name ? `${name} ${suffix}` : suffix,
      confidential: Boolean(client.confidential),
      disabled: false,
      redirectUris: (client.redirectUris || client.redirect_uris || []).map((value) => rewriteUrlSubdomain(value, suffix)),
      allowedOrigins: (client.allowedOrigins || client.allowed_origins || []).map((value) => rewriteUrlSubdomain(value, suffix)),
      allowedEmailDomains: client.allowedEmailDomains || client.allowed_email_domains || [],
      enterpriseProvider: client.enterpriseProvider || client.enterprise_provider || "",
      accountSharingMode: client.accountSharingMode || client.account_sharing_mode || "global",
      accountTenantId: client.accountTenantId || client.account_tenant_id || "",
      visibleLoginMethods: visibleLoginMethodsForClient(client),
      issuerTokenAudience: client.issuerTokenAudience || client.issuer_token_audience || "",
      issuerTokenTtlSeconds: client.issuerTokenTtlSeconds || client.issuer_token_ttl_seconds || ""
    };
  }

  async function cloneClientFromRow(row) {
    const source = clientFromRow(row);
    const requested = await openConfirmDialog({
      title: "Clone application",
      message: `Create a draft copy of ${source.name || source.id} with redirect URIs and origins rewritten for an environment subdomain.`,
      confirmLabel: "Create draft",
      inputLabel: "Environment subdomain",
      defaultValue: "dev"
    });
    if (requested === null) return;
    const client = cloneClient(source, requested);
    if (!client) {
      setMessage("Clone needs a subdomain", true);
      return;
    }
    fillForm(client, true);
    form.elements.id.disabled = false;
    editorMode.textContent = "Clone";
    setMessage("Review cloned env application, then save");
  }

  function fillForm(client, focus = false) {
    form.elements.id.value = client.id || "";
    form.elements.name.value = client.name || "";
    form.elements.type.value = client.confidential ? "confidential" : "public";
    form.elements.redirectUris.value = (client.redirectUris || client.redirect_uris || []).join("\n");
    form.elements.allowedOrigins.value = (client.allowedOrigins || client.allowed_origins || []).join("\n");
    form.elements.allowedEmailDomains.value = (client.allowedEmailDomains || client.allowed_email_domains || []).join("\n");
    form.elements.enterpriseProvider.value = client.enterpriseProvider || client.enterprise_provider || "";
    form.elements.accountSharingMode.value = client.accountSharingMode || client.account_sharing_mode || "global";
    form.elements.accountTenantId.value = client.accountTenantId || client.account_tenant_id || "";
    const visibleMethods = new Set(visibleLoginMethodsForClient(client));
    for (const checkbox of form.querySelectorAll("input[name='visibleLoginMethods']")) {
      checkbox.checked = visibleMethods.has(checkbox.value);
    }
    form.elements.issuerTokenAudience.value = client.issuerTokenAudience || client.issuer_token_audience || "";
    form.elements.issuerTokenTtlSeconds.value = client.issuerTokenTtlSeconds || client.issuer_token_ttl_seconds || "";
    form.elements.clientSecret.value = "";
    if (form.elements.rotateSecretGraceSeconds) form.elements.rotateSecretGraceSeconds.value = "0";
    if (form.elements.clearPreviousSecret) form.elements.clearPreviousSecret.checked = false;
    const prevNote = $("zeroth-client-previous-secret-note");
    if (prevNote) {
      const hasPrev = Boolean(client.hasPreviousSecret || client.has_previous_secret);
      const prevExp = client.previousSecretExpiresAt || client.previous_secret_expires_at;
      prevNote.textContent = hasPrev
        ? `A previous rotated secret is still active until ${displayTime(prevExp)}.`
        : "Leave blank to keep the current secret.";
    }
    form.elements.disabled.checked = Boolean(client.disabled);
    editorMode.textContent = client.id ? "Edit" : "New";
    form.elements.id.disabled = Boolean(client.id);
    if (focus) {
      form.scrollIntoView({ block: "start", behavior: "smooth" });
      form.elements.name.focus({ preventScroll: true });
    }
  }

  function resetClientForm(focus = false) {
    form.reset();
    form.elements.id.disabled = false;
    const prevNote = $("zeroth-client-previous-secret-note");
    if (prevNote) prevNote.textContent = "Leave blank to keep the current secret.";
    editorMode.textContent = "New";
    setMessage("");
    if (focus) {
      form.scrollIntoView({ block: "start", behavior: "smooth" });
      form.elements.id.focus({ preventScroll: true });
    }
  }

  function refreshInviteClientOptions() {
    if (!inviteForm || !inviteForm.elements.clientId) return;
    const select = inviteForm.elements.clientId;
    const current = select.value;
    select.replaceChildren();
    const anyOpt = document.createElement("option");
    anyOpt.value = "";
    anyOpt.textContent = "Any application";
    select.appendChild(anyOpt);
    for (const client of loadedClients) {
      const opt = document.createElement("option");
      opt.value = client.id;
      opt.textContent = `${client.name} (${client.id})`;
      select.appendChild(opt);
    }
    select.value = current;
  }

  function renderRows(clients) {
    loadedClients = clients;
    refreshTenantClientPicker();
    refreshInviteClientOptions();
    rows.replaceChildren();
    setCountLabel(count, clients.length, "clients");
    setMetric("zeroth-metric-clients", clients.length);
    if (clients.length === 0) {
      renderEmptyRows(rows, 11);
      return;
    }

    for (const client of clients) {
      const row = document.createElement("tr");
      row.dataset.clientId = client.id;
      row.dataset.clientName = client.name;
      row.dataset.clientConfidential = String(client.confidential);
      row.dataset.clientDisabled = String(client.disabled);
      row.dataset.clientRedirects = (client.redirectUris || client.redirect_uris || []).join("\n");
      row.dataset.clientOrigins = (client.allowedOrigins || client.allowed_origins || []).join("\n");
      row.dataset.clientEmailDomains = (client.allowedEmailDomains || client.allowed_email_domains || []).join("\n");
      row.dataset.clientEnterpriseProvider = client.enterpriseProvider || client.enterprise_provider || "";
      row.dataset.clientAccountSharingMode = client.accountSharingMode || client.account_sharing_mode || "global";
      row.dataset.clientAccountTenantId = client.accountTenantId || client.account_tenant_id || "global";
      row.dataset.clientAccountNamespace = client.accountNamespace || client.account_namespace || "global";
      row.dataset.clientVisibleLoginMethods = visibleLoginMethodsForClient(client).join("\n");
      row.dataset.clientIssuerTokenAudience = client.issuerTokenAudience || client.issuer_token_audience || "";
      row.dataset.clientIssuerTokenTtlSeconds = client.issuerTokenTtlSeconds || client.issuer_token_ttl_seconds || "";
      const hasPrevSecret = Boolean(client.hasPreviousSecret || client.has_previous_secret);
      const prevSecretExp = client.previousSecretExpiresAt || client.previous_secret_expires_at || "";
      row.dataset.clientHasPreviousSecret = String(hasPrevSecret);
      row.dataset.clientPreviousSecretExpiresAt = prevSecretExp ? String(prevSecretExp) : "";

      const name = document.createElement("td");
      setText(name, client.name, "zeroth-row-title");
      setText(name, client.id, "zeroth-row-meta zeroth-code");

      const type = document.createElement("td");
      setText(type, client.confidential ? "Confidential" : "Public");
      setText(
        type,
        client.confidential && client.hasSecret && hasPrevSecret
          ? "Secret set (rotating)"
          : client.confidential && client.hasSecret
          ? "Secret set"
          : client.confidential
          ? "No secret"
          : "-",
        "zeroth-row-meta"
      );

      const state = document.createElement("td");
      const statePill = document.createElement("span");
      statePill.className = client.disabled ? "zeroth-status zeroth-status-warn" : "zeroth-status zeroth-status-ok";
      statePill.textContent = client.disabled ? "Disabled" : "Active";
      state.appendChild(statePill);

      const redirects = document.createElement("td");
      redirects.textContent = (client.redirectUris || client.redirect_uris || []).join(", ") || "-";

      const origins = document.createElement("td");
      origins.textContent = (client.allowedOrigins || client.allowed_origins || []).join(", ") || "-";

      const emailDomains = document.createElement("td");
      emailDomains.textContent = (client.allowedEmailDomains || client.allowed_email_domains || []).join(", ") || "-";

      const enterprise = document.createElement("td");
      const enterpriseProvider = client.enterpriseProvider || client.enterprise_provider || "";
      enterprise.textContent = enterpriseProvider === "entra" ? "Microsoft Entra" : enterpriseProvider === "google_workspace" ? "Google Workspace" : "None";

      const account = document.createElement("td");
      setText(account, client.accountSharingMode || client.account_sharing_mode || "global");
      setText(account, client.accountNamespace || client.account_namespace || "global", "zeroth-row-meta zeroth-code");

      const login = document.createElement("td");
      login.textContent = visibleLoginMethodLabel(client);

      const issuerToken = document.createElement("td");
      const audience = client.issuerTokenAudience || client.issuer_token_audience || "";
      const ttlSeconds = client.issuerTokenTtlSeconds || client.issuer_token_ttl_seconds || "";
      issuerToken.textContent = audience ? `${audience} / ${ttlSeconds || 300}s` : "-";

      const actions = document.createElement("td");
      const edit = document.createElement("button");
      edit.className = "zeroth-action";
      edit.type = "button";
      edit.dataset.zerothEditClient = "true";
      edit.textContent = "Edit";
      actions.appendChild(edit);
      const clone = document.createElement("button");
      clone.className = "zeroth-action";
      clone.type = "button";
      clone.dataset.zerothCloneClient = "true";
      clone.textContent = "Clone with env";
      actions.appendChild(document.createTextNode(" "));
      actions.appendChild(clone);
      if (!client.disabled) {
        const disable = document.createElement("button");
        disable.className = "zeroth-action zeroth-danger";
        disable.type = "button";
        disable.dataset.zerothDisableClient = "true";
        disable.textContent = "Disable";
        actions.appendChild(document.createTextNode(" "));
        actions.appendChild(disable);
      }

      row.append(name, type, state, redirects, origins, emailDomains, enterprise, account, login, issuerToken, actions);
      rows.appendChild(row);
    }
  }

  function renderProviderRows(providers) {
    providerRows.replaceChildren();
    setMetric("zeroth-metric-providers", providers.filter((p) => p.enabled).length);
    if (providers.length === 0) {
      renderEmptyRows(providerRows, 7);
      return;
    }

    for (const provider of providers) {
      const row = document.createElement("tr");
      const name = document.createElement("td");
      setText(name, provider.label || provider.id || "-", "zeroth-row-title");
      setText(name, `${provider.id || "-"} · ${provider.kind || "-"}`, "zeroth-row-meta zeroth-code");

      const state = document.createElement("td");
      const statePill = document.createElement("span");
      const disabled = (provider.notes || []).includes("disabled_by_deployment");
      statePill.className = provider.enabled ? "zeroth-status zeroth-status-ok" : "zeroth-status zeroth-status-warn";
      statePill.textContent = disabled ? "Disabled" : provider.enabled ? "Configured" : "Missing config";
      state.appendChild(statePill);

      const clientId = document.createElement("td");
      clientId.textContent = provider.clientIdConfigured ? "Configured" : "Missing";

      const secret = document.createElement("td");
      secret.textContent = provider.clientSecretConfigured ? "Configured" : "Missing";

      const setup = document.createElement("td");
      setup.className = "zeroth-code";
      setup.textContent = providerSetupText(provider);

      const lastFailure = document.createElement("td");
      lastFailure.textContent = providerFailureText(provider);

      const notes = document.createElement("td");
      notes.textContent = providerNotesText(provider);

      row.append(name, state, clientId, secret, setup, lastFailure, notes);
      providerRows.appendChild(row);
    }
  }

  function providerNotesText(provider) {
    const parts = [...(provider.notes || [])];
    for (const requirement of provider.activationRequirements || provider.activation_requirements || []) {
      if (requirement) parts.push(`requires: ${requirement}`);
    }
    return parts.join(", ") || "-";
  }

  function providerFailureText(provider) {
    const failure = provider.lastFailure || provider.last_failure;
    if (!failure) return "-";
    const parts = [
      failure.createdAt || failure.created_at || "",
      failure.eventType || failure.event_type || "",
      failure.code || "",
      failure.description || ""
    ].filter(Boolean);
    return parts.join(" · ") || "-";
  }

  function renderLocalAuthRows(methods) {
    localAuthRows.replaceChildren();
    setMetric("zeroth-metric-local-auth", methods.filter((m) => m.enabled).length);
    if (methods.length === 0) {
      renderEmptyRows(localAuthRows, 6);
      return;
    }

    for (const method of methods) {
      const row = document.createElement("tr");
      const name = document.createElement("td");
      setText(name, method.label || method.id || "-", "zeroth-row-title");
      setText(name, method.id || "-", "zeroth-row-meta zeroth-code");

      const state = document.createElement("td");
      const statePill = document.createElement("span");
      const degraded = localAuthDeliveryDegraded(method.notes || []);
      statePill.className = method.enabled && !degraded ? "zeroth-status zeroth-status-ok" : "zeroth-status zeroth-status-warn";
      statePill.textContent = !method.enabled ? "Needs setup" : degraded ? "Needs attention" : "Ready";
      state.appendChild(statePill);

      const storage = document.createElement("td");
      storage.className = "zeroth-code";
      storage.textContent = method.credentialStorage || "-";

      const delivery = document.createElement("td");
      delivery.textContent = method.delivery || "-";

      const evidence = document.createElement("td");
      evidence.className = "zeroth-code";
      evidence.textContent = localAuthDeliveryEvidence(method.deliveryStatus || method.delivery_status);

      const notes = document.createElement("td");
      notes.textContent = (method.notes || []).join(", ") || "-";

      row.append(name, state, storage, delivery, evidence, notes);
      localAuthRows.appendChild(row);
    }
  }

  function localAuthDeliveryDegraded(notes) {
    return notes.includes("delivery_failed_recently") || notes.includes("delivery_not_proven");
  }

  function localAuthDeliveryEvidence(status) {
    if (!status || typeof status !== "object") return "-";
    const parts = [];
    const issued = status.lastIssueAt || status.last_issue_at;
    const sent = status.lastSentAt || status.last_sent_at;
    const failed = status.lastFailedAt || status.last_failed_at;
    const error = status.lastError || status.last_error;
    if (issued) parts.push(`issued ${issued}`);
    if (sent) parts.push(`sent ${sent}`);
    if (failed) parts.push(`failed ${failed}`);
    if (error) parts.push(`error ${error}`);
    return parts.join(", ") || "-";
  }

  function providerSetupText(provider) {
    const parts = [];
    if (provider.webDomain) parts.push(`Domain ${provider.webDomain}`);
    if (provider.callbackUrl) parts.push(`Callback ${provider.callbackUrl}`);
    if (provider.clientIdBinding) parts.push(`Client ID ${provider.clientIdBinding}`);
    const secretSets = (provider.secretBindingSets || [])
      .filter((set) => Array.isArray(set) && set.length > 0)
      .map((set) => set.join(" + "));
    if (secretSets.length > 0) parts.push(`Secrets ${secretSets.join(" or ")}`);
    return parts.join("; ") || "-";
  }

  function renderSigningKeys(keys) {
    const container = $("zeroth-signing-keys");
    if (!container) return;
    if (!keys || !keys.activeKid) {
      container.hidden = true;
      container.replaceChildren();
      return;
    }
    container.hidden = false;
    container.replaceChildren();
    const title = setText(container, "JWT signing keys", "zeroth-row-title");
    title.style.marginBottom = "6px";
    const previous = Array.isArray(keys.previousKids) && keys.previousKids.length > 0
      ? keys.previousKids.join(", ")
      : "None (single active key)";
    setText(container, `Active key: ${keys.activeKid} (${keys.algorithm || "unknown"}) · Published keys: ${keys.totalPublishedKeys || 1}`, "zeroth-row-meta zeroth-code");
    setText(container, `Previous verification keys: ${previous}`, "zeroth-row-meta zeroth-code");
    if (keys.rotationHint) {
      setText(container, keys.rotationHint, "zeroth-row-meta");
    }
  }

  function renderDbStatus(body) {
    const ok = body && body.ok === true;
    dbStatus.textContent = ok ? "Ready" : "Needs setup";
    dbStatus.className = ok ? "zeroth-status zeroth-status-ok" : "zeroth-status zeroth-status-warn";
    const ensureBtn = $("zeroth-db-ensure");
    if (ensureBtn) ensureBtn.hidden = ok || !body || Object.keys(body).length === 0;
    renderSigningKeys(body && body.signingKeys);
    setCountLabel(dbClientCount, (body && body.clientCount) || 0, "clients");
    dbStatusRows.replaceChildren();

    const items = [];
    for (const table of (body && body.tables) || []) {
      items.push({
        name: table.name || "-",
        kind: "Table",
        ready: Boolean(table.present),
        label: table.present ? "Present" : "Missing"
      });
    }
    for (const migration of (body && body.migrations) || []) {
      items.push({
        name: `${migration.version || "-"} ${migration.name || ""}`.trim(),
        kind: "Migration",
        ready: Boolean(migration.applied),
        label: migration.applied ? "Applied" : "Pending"
      });
    }
    for (const column of (body && body.compatibilityColumns) || []) {
      items.push({
        name: `${column.table || "-"}.${column.name || "-"}`,
        kind: "Column",
        ready: Boolean(column.present),
        label: column.present ? "Present" : "Missing"
      });
    }

    if (items.length === 0) {
      renderEmptyRows(dbStatusRows, 3);
      return;
    }

    for (const item of items) {
      const row = document.createElement("tr");
      const name = document.createElement("td");
      setText(name, item.name, "zeroth-row-title");
      const kind = document.createElement("td");
      kind.textContent = item.kind;
      const state = document.createElement("td");
      const statePill = document.createElement("span");
      statePill.className = item.ready ? "zeroth-status zeroth-status-ok" : "zeroth-status zeroth-status-warn";
      statePill.textContent = item.label;
      state.appendChild(statePill);
      row.append(name, kind, state);
      dbStatusRows.appendChild(row);
    }
  }

  function tenantAccessDescription(access) {
    const states = {
      active: ["Active membership", "An active directory membership is recorded. Global account restrictions and corporate authentication policy still apply."],
      inactive: ["Inactive · access denied", "This member was deactivated for this tenant. Their account can remain active in another tenant."],
      deleted: ["Deleted · access denied", "A retained directory tombstone denies access to this tenant."],
      unprovisioned: ["Not provisioned · access denied", "Managed access requires an active provisioned record before this identity can sign in."],
      stale: ["Directory stale · access denied", "A complete successful sync is needed to restore directory freshness."],
      unmanaged: ["Not managed", "Provisioned membership is not required. Corporate authentication and any inactive tombstones still apply."],
      tenant_disabled: ["Tenant disabled · access denied", "The tenant is disabled independently of this user's global account state."]
    };
    const [label, description] = states[access && access.state] || ["Not reported", "The server did not report this tenant's lifecycle state. Global account status does not establish tenant access."];
    return {label, description};
  }

  function renderUserRows(users) {
    userRows.replaceChildren();
    setCountLabel(userCount, users.length, "users");
    setMetric("zeroth-metric-users", users.length);
    if (users.length === 0) {
      renderEmptyRows(userRows, 7);
      return;
    }

    for (const user of users) {
      const row = document.createElement("tr");
      row.dataset.userId = user.id;
      row.dataset.userDisabled = String(user.disabled);
      row.dataset.userAdmin = String(user.admin);
      row.dataset.userTenantAccess = user.tenantAccess?.state || "";

      const profile = document.createElement("td");
      setText(profile, user.displayName || user.email || "Unnamed user", "zeroth-row-title");
      setText(profile, user.email || "No email", "zeroth-row-meta");
      setText(profile, user.id, "zeroth-row-meta zeroth-code");

      const state = document.createElement("td");
      const statePill = document.createElement("span");
      statePill.className = user.disabled ? "zeroth-status zeroth-status-warn" : "zeroth-status zeroth-status-ok";
      statePill.textContent = user.disabled ? "Account disabled" : "Account active";
      statePill.title = "Global Zeroth account status; this is separate from directory access to a selected tenant.";
      state.appendChild(statePill);
      if (loadedUsersTenantId) {
        const access = user.tenantAccess;
        const summary = tenantAccessDescription(access);
        const line = setText(state, `Tenant: ${summary.label}`, "zeroth-row-meta zeroth-tenant-access");
        line.dataset.state = access?.state || "unknown";
        const source = access?.source === "entra" ? "Microsoft Entra" : access?.source === "google_workspace" ? "Google Workspace" : access?.source || "No directory source";
        line.title = `${summary.description}\nSource: ${source}\nUpdated: ${displayTime(access?.updatedAt)}\nLast completed sync: ${displayTime(access?.lastSyncAt)}\nManaged: ${access?.managed ? "yes" : "no"}`;
        if (access?.source) setText(state, source, "zeroth-row-meta");
      }

      const admin = document.createElement("td");
      const adminPill = document.createElement("span");
      adminPill.className = user.admin ? "zeroth-status zeroth-status-ok" : "zeroth-status";
      adminPill.textContent = user.admin ? "Administrator" : "Member";
      admin.appendChild(adminPill);

      const identities = document.createElement("td");
      identities.textContent = String(user.identityCount || 0);

      const sessions = document.createElement("td");
      sessions.textContent = String(user.activeSessionCount || 0);

      const updated = document.createElement("td");
      setText(updated, displayTime(user.updatedAt));
      setText(updated, `Created ${displayTime(user.createdAt)}`, "zeroth-row-meta");

      const actions = document.createElement("td");
      actions.className = "zeroth-row-actions";
      const detail = document.createElement("button");
      detail.className = "zeroth-action";
      detail.type = "button";
      detail.dataset.zerothViewUser = "true";
      detail.textContent = "View details";
      actions.appendChild(detail);
      const toggle = document.createElement("button");
      toggle.className = user.disabled ? "zeroth-action" : "zeroth-action zeroth-danger";
      toggle.type = "button";
      toggle.dataset.zerothToggleUser = "true";
      toggle.textContent = user.disabled ? "Enable user" : "Disable user";
      actions.appendChild(toggle);

      const adminToggle = document.createElement("button");
      adminToggle.className = user.admin ? "zeroth-action zeroth-danger" : "zeroth-action";
      adminToggle.type = "button";
      adminToggle.dataset.zerothToggleAdmin = "true";
      adminToggle.textContent = user.admin ? "Revoke admin" : "Grant admin";
      actions.appendChild(document.createTextNode(" "));
      actions.appendChild(adminToggle);

      row.append(profile, state, admin, identities, sessions, updated, actions);
      userRows.appendChild(row);
    }
  }

  function displayTime(value) {
    if (value === null || value === undefined || value === "") return "Not recorded";
    const numeric = Number(value);
    const date = /^\d+$/.test(String(value)) && Number.isFinite(numeric)
      ? new Date(numeric * 1000) : new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
  }

  function renderEventRows(events) {
    eventRows.replaceChildren();
    setCountLabel(eventCount, events.length, "events");
    setMetric("zeroth-metric-events", events.length);
    if (events.length === 0) { renderEmptyRows(eventRows, 5); return; }
    for (const event of events) {
      const row = document.createElement("tr");
      const name = document.createElement("td");
      setText(name, event.eventType || "Unknown event", "zeroth-row-title");
      setText(name, displayTime(event.recordedAt ?? event.createdAt), "zeroth-row-meta");
      setText(name, event.id || "", "zeroth-row-meta zeroth-code");
      const actor = document.createElement("td");
      setText(actor, event.actorId || "Actor not recorded", "zeroth-code");
      if (event.actorType) setText(actor, event.actorType, "zeroth-row-meta");
      if (event.userId) setText(actor, `Subject: ${event.userId}`, "zeroth-row-meta zeroth-code");
      const scope = document.createElement("td");
      setText(scope, event.organizationId || "Deployment / legacy", "zeroth-code");
      if (event.clientId) setText(scope, event.clientId, "zeroth-row-meta zeroth-code");
      if (event.targetId) setText(scope, `Target: ${event.targetId}`, "zeroth-row-meta zeroth-code");
      const outcome = document.createElement("td");
      const label = event.outcome || "unknown";
      setText(outcome, label.charAt(0).toUpperCase() + label.slice(1), label === "success" ? "zeroth-text-success" : label === "unknown" ? "zeroth-row-meta" : "zeroth-text-warning");
      if (event.reasonCode) setText(outcome, event.reasonCode, "zeroth-row-meta zeroth-code");
      const evidence = document.createElement("td");
      const disclosure = document.createElement("details");
      disclosure.className = "zeroth-audit-evidence";
      const summary = document.createElement("summary");
      summary.textContent = "View event details";
      const pre = document.createElement("pre");
      pre.textContent = JSON.stringify(event.event || event.details || {}, null, 2);
      disclosure.append(summary, pre);
      evidence.appendChild(disclosure);
      if (event.requestId) setText(evidence, `Request: ${event.requestId}`, "zeroth-row-meta zeroth-code");
      row.append(name, actor, scope, outcome, evidence);
      eventRows.appendChild(row);
    }
  }

  function eventFilterPath(cursor = eventCursor, format = "json", useApplied = false) {
    const params = new URLSearchParams(useApplied && appliedEventParams ? appliedEventParams : undefined);
    params.delete("cursor"); params.delete("format");
    if (!(useApplied && appliedEventParams) && eventFilterForm) {
      for (const [key, value] of new FormData(eventFilterForm).entries()) {
        const trimmed = String(value || "").trim();
        if (!trimmed) continue;
        if (key === "from" || key === "until") {
          const seconds = Math.floor(new Date(trimmed).getTime() / 1000);
          if (!Number.isFinite(seconds) || seconds < 0) throw new Error("Enter a valid audit time range");
          params.set(key, String(seconds));
        } else params.set(key, trimmed);
      }
    }
    if (cursor) params.set("cursor", cursor);
    if (format !== "json") params.set("format", format);
    return `${eventsEndpoint}?${params.toString()}`;
  }

  async function exportEvents() {
    const button = $("zeroth-events-export");
    button.disabled = true;
    try {
      const headers = { Accept: "text/csv" };
      const bearer = token();
      if (bearer) headers.Authorization = `Bearer ${bearer}`;
      const response = await fetch(eventFilterPath(eventCursor, "csv", true), { headers, credentials: "same-origin" });
      if (!response.ok) {
        let body = {}; try { body = await response.json(); } catch (_) {}
        throw new Error(body.error_description || body.error || `Export failed (HTTP ${response.status})`);
      }
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url; link.download = "zeroth-audit-events.csv";
      document.body.appendChild(link); link.click(); link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setMessage("Exported the current audit page. Use Older events to continue through history.");
    } finally { button.disabled = false; }
  }

  function applyUserFilters() {
    $("zeroth-user-tenant-access-field").hidden = !loadedUsersTenantId;
    userFilterForm.elements.tenant_access.disabled = !loadedUsersTenantId;
    if (usersLoading) return;
    const lifecycle = loadedUsersTenantId ? userFilterForm.elements.tenant_access.value : "";
    const selected = lifecycle
      ? loadedUsers.filter((user) => user.tenantAccess?.state === lifecycle)
      : loadedUsers;
    renderUserRows(selected);
    $("zeroth-users-summary").textContent = `${selected.length} user${selected.length === 1 ? "" : "s"} on page ${userPage}${loadedUsersTenantId ? ` · Tenant ${loadedUsersTenantId}` : " · All tenants"}. Account state is global; tenant lifecycle is separate.`;
  }

  async function viewUser(row) {
    const dialog = $("zeroth-user-detail");
    const body = $("zeroth-user-detail-body");
    body.replaceChildren(); setText(body, "Loading account details…");
    dialog.showModal();
    try {
      const result = await api(`${usersEndpoint}?user_id=${encodeURIComponent(row.dataset.userId)}`);
      const user = result.user || {};
      body.replaceChildren();
      setText(body, user.displayName || user.email || user.id || "User", "zeroth-row-title");
      setText(body, user.email || "No email recorded", "zeroth-row-meta");
      setText(body, user.id || "", "zeroth-row-meta zeroth-code");
      setText(body, `Global account: ${user.disabled ? "Disabled" : "Active"} · ${user.admin ? "Deployment administrator" : "Member"}`, "zeroth-row-meta");
      for (const [label, entries, describe] of [
        ["Linked identities", result.identities || [], (identity) => `${identity.providerId || "Identity"} · ${identity.email || identity.providerSubject || "No email"}${identity.emailVerified ? " · Email verified" : ""}`],
        ["Active sessions", result.activeSessions || [], (session) => `${session.clientId || "Browser session"} · Expires ${displayTime(session.expiresAt)}`]
      ]) {
        const section = document.createElement("section"); section.className = "zeroth-detail-section";
        const heading = document.createElement("h3"); heading.textContent = `${label} (${entries.length})`; section.appendChild(heading);
        if (!entries.length) setText(section, "None recorded", "zeroth-row-meta");
        for (const entry of entries) setText(section, describe(entry), "zeroth-detail-line zeroth-code");
        body.appendChild(section);
      }
    } catch (error) { body.replaceChildren(); setText(body, error.message, "zeroth-text-warning"); }
  }

  function syncTenantProvider() {
    const provider = tenantForm.elements.enterpriseProvider.value;
    for (const section of tenantForm.querySelectorAll("[data-tenant-provider]")) {
      section.hidden = section.dataset.tenantProvider !== provider;
    }
  }

  function refreshTenantClientPicker() {
    const picker = $("zeroth-tenant-client-picker");
    picker.replaceChildren(new Option("Choose an application", ""));
    const tenantId = (editingTenant && editingTenant.id) || tenantForm.elements.id.value.trim();
    for (const client of loadedClients) {
      const foreignTenant = (client.accountSharingMode || client.account_sharing_mode) === "tenant"
        && (client.accountTenantId || client.account_tenant_id) !== tenantId;
      const option = new Option(`${client.name} (${client.id})${foreignTenant ? " · Bound to another tenant" : ""}`, client.id);
      option.disabled = foreignTenant || Boolean(client.disabled);
      picker.add(option);
    }
  }

  function provisioningStatusRows(target, entries) {
    target.replaceChildren();
    for (const [label, value] of entries) {
      const term = document.createElement("dt"); term.textContent = label;
      const definition = document.createElement("dd"); definition.textContent = String(value ?? "Not recorded");
      target.append(term, definition);
    }
  }

  function provisioningPolicy(enabled, stale = false) {
    const policy = $("zeroth-provisioning-policy");
    policy.hidden = false;
    policy.textContent = stale
      ? "Directory health is stale. New sign-ins and online grants are denied until a complete validated sync restores freshness."
      : enabled
      ? "Managed access is enabled. An identity must have an active provisioned directory record before it can sign in. Enabling this policy invalidates earlier tenant grants."
      : "Managed-only admission is not active. Previously unknown signed corporate identities may be admitted without a provisioned record. Inactive-member tombstones continue to deny access.";
  }

  function renderScimStatus(body) {
    scimStatus = body;
    scimForm.elements.enabled.checked = Boolean(body.enabled);
    scimForm.elements.tokenBinding.value = body.tokenBinding || "";
    $("zeroth-scim-endpoint").value = body.endpoint || "Not available";
    provisioningStatusRows($("zeroth-scim-status"), [
      ["Provisioned-user requirement", body.enabled ? "Required · active provisioned identities only" : "Not required · unknown corporate identities may sign in"],
      ["Token credential", body.credentialsConfigured ? "Configured in deployment · not a live connection test" : "Awaiting deployment token"],
      ["Last SCIM activity", displayTime(body.lastActivityAt)],
      ["Last recorded error code", body.lastErrorCode || "None recorded"],
      ["Managed directory members", body.managedUsers ?? 0],
      ["Active directory members", body.activeUsers ?? 0]
    ]);
    provisioningPolicy(Boolean(body.enabled));
  }

  function renderDirectoryStatus(body) {
    directoryStatus = body;
    const managed = Boolean(body.managedEnforced);
    const stale = managed && (body.stale !== false || body.lastSuccessAt == null);
    for (const name of ["customerId", "delegatedAdminEmail", "serviceAccountSecretBinding"]) directoryForm.elements[name].value = body[name] || "";
    directoryForm.elements.customerId.readOnly = Boolean(body.customerIdLocked);
    directoryForm.elements.enabled.checked = Boolean(body.enabled);
    provisioningStatusRows($("zeroth-google-directory-status"), [
      ["Automatic polling", body.enabled ? "Enabled" : "Paused"],
      ["Managed access", body.managedEnforced ? "Enforced · active directory identities only" : "Not activated"],
      ["Directory freshness", managed ? (stale ? "Stale / not yet synced · online access denied" : "Fresh · completed sync recorded") : "Not activated"],
      ["Freshness limit", body.staleAfterSeconds ? `${body.staleAfterSeconds} seconds after a completed sync` : "Not recorded"],
      ["Service-account credential", body.credentialsConfigured ? "Configured in deployment · not a live directory test" : "Awaiting deployment service-account key"],
      ["Directory boundary", body.customerIdLocked ? "Verified customer ID · locked" : "Customer ID not yet verified"],
      ["Last attempted sync", displayTime(body.lastAttemptAt)],
      ["Last complete successful sync", displayTime(body.lastSuccessAt)],
      ["Last error code", body.lastErrorCode || "None recorded"],
      ["Users seen at last success", body.lastSeenCount],
      ["Users deactivated at last success", body.lastDeactivatedCount],
      ["Target polling interval", body.syncIntervalSeconds ? `${body.syncIntervalSeconds} seconds` : "Not configured"],
      ["Next scheduled attempt", displayTime(body.nextSyncAt)]
    ]);
    $("zeroth-directory-sync").disabled = !body.enabled || !body.credentialsConfigured || Boolean(editingTenant && editingTenant.disabled);
    provisioningPolicy(managed, stale);
  }

  function setProvisioningBusy(busy) {
    for (const form of [scimForm, directoryForm]) {
      form.setAttribute("aria-busy", String(busy));
      for (const control of form.querySelectorAll("input,button")) control.disabled = busy;
    }
    $("zeroth-provisioning-refresh").disabled = busy || !editingTenant;
    $("zeroth-scim-copy").disabled = busy;
    if (!busy && directoryStatus) $("zeroth-directory-sync").disabled = !directoryStatus.enabled || !directoryStatus.credentialsConfigured || Boolean(editingTenant && editingTenant.disabled);
  }

  function invalidateProvisioningView(message) {
    provisioningEpoch += 1; scimStatus = null; directoryStatus = null;
    $("zeroth-scim-panel").hidden = true;
    $("zeroth-google-directory-panel").hidden = true;
    $("zeroth-provisioning-policy").hidden = true;
    $("zeroth-provisioning-intro").textContent = message;
    $("zeroth-provisioning-refresh").disabled = true;
  }

  async function loadTenantProvisioning(tenant) {
    invalidateProvisioningView("Save the tenant before configuring provisioning.");
    if (!tenant) return;
    const provider = tenant.enterpriseProvider;
    if (!["entra", "google_workspace"].includes(provider)) {
      $("zeroth-provisioning-intro").textContent = "Select and save a corporate provider before configuring provisioning.";
      return;
    }
    const epoch = provisioningEpoch;
    $("zeroth-provisioning-intro").textContent = `Loading provisioning settings for ${tenant.name}…`;
    setProvisioningBusy(true);
    try {
      const path = provider === "entra" ? "/tenants/provisioning" : "/tenants/google-directory";
      const body = await api(`${path}?tenant_id=${encodeURIComponent(tenant.id)}`);
      if (epoch !== provisioningEpoch || !editingTenant || editingTenant.id !== tenant.id) return;
      if (body.tenantId !== tenant.id) throw new Error("Provisioning response did not match the selected tenant");
      if (provider === "entra") { renderScimStatus(body); $("zeroth-scim-panel").hidden = false; }
      else { renderDirectoryStatus(body); $("zeroth-google-directory-panel").hidden = false; }
      $("zeroth-provisioning-intro").textContent = `Provisioning settings for ${tenant.name}. Save these separately from the tenant settings above.`;
    } catch (error) {
      if (epoch === provisioningEpoch) $("zeroth-provisioning-intro").textContent = `Could not load provisioning settings: ${error.message}. Refresh status to try again.`;
      throw error;
    } finally { if (epoch === provisioningEpoch) setProvisioningBusy(false); }
  }

  async function confirmLifecycleChange(previous, enabled) {
    if (Boolean(previous) === enabled) return true;
    return openConfirmDialog({
      title: enabled ? "Require provisioned users?" : "Stop requiring provisioned users?",
      message: enabled
        ? "Existing tenant grants will be revoked, possibly including this session. Users without an active provisioned record cannot sign in until initial provisioning succeeds."
        : "Previously unknown signed corporate identities may sign in without a provisioned record. Inactive or deleted member records will still deny access.",
      confirmLabel: enabled ? "Enable requirement" : "Disable requirement",
      danger: enabled
    });
  }

  async function saveScim(event) {
    event.preventDefault();
    if (!editingTenant || !scimStatus || editingTenant.enterpriseProvider !== "entra") throw new Error("Refresh the saved tenant's SCIM settings before saving");
    const tenant = editingTenant;
    const enabled = scimForm.elements.enabled.checked;
    const tokenBinding = scimForm.elements.tokenBinding.value.trim() || null;
    if (tokenBinding && !/^TENANT_[A-Z0-9_]+_SCIM_TOKEN$/.test(tokenBinding)) throw new Error("Enter a SCIM secret binding such as TENANT_ACME_SCIM_TOKEN. Never paste a token value.");
    if (!(await confirmLifecycleChange(scimStatus.enabled, enabled))) return;
    const epoch = provisioningEpoch; setProvisioningBusy(true);
    try {
      await api(`/tenants/provisioning?tenant_id=${encodeURIComponent(tenant.id)}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({tenantId:tenant.id,enabled,tokenBinding}) });
      if (epoch !== provisioningEpoch) return;
      try { await loadTenantProvisioning(tenant); }
      catch (error) { setMessage(`SCIM settings saved. Could not refresh status: ${error.message}. Activating the requirement may revoke this session; sign in again after initial provisioning if needed.`, true); return; }
      setMessage(`Saved SCIM settings for ${tenant.name}. Credential presence and received activity are shown separately below.`);
    } finally { if (epoch === provisioningEpoch) setProvisioningBusy(false); }
  }

  async function saveDirectory(event) {
    event.preventDefault();
    if (!editingTenant || !directoryStatus || editingTenant.enterpriseProvider !== "google_workspace") throw new Error("Refresh the saved tenant's Directory settings before saving");
    const tenant = editingTenant;
    const optional = (name) => directoryForm.elements[name].value.trim() || null;
    const payload = {tenantId:tenant.id,enabled:directoryForm.elements.enabled.checked,customerId:optional("customerId"),delegatedAdminEmail:optional("delegatedAdminEmail"),serviceAccountSecretBinding:optional("serviceAccountSecretBinding")};
    if (payload.customerId === "my_customer") throw new Error("Use the exact pinned Google Workspace customer ID, not my_customer");
    if (payload.serviceAccountSecretBinding && !/^TENANT_[A-Z0-9_]+_GOOGLE_DIRECTORY_SERVICE_ACCOUNT$/.test(payload.serviceAccountSecretBinding)) throw new Error("Enter a service-account secret binding such as TENANT_ACME_GOOGLE_DIRECTORY_SERVICE_ACCOUNT. Never paste the JSON key.");
    if (Boolean(directoryStatus.enabled) !== payload.enabled && !(await openConfirmDialog({
      title: payload.enabled ? "Enable directory polling?" : "Pause directory polling?",
      message: payload.enabled
        ? "Managed access becomes permanent after first activation, existing tenant grants are revoked, and users require active directory records from a complete fresh sync."
        : "Managed access remains enforced. New sign-ins and online grants will be denied once the last completed sync is more than 15 minutes old.",
      confirmLabel: payload.enabled ? "Enable polling" : "Pause polling",
      danger: true
    }))) return;
    const epoch = provisioningEpoch; setProvisioningBusy(true);
    try {
      await api("/tenants/google-directory-config", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
      if (epoch !== provisioningEpoch) return;
      try { await loadTenantProvisioning(tenant); }
      catch (error) { setMessage(`Directory settings saved. Could not refresh status: ${error.message}. Activating managed access may revoke this session; sign in again after a complete sync if needed.`, true); return; }
      setMessage(`Saved Directory settings for ${tenant.name}. Run and verify a complete sync before onboarding users.`);
    } finally { if (epoch === provisioningEpoch) setProvisioningBusy(false); }
  }

  async function syncDirectory() {
    if (!editingTenant || !directoryStatus || !directoryStatus.enabled || !directoryStatus.credentialsConfigured) throw new Error("Enable and configure Directory sync before running it");
    const tenant = editingTenant;
    if (!(await openConfirmDialog({
      title: "Run full directory sync?",
      message: `Run a full Directory sync for ${tenant.name}? Confirmed inactive members can lose tenant access and have their local grants revoked.`,
      confirmLabel: "Run sync",
      danger: true
    }))) return;
    const epoch = provisioningEpoch; setProvisioningBusy(true);
    $("zeroth-provisioning-intro").textContent = `Running a full directory sync for ${tenant.name}…`;
    try {
      const body = await api("/tenants/google-directory-sync", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({tenantId:tenant.id})});
      if (epoch !== provisioningEpoch || !editingTenant || editingTenant.id !== tenant.id) return;
      if (body.tenantId !== tenant.id) throw new Error("Sync response did not match the selected tenant");
      renderDirectoryStatus(body);
      $("zeroth-provisioning-intro").textContent = body.lastErrorCode ? `Directory sync reported ${body.lastErrorCode}. Last successful sync is shown below.` : `Directory sync completed for ${tenant.name}.`;
      setMessage(body.lastErrorCode ? `Directory sync reported ${body.lastErrorCode}.` : `Completed directory sync for ${tenant.name}.`, Boolean(body.lastErrorCode));
    } catch (error) {
      if (epoch === provisioningEpoch) {
        await loadTenantProvisioning(tenant).catch(() => {});
        setMessage(`Directory sync failed: ${error.message}. Check the last completed sync and error status.`, true);
      }
    } finally { if (epoch === provisioningEpoch) setProvisioningBusy(false); }
  }

  function editTenant(tenant = null) {
    editingTenant = tenant;
    refreshTenantClientPicker();
    tenantForm.reset();
    for (const name of ["id", "name", "entraTenantId", "oidcClientId", "clientSecretBinding", "retentionDays"]) {
      tenantForm.elements[name].value = tenant && tenant[name] != null ? tenant[name] : "";
    }
    tenantForm.elements.id.disabled = Boolean(tenant);
    tenantForm.elements.disabled.checked = Boolean(tenant && tenant.disabled);
    tenantForm.elements.enterpriseProvider.value = (tenant && tenant.enterpriseProvider) || "";
    tenantForm.elements.clientIds.value = ((tenant && tenant.clientIds) || []).join("\n");
    tenantForm.elements.googleWorkspaceDomains.value = ((tenant && tenant.googleWorkspaceDomains) || []).join("\n");
    const readers = (tenant && tenant.auditReaders) || [];
    tenantForm.elements.auditReaderIds.value = readers.filter((reader) => !reader.canExport).map((reader) => reader.userId).join("\n");
    tenantForm.elements.auditExportReaderIds.value = readers.filter((reader) => reader.canExport).map((reader) => reader.userId).join("\n");
    $("zeroth-tenant-editor-title").textContent = tenant ? `Edit ${tenant.name}` : "Add tenant";
    $("zeroth-tenant-connection-status").textContent = tenant && tenant.connectionConfigured
      ? "Provider credentials are configured. This confirms configuration presence; it does not prove a successful sign-in."
      : "Awaiting provider settings or deployment credentials. Saving a draft does not enable corporate sign-in.";
    syncTenantProvider();
    loadTenantProvisioning(tenant).catch((error) => setMessage(error.message, true));
    tenantEditor.hidden = false;
    tenantEditor.scrollIntoView({ block: "start", behavior: "smooth" });
    tenantForm.elements[tenant ? "name" : "id"].focus({ preventScroll: true });
  }

  function renderTenantRows(tenants) {
    tenantRows.replaceChildren();
    if (!tenants.length) { renderEmptyRows(tenantRows, 5); return; }
    for (const tenant of tenants) {
      const row = document.createElement("tr"); row.dataset.tenantId = tenant.id;
      const name = document.createElement("td"); setText(name, tenant.name, "zeroth-row-title"); setText(name, tenant.id, "zeroth-row-meta zeroth-code");
      const connection = document.createElement("td");
      setText(connection, tenant.enterpriseProvider === "entra" ? "Microsoft Entra" : tenant.enterpriseProvider === "google_workspace" ? "Google Workspace" : "No provider selected");
      setText(connection, tenant.disabled ? "Tenant disabled" : tenant.connectionConfigured ? "Credentials configured" : "Awaiting configuration", tenant.connectionConfigured && !tenant.disabled ? "zeroth-row-meta zeroth-text-success" : "zeroth-row-meta zeroth-text-warning");
      const clients = document.createElement("td"); setText(clients, (tenant.clientIds || []).join(", ") || "No applications bound", "zeroth-code");
      const readers = document.createElement("td"); setText(readers, String((tenant.auditReaders || []).length));
      const actions = document.createElement("td"); actions.className = "zeroth-row-actions";
      for (const [label, data] of [["Edit tenant", "zerothEditTenant"], ["Audit history", "zerothTenantAudit"]]) {
        const button = document.createElement("button"); button.type = "button"; button.className = "zeroth-action"; button.textContent = label; button.dataset[data] = "true"; actions.appendChild(button);
      }
      row.append(name, connection, clients, readers, actions); tenantRows.appendChild(row);
    }
  }

  async function loadTenants() {
    const body = await api(tenantsEndpoint);
    loadedTenants = body.tenants || [];
    renderTenantRows(loadedTenants);
    const select = userFilterForm.elements.tenant_id;
    const current = select.value; select.replaceChildren(new Option("All tenants", ""));
    for (const tenant of loadedTenants) select.add(new Option(tenant.name, tenant.id));
    select.value = current;
    refreshServiceTenantOptions();
  }

  function refreshServiceTenantOptions() {
    if (!serviceForm) return;
    const owner = serviceForm.elements.tenantId;
    const selectedOwner = owner.value;
    const selectedFilter = serviceTenantFilter.value;
    owner.replaceChildren(new Option("Choose a tenant", ""));
    serviceTenantFilter.replaceChildren(new Option("All tenants", ""));
    for (const tenant of loadedTenants) {
      const option = new Option(`${tenant.name}${tenant.disabled ? " (disabled)" : ""}`, tenant.id);
      option.disabled = Boolean(tenant.disabled);
      owner.add(option);
      serviceTenantFilter.add(new Option(tenant.name, tenant.id));
    }
    owner.value = editingServiceClient ? editingServiceClient.tenantId : selectedOwner;
    serviceTenantFilter.value = selectedFilter;
    const unavailable = !loadedTenants.some((tenant) => !tenant.disabled);
    $("zeroth-service-new").disabled = unavailable || serviceBusy;
    $("zeroth-service-tenant-help").textContent = unavailable
      ? "Create and enable a tenant before registering a service client."
      : "Tenant ownership cannot be changed after registration.";
  }

  function renderServiceRows(clients) {
    if (!serviceRows) return;
    serviceRows.replaceChildren();
    if (!clients.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td"); cell.colSpan = 7; cell.className = "zeroth-empty";
      cell.textContent = serviceTenantFilter.value
        ? "No service clients for this tenant. Register a machine identity or choose another tenant."
        : "No service clients registered. Register a machine identity to grant a service access to tenant APIs.";
      row.appendChild(cell); serviceRows.appendChild(row);
    }
    for (const client of clients) {
      const row = document.createElement("tr"); row.dataset.serviceClientId = client.id;
      const identity = document.createElement("td"); setText(identity, client.name, "zeroth-row-title"); setText(identity, client.id, "zeroth-row-meta zeroth-code");
      const owner = document.createElement("td");
      const tenant = loadedTenants.find((item) => item.id === client.tenantId);
      setText(owner, tenant ? tenant.name : client.tenantId); setText(owner, client.tenantId, "zeroth-row-meta zeroth-code");
      const state = document.createElement("td");
      const disabled = client.disabled || Boolean(tenant && tenant.disabled);
      const label = client.disabled ? "Disabled" : disabled ? "Tenant disabled" : "Enabled";
      setText(state, label, disabled ? "zeroth-status zeroth-status-warn" : "zeroth-status zeroth-status-ok");
      setText(state, `Revision ${client.revision} · ${client.tokenTtlSeconds}s tokens`, "zeroth-row-meta");
      const audiences = document.createElement("td"); audiences.className = "zeroth-code zeroth-service-values"; audiences.textContent = (client.audiences || []).join("\n");
      const scopes = document.createElement("td"); scopes.className = "zeroth-code zeroth-service-values"; scopes.textContent = (client.scopes || []).join("\n");
      const keys = document.createElement("td"); keys.className = "zeroth-code zeroth-service-values";
      keys.textContent = ((client.publicJwks && client.publicJwks.keys) || []).map((key) => key.kid).join("\n") || "No public keys";
      const actions = document.createElement("td"); actions.className = "zeroth-row-actions";
      for (const [text, name] of [["Edit / rotate keys", "zerothEditService"], [client.disabled ? "Enable" : "Disable", "zerothToggleService"]]) {
        const button = document.createElement("button"); button.type = "button"; button.className = "zeroth-action";
        button.textContent = text; button.dataset[name] = "true"; button.disabled = serviceBusy; actions.appendChild(button);
      }
      row.append(identity, owner, state, audiences, scopes, keys, actions); serviceRows.appendChild(row);
    }
    $("zeroth-service-summary").textContent = `${clients.length} service client${clients.length === 1 ? "" : "s"}${serviceTenantFilter.value ? ` · tenant ${serviceTenantFilter.value}` : ""}`;
  }

  async function loadServiceClients() {
    if (!serviceRows) return;
    const requestId = ++serviceRequestId;
    const tenant = serviceTenantFilter.value;
    serviceRows.setAttribute("aria-busy", "true");
    loadedServiceClients = []; serviceRows.replaceChildren();
    $("zeroth-service-summary").textContent = "Loading service clients…";
    try {
      const body = await api(tenant ? `${serviceClientsEndpoint}?tenant_id=${encodeURIComponent(tenant)}` : serviceClientsEndpoint);
      if (requestId !== serviceRequestId) return;
      if (!body || !Array.isArray(body.serviceClients)) throw new Error("Unexpected service client response");
      loadedServiceClients = body.serviceClients; renderServiceRows(loadedServiceClients);
    } catch (error) {
      if (requestId === serviceRequestId) $("zeroth-service-summary").textContent = "Could not load service clients. Refresh to try again.";
      throw error;
    } finally {
      if (requestId === serviceRequestId) serviceRows.setAttribute("aria-busy", "false");
    }
  }

  function editServiceClient(client = null) {
    if (serviceBusy) return;
    editingServiceClient = client;
    serviceForm.reset();
    for (const name of ["id", "name", "tokenTtlSeconds"]) serviceForm.elements[name].value = client ? client[name] : name === "tokenTtlSeconds" ? 600 : "";
    serviceForm.elements.id.disabled = Boolean(client);
    serviceForm.elements.tenantId.value = client ? client.tenantId : serviceTenantFilter.value;
    serviceForm.elements.tenantId.disabled = Boolean(client);
    serviceForm.elements.audiences.value = client ? client.audiences.join("\n") : "";
    serviceForm.elements.scopes.value = client ? client.scopes.join("\n") : "";
    serviceForm.elements.publicJwks.value = client ? JSON.stringify(client.publicJwks, null, 2) : "";
    serviceForm.elements.disabled.checked = Boolean(client && client.disabled);
    $("zeroth-service-editor-title").textContent = client ? `Edit ${client.name}` : "Register service client";
    $("zeroth-service-save").textContent = client ? "Save changes" : "Register service client";
    $("zeroth-service-revoke").hidden = !client;
    $("zeroth-service-revision").textContent = client ? `Current revision ${client.revision}` : "";
    serviceEditor.hidden = false;
    serviceEditor.scrollIntoView({block:"start", behavior:"smooth"});
    serviceForm.elements[client ? "name" : "id"].focus({preventScroll:true});
  }

  function publicServiceJwks(raw) {
    if (new TextEncoder().encode(raw).length > 16384) throw new Error("Public JWKS must not exceed 16 KiB.");
    let jwks;
    try { jwks = JSON.parse(raw); }
    catch (_) {
      if (raw.includes("PRIVATE KEY")) serviceForm.elements.publicJwks.value = "";
      throw new Error("Enter a public JWKS JSON object. Never paste a private key.");
    }
    const isObject = (value) => value && typeof value === "object" && !Array.isArray(value);
    if (!isObject(jwks) || Object.keys(jwks).some((key) => key !== "keys") || !Array.isArray(jwks.keys) || jwks.keys.length < 1 || jwks.keys.length > 8) throw new Error("Public JWKS must contain a keys array with 1–8 public signing keys.");
    const common = ["kty", "alg", "use", "kid"];
    const privateFields = new Set(["priv", "d", "p", "q", "dp", "dq", "qi", "oth", "k"]);
    const ids = new Set();
    for (const key of jwks.keys) {
      if (isObject(key) && Object.keys(key).some((field) => privateFields.has(field))) {
        serviceForm.elements.publicJwks.value = "";
        throw new Error("Private key material was removed from this form and was not submitted. Register public keys only.");
      }
      if (!isObject(key) || key.use !== "sig") throw new Error("Register public signing keys with use=sig.");
      const pq = key.kty === "AKP" && key.alg === "ML-DSA-44";
      const ec = key.kty === "EC" && key.alg === "ES256" && key.crv === "P-256";
      const allowed = new Set([...common, ...(pq ? ["pub"] : ["crv", "x", "y"])]);
      if ((!pq && !ec) || Object.keys(key).some(field => !allowed.has(field))) throw new Error("Use an ML-DSA-44 AKP key or an ES256 P-256 key with public fields only.");
      if (typeof key.kid !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(key.kid) || ids.has(key.kid)) throw new Error("Use distinct key IDs (kid), up to 128 ASCII letters, numbers, dots, colons, underscores or dashes.");
      ids.add(key.kid);
      for (const name of pq ? ["pub"] : ["x", "y"]) {
        const value = key[name];
        const size = pq ? 1312 : 32;
        if (typeof value !== "string" || value.length !== Math.ceil(size * 4 / 3) || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error(`Invalid public key field ${name}.`);
        const decoded = base64urlToBuffer(value);
        if (decoded.byteLength !== size || bufferToBase64url(decoded) !== value) throw new Error(`Public key field ${name} must use canonical base64url.`);
      }
    }
    return jwks;
  }

  function serviceClientPayload() {
    const list = (name) => [...new Set(splitLines(serviceForm.elements[name].value))];
    const audiences = list("audiences"), scopes = list("scopes");
    if (audiences.length < 1 || audiences.length > 10) throw new Error("Register 1–10 allowed audiences, one per line.");
    if (audiences.some((audience) => audience.length > 256 || !/^[\x21-\x7e]+$/.test(audience) || audience.includes("*"))) throw new Error("Audiences must be exact ASCII identifiers of up to 256 characters, with no spaces or wildcards.");
    if (scopes.length < 1 || scopes.length > 32) throw new Error("Register 1–32 allowed scopes, one per line.");
    const reserved = new Set(["openid", "profile", "email", "offline_access", "address", "phone", "groups", "roles", "admin"]);
    if (scopes.some((scope) => scope.length > 128 || !/^[a-z0-9._:/-]+$/.test(scope) || reserved.has(scope))) throw new Error("Use service-specific scopes of up to 128 characters with lowercase letters, numbers or ._:/-. Human login and reserved privilege scopes are not allowed.");
    const ttl = Number(serviceForm.elements.tokenTtlSeconds.value);
    if (!Number.isInteger(ttl) || ttl < 60 || ttl > 600) throw new Error("Access token lifetime must be an integer between 60 and 600 seconds.");
    const payload = {
      id: serviceForm.elements.id.value.trim(), tenantId: serviceForm.elements.tenantId.value,
      name: serviceForm.elements.name.value.trim(), audiences, scopes,
      publicJwks: publicServiceJwks(serviceForm.elements.publicJwks.value),
      disabled: serviceForm.elements.disabled.checked, tokenTtlSeconds: ttl,
    };
    if (!/^svc_[A-Za-z0-9._:-]+$/.test(payload.id) || payload.id.length > 128) throw new Error("Choose a service client ID beginning with svc_, using ASCII letters, numbers, dots, colons, underscores or dashes.");
    if (!payload.name || !payload.tenantId) throw new Error("Choose a tenant and a display name.");
    if (Array.from(payload.name).length > 128 || /[\x00-\x1f\x7f]/.test(payload.name)) throw new Error("Use a display name of up to 128 characters without control characters.");
    if (editingServiceClient) payload.expectedRevision = editingServiceClient.revision;
    return payload;
  }

  function setServiceBusy(busy) {
    serviceBusy = busy;
    for (const control of serviceEditor.querySelectorAll("input, textarea, select, button")) control.disabled = busy;
    if (!busy && editingServiceClient) {
      serviceForm.elements.id.disabled = true;
      serviceForm.elements.tenantId.disabled = true;
    }
    serviceTenantFilter.disabled = busy;
    $("zeroth-services-refresh").disabled = busy;
    refreshServiceTenantOptions();
    for (const button of serviceRows.querySelectorAll("button")) button.disabled = busy;
  }

  async function persistServiceClient(payload, success) {
    if (serviceBusy) return;
    setServiceBusy(true);
    try {
      await api(serviceClientsEndpoint, {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(payload)});
      serviceEditor.hidden = true;
      editingServiceClient = null;
      serviceForm.reset();
      try { await loadServiceClients(); }
      catch (_) { setMessage(`${success} The list could not be refreshed. Refresh it before making another change.`, true); return; }
      setMessage(success);
    } finally { setServiceBusy(false); }
  }

  async function saveServiceClient(event) {
    event.preventDefault();
    if (serviceBusy) return;
    const payload = serviceClientPayload();
    if (editingServiceClient && !(await openConfirmDialog({
      title: `Save changes to ${payload.name}?`,
      message: "This advances its revision. Introspection will reject previously issued tokens; offline JWTs remain valid until expiry.",
      confirmLabel: "Save changes",
      danger: true
    }))) return;
    await persistServiceClient(payload, `Saved ${payload.name}. ${editingServiceClient ? "The client revision has advanced." : "The machine identity is registered."}`);
  }

  async function changeServiceClient(client, revokeOnly = false) {
    if (serviceBusy) return;
    const action = revokeOnly ? "Revoke issued tokens" : client.disabled ? "Enable service client" : "Disable service client";
    if (!(await openConfirmDialog({
      title: `${action}?`,
      message: `${action} ${client.name}? This advances its revision. Introspection enforces the change; offline JWTs can remain valid until expiry.${revokeOnly ? " The service can request new tokens with its registered signing keys." : ""}`,
      confirmLabel: action,
      danger: revokeOnly || !client.disabled
    }))) return;
    const payload = {id:client.id, tenantId:client.tenantId, name:client.name, audiences:client.audiences, scopes:client.scopes, publicJwks:client.publicJwks, tokenTtlSeconds:client.tokenTtlSeconds, disabled:revokeOnly ? client.disabled : !client.disabled, expectedRevision:client.revision};
    // Revalidate the public-only boundary before serializing a cached resource.
    payload.publicJwks = publicServiceJwks(JSON.stringify(payload.publicJwks));
    await persistServiceClient(payload, `${action}: ${client.name}. The client revision has advanced.`);
  }

  async function saveTenant(event) {
    event.preventDefault();
    const data = new FormData(tenantForm);
    const clientIds = [...new Set(splitLines(String(data.get("clientIds") || "")))];
    if (editingTenant && (editingTenant.clientIds || []).some((id) => !clientIds.includes(id))) {
      throw new Error("Existing application bindings cannot be removed. Disable the application to withdraw access.");
    }
    const readers = new Map();
    for (const userId of splitLines(String(data.get("auditReaderIds") || ""))) readers.set(userId, { userId, canExport: false });
    for (const userId of splitLines(String(data.get("auditExportReaderIds") || ""))) readers.set(userId, { userId, canExport: true });
    const optional = (name) => String(data.get(name) || "").trim() || null;
    const payload = {
      id: tenantForm.elements.id.value.trim(), name: String(data.get("name") || "").trim(),
      disabled: tenantForm.elements.disabled.checked, clientIds, auditReaders: Array.from(readers.values()),
      enterpriseProvider: optional("enterpriseProvider"), entraTenantId: optional("entraTenantId"),
      googleWorkspaceDomains: splitLines(String(data.get("googleWorkspaceDomains") || "")),
      oidcClientId: optional("oidcClientId"), clientSecretBinding: optional("clientSecretBinding"),
      retentionDays: optional("retentionDays") === null ? null : Number(data.get("retentionDays"))
    };
    if (payload.enterpriseProvider !== "entra") payload.entraTenantId = null;
    if (payload.enterpriseProvider !== "google_workspace") payload.googleWorkspaceDomains = [];
    if (clientIds.length && !payload.enterpriseProvider) throw new Error("Choose a corporate provider before binding applications.");
    if (payload.clientSecretBinding && !/^TENANT_[A-Z0-9_]+_CLIENT_SECRET$/.test(payload.clientSecretBinding)) throw new Error("Use a deployment secret binding such as TENANT_ACME_CLIENT_SECRET. Do not paste a secret value.");
    const button = tenantForm.querySelector("button[type=submit]"); button.disabled = true;
    try {
      await api(tenantsEndpoint, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
      await Promise.all([loadTenants(), loadClients()]);
      tenantEditor.hidden = true;
      setMessage(`Saved tenant ${payload.name}. ${payload.clientIds.length} application binding(s). Connection readiness is shown in the tenant list.`);
    } finally { button.disabled = false; }
  }

  async function loadClients() {
    const body = await api(clientsEndpoint);
    renderRows(body.clients || []);
    status.textContent = "Connected";
  }

  async function loadProviders() {
    const body = await api(providersEndpoint);
    renderProviderRows(body.providers || []);
    status.textContent = "Connected";
  }

  async function loadLocalAuth() {
    const body = await api(localAuthEndpoint);
    renderLocalAuthRows(body.methods || []);
    status.textContent = "Connected";
  }

  async function loadDbStatus() {
    const body = await api(dbStatusEndpoint, { allowError: true });
    if (body && (body.error || body.error_description)) {
      throw new Error(body.error_description || body.error);
    }
    renderDbStatus(body || {});
    status.textContent = "Connected";
    return Boolean(body && body.ok);
  }

  function userFilterPath(cursor = null) {
    const params = new URLSearchParams();
    const tenant = userFilterForm.elements.tenant_id.value.trim();
    const search = userFilterForm.elements.search.value.trim();
    const statusValue = userFilterForm.elements.status.value.trim();
    const roleValue = userFilterForm.elements.role.value.trim();
    if (tenant) params.set("tenant_id", tenant);
    if (search) params.set("search", search);
    if (statusValue) params.set("status", statusValue);
    if (roleValue) params.set("role", roleValue);
    if (cursor) params.set("cursor", cursor);
    params.set("limit", "50");
    return `${usersEndpoint}?${params.toString()}`;
  }

  async function loadUsers(cursor = null) {
    const requestId = ++userRequestId;
    const tenant = userFilterForm.elements.tenant_id.value;
    usersLoading = true;
    userRows.setAttribute("aria-busy", "true");
    const nextBtn = $("zeroth-users-next");
    const firstBtn = $("zeroth-users-first");
    if (nextBtn) nextBtn.disabled = true;
    if (tenant !== loadedUsersTenantId || !cursor) {
      loadedUsers = [];
      loadedUsersTenantId = tenant;
      userRows.replaceChildren();
    }
    $("zeroth-users-summary").textContent = tenant ? `Loading users for tenant ${tenant}…` : "Loading deployment users…";
    try {
      const body = await api(userFilterPath(cursor));
      if (requestId !== userRequestId) return;
      userCursor = cursor;
      userPage = cursor ? userPage + 1 : 1;
      nextUserCursor = body.hasMore ? body.nextCursor || null : null;
      loadedUsers = body.users || [];
      loadedUsersTenantId = tenant;
      usersLoading = false;
      applyUserFilters();
      if (nextBtn) nextBtn.disabled = !nextUserCursor;
      if (firstBtn) firstBtn.disabled = !userCursor;
      const pageStatus = $("zeroth-users-page-status");
      if (pageStatus) {
        pageStatus.textContent = `Page ${userPage} · ${loadedUsers.length} users${nextUserCursor ? " · More users available" : " · End of matching users"}`;
      }
      status.textContent = "Connected";
    } catch (error) {
      if (requestId === userRequestId) {
        if (nextBtn) nextBtn.disabled = !nextUserCursor;
        $("zeroth-users-summary").textContent = "Could not load users for the selected scope. Refresh users to try again.";
      }
      throw error;
    } finally {
      if (requestId === userRequestId) { usersLoading = false; userRows.setAttribute("aria-busy", "false"); }
    }
  }

  async function loadEvents(cursor = null, useApplied = false) {
    const requestId = ++eventRequestId;
    $("zeroth-events-next").disabled = true;
    const path = eventFilterPath(cursor, "json", useApplied || Boolean(cursor));
    let body;
    try { body = await api(path); }
    catch (error) { if (requestId === eventRequestId) $("zeroth-events-next").disabled = !nextEventCursor; throw error; }
    if (requestId !== eventRequestId) return;
    appliedEventParams = new URL(path, window.location.origin).searchParams;
    eventCursor = cursor;
    if (!cursor) eventPage = 1; else eventPage += 1;
    nextEventCursor = body.hasMore ? body.nextCursor || null : null;
    renderEventRows(body.events || []);
    $("zeroth-events-next").disabled = !nextEventCursor;
    $("zeroth-events-export").disabled = false;
    $("zeroth-events-latest").disabled = !eventCursor;
    $("zeroth-events-page-status").textContent = `Page ${eventPage} · ${(body.events || []).length} events${nextEventCursor ? " · More history available" : " · End of matching history"}`;
    status.textContent = "Connected";
  }

  async function copyCodeToClipboard(code, button) {
    try {
      await navigator.clipboard.writeText(code);
      setMessage(`Copied invite code ${code}. Share the code directly — never as a link.`);
      if (button instanceof HTMLButtonElement) {
        const previous = button.textContent;
        button.textContent = "Copied";
        window.setTimeout(() => { button.textContent = previous; }, 1600);
      }
    } catch (_) {
      setMessage(`Invite code: ${code}`);
    }
  }

  function renderInviteLocationChips(target, emptyEl, stats) {
    if (!target) return;
    target.replaceChildren();
    const items = Array.isArray(stats) ? stats : [];
    if (items.length === 0) {
      if (emptyEl) {
        emptyEl.hidden = false;
        target.appendChild(emptyEl);
      } else {
        const none = document.createElement("span");
        none.className = "zeroth-row-meta";
        none.textContent = "No tracked redemptions yet.";
        target.appendChild(none);
      }
      return;
    }
    for (const stat of items) {
      const chip = document.createElement("span");
      chip.className = "zeroth-invite-loc-chip";
      chip.textContent = `${stat.label || "Unknown"} · ${stat.count || 0}`;
      target.appendChild(chip);
    }
  }

  function renderInviteRows(invites, locationSummary, required, enabled) {
    loadedInvites = Array.isArray(invites) ? invites : [];
    if (!inviteRows) return;
    inviteRows.replaceChildren();
    const activeCount = loadedInvites.filter((item) => item.status === "active").length;
    setMetric("zeroth-metric-invites", activeCount);
    const summaryEl = $("zeroth-invite-summary");
    if (summaryEl) {
      summaryEl.textContent = `${loadedInvites.length} invite ${loadedInvites.length === 1 ? "code" : "codes"} (${activeCount} active)`;
    }
    const policyEl = $("zeroth-invite-policy");
    if (policyEl && typeof required === "boolean") {
      if (required) {
        policyEl.textContent = "Enabled · Required for new accounts";
        policyEl.className = "zeroth-status zeroth-status-ok";
      } else if (enabled) {
        policyEl.textContent = "Enabled · Optional during signup";
        policyEl.className = "zeroth-status zeroth-status-ok";
      } else {
        policyEl.textContent = "Flag off";
        policyEl.className = "zeroth-status zeroth-status-warn";
      }
    }
    renderInviteLocationChips($("zeroth-invite-locations"), $("zeroth-invite-locations-empty"), locationSummary);

    if (loadedInvites.length === 0) {
      const empty = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 6;
      cell.className = "zeroth-empty";
      cell.textContent = "No matching invite codes. Create a code or adjust the filters.";
      empty.appendChild(cell);
      inviteRows.appendChild(empty);
      return;
    }

    for (const invite of loadedInvites) {
      const row = document.createElement("tr");
      row.dataset.inviteId = invite.id;
      row.dataset.inviteCode = invite.code;

      const codeCell = document.createElement("td");
      const codeWrap = document.createElement("div");
      codeWrap.className = "zeroth-invite-code-cell";
      const badge = document.createElement("span");
      badge.className = "zeroth-invite-code-badge zeroth-code";
      badge.textContent = invite.code || "-";
      const copyBtn = document.createElement("button");
      copyBtn.className = "zeroth-action";
      copyBtn.type = "button";
      copyBtn.dataset.zerothCopyInvite = invite.code || "";
      copyBtn.textContent = "Copy code";
      codeWrap.append(badge, copyBtn);
      codeCell.appendChild(codeWrap);
      if (invite.clientId) {
        setText(codeCell, `App: ${invite.clientId}`, "zeroth-row-meta zeroth-code");
      }

      const noteCell = document.createElement("td");
      setText(noteCell, invite.note || "No note", "zeroth-row-title");
      if (invite.intendedLocation) {
        setText(noteCell, `Target: ${invite.intendedLocation}`, "zeroth-row-meta");
      }
      const allowed = Array.isArray(invite.allowedCountries) && invite.allowedCountries.length > 0
        ? `Allowed: ${invite.allowedCountries.join(", ")}`
        : "Any country";
      setText(noteCell, allowed, "zeroth-row-meta zeroth-code");
      if (Array.isArray(invite.features) && invite.features.length > 0) {
        const featWrap = document.createElement("div");
        featWrap.className = "zeroth-invite-feature-chips";
        for (const feat of invite.features) {
          const chip = document.createElement("span");
          chip.className = "zeroth-invite-feature-chip zeroth-code";
          chip.textContent = feat;
          featWrap.appendChild(chip);
        }
        noteCell.appendChild(featWrap);
      }

      const statusCell = document.createElement("td");
      const pill = document.createElement("span");
      const st = String(invite.status || "unknown").toLowerCase();
      pill.className = st === "active" ? "zeroth-status zeroth-status-ok" : "zeroth-status zeroth-status-warn";
      pill.textContent = st.charAt(0).toUpperCase() + st.slice(1);
      statusCell.appendChild(pill);
      if (invite.expiresAt) {
        setText(statusCell, `Expires ${displayTime(invite.expiresAt)}`, "zeroth-row-meta");
      }

      const usesCell = document.createElement("td");
      const maxLabel = invite.maxUses === null || invite.maxUses === undefined ? "Unlimited" : String(invite.maxUses);
      setText(usesCell, `${invite.useCount || 0} / ${maxLabel}`, "zeroth-code");

      const locCell = document.createElement("td");
      const locs = Array.isArray(invite.locations) ? invite.locations : [];
      setText(locCell, locs.length > 0 ? locs.join(" · ") : (invite.lastLocation || "No redemptions yet"));
      if (invite.lastUsedAt) {
        setText(locCell, `Last used ${displayTime(invite.lastUsedAt)}`, "zeroth-row-meta");
      }

      const actionsCell = document.createElement("td");
      actionsCell.className = "zeroth-row-actions";
      const inspectBtn = document.createElement("button");
      inspectBtn.className = "zeroth-action";
      inspectBtn.type = "button";
      inspectBtn.dataset.zerothInspectInvite = "true";
      inspectBtn.textContent = "Locations";
      actionsCell.appendChild(inspectBtn);
      if (st === "active") {
        const revokeBtn = document.createElement("button");
        revokeBtn.className = "zeroth-action zeroth-danger";
        revokeBtn.type = "button";
        revokeBtn.dataset.zerothRevokeInvite = "true";
        revokeBtn.textContent = "Revoke";
        actionsCell.appendChild(revokeBtn);
      }

      row.append(codeCell, noteCell, statusCell, usesCell, locCell, actionsCell);
      inviteRows.appendChild(row);
    }
  }

  function inviteFilterPath() {
    if (!inviteFilterForm) return invitesEndpoint;
    const params = new URLSearchParams();
    const q = inviteFilterForm.elements.q.value.trim();
    const statusValue = inviteFilterForm.elements.status.value.trim();
    const country = inviteFilterForm.elements.country.value.trim().toUpperCase();
    if (q) params.set("q", q);
    if (statusValue) params.set("status", statusValue);
    if (country) params.set("country", country);
    const qs = params.toString();
    return qs ? `${invitesEndpoint}?${qs}` : invitesEndpoint;
  }

  async function loadInvites() {
    if (!inviteRows) return;
    const requestId = ++inviteRequestId;
    const body = await api(inviteFilterPath());
    if (requestId !== inviteRequestId) return;
    renderInviteRows(body.invites || [], body.locationSummary || [], body.required, body.enabled);
    status.textContent = "Connected";
  }

  async function inspectInvite(inviteId) {
    if (!inviteDetail || !inviteRedemptionRows) return;
    const body = await api(`${invitesEndpoint}?id=${encodeURIComponent(inviteId)}`);
    const invite = body.invite;
    if (!invite) return;
    activeInviteDetail = invite;
    inviteDetail.hidden = false;
    const titleEl = $("zeroth-invite-detail-title");
    if (titleEl) titleEl.textContent = `Redemption locations · ${invite.code}`;
    const metaEl = $("zeroth-invite-detail-meta");
    if (metaEl) {
      const parts = [];
      if (invite.note) parts.push(invite.note);
      if (invite.intendedLocation) parts.push(`Target: ${invite.intendedLocation}`);
      if (Array.isArray(invite.allowedCountries) && invite.allowedCountries.length > 0) {
        parts.push(`Restricted to: ${invite.allowedCountries.join(", ")}`);
      }
      if (Array.isArray(invite.features) && invite.features.length > 0) {
        parts.push(`Unlocks: ${invite.features.join(", ")}`);
      }
      const maxLabel = invite.maxUses === null || invite.maxUses === undefined ? "unlimited" : String(invite.maxUses);
      parts.push(`Uses: ${invite.useCount || 0} / ${maxLabel}`);
      metaEl.textContent = parts.join(" · ");
    }
    renderInviteLocationChips($("zeroth-invite-detail-locations"), null, body.locationSummary || []);
    inviteRedemptionRows.replaceChildren();
    const redemptions = Array.isArray(body.redemptions) ? body.redemptions : [];
    if (redemptions.length === 0) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 6;
      cell.className = "zeroth-empty";
      cell.textContent = "No redemptions recorded for this invite code yet.";
      row.appendChild(cell);
      inviteRedemptionRows.appendChild(row);
    } else {
      for (const r of redemptions) {
        const row = document.createElement("tr");
        const acct = document.createElement("td");
        setText(acct, r.email || "No email", "zeroth-row-title");
        if (r.userId) setText(acct, r.userId, "zeroth-row-meta zeroth-code");

        const method = document.createElement("td");
        setText(method, r.authMethod || "-", "zeroth-code");
        if (r.clientId) setText(method, r.clientId, "zeroth-row-meta zeroth-code");
        if (Array.isArray(r.unlockedFeatures) && r.unlockedFeatures.length > 0) {
          setText(method, `Unlocked: ${r.unlockedFeatures.join(", ")}`, "zeroth-row-meta zeroth-code");
        }

        const loc = document.createElement("td");
        setText(loc, r.location || "Unknown", "zeroth-row-title");
        const subLoc = [r.timezone, r.postalCode].filter(Boolean).join(" · ");
        if (subLoc) setText(loc, subLoc, "zeroth-row-meta");

        const coords = document.createElement("td");
        coords.className = "zeroth-code";
        coords.textContent = (typeof r.latitude === "number" && typeof r.longitude === "number")
          ? `${r.latitude.toFixed(2)}, ${r.longitude.toFixed(2)}`
          : "-";

        const net = document.createElement("td");
        const netPrimary = [r.colo ? `Edge ${r.colo}` : null, r.asOrg].filter(Boolean).join(" · ") || "-";
        setText(net, netPrimary);
        if (r.asn) setText(net, `AS${r.asn}`, "zeroth-row-meta zeroth-code");

        const when = document.createElement("td");
        when.textContent = displayTime(r.redeemedAt);

        row.append(acct, method, loc, coords, net, when);
        inviteRedemptionRows.appendChild(row);
      }
    }
    inviteDetail.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }

  async function createInvite(event) {
    event.preventDefault();
    if (!inviteForm) return;
    const submitBtn = $("zeroth-invite-save");
    const data = new FormData(inviteForm);
    const allowedRaw = String(data.get("allowedCountries") || "").trim();
    const allowedCountries = allowedRaw
      ? allowedRaw.split(/[\s,;]+/).map((s) => s.trim().toUpperCase()).filter(Boolean)
      : [];
    const featuresRaw = String(data.get("features") || "").trim();
    const features = featuresRaw
      ? featuresRaw.split(/[\s,;]+/).map((s) => s.trim().toLowerCase()).filter(Boolean)
      : [];
    const maxUsesRaw = String(data.get("maxUses") || "1").trim();
    const maxUses = Number.parseInt(maxUsesRaw, 10);
    if (!Number.isInteger(maxUses) || maxUses < 0) {
      throw new Error("Maximum uses must be 0 (unlimited) or a positive number.");
    }
    const expiresRaw = String(data.get("expiresInDays") || "").trim();
    const expiresInDays = expiresRaw ? Number.parseInt(expiresRaw, 10) : null;
    if (expiresInDays !== null && (!Number.isInteger(expiresInDays) || expiresInDays < 1 || expiresInDays > 3650)) {
      throw new Error("Expires in days must be between 1 and 3650.");
    }
    const payload = {
      code: String(data.get("code") || "").trim() || null,
      note: String(data.get("note") || "").trim() || null,
      intendedLocation: String(data.get("intendedLocation") || "").trim() || null,
      allowedCountries,
      features,
      clientId: String(data.get("clientId") || "").trim() || null,
      maxUses,
      expiresInDays
    };
    setButtonBusy(submitBtn, true, "Generating…");
    try {
      const body = await api(invitesEndpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const created = body && body.invite;
      inviteForm.reset();
      if (inviteEditor) inviteEditor.hidden = true;
      if (created && created.code) {
        const createdBox = $("zeroth-invite-created");
        const createdCode = $("zeroth-invite-created-code");
        const createdCopy = $("zeroth-invite-created-copy");
        if (createdCode) createdCode.textContent = created.code;
        if (createdCopy) createdCopy.dataset.zerothCopyInvite = created.code;
        if (createdBox) createdBox.hidden = false;
        setMessage(`Created invite code ${created.code}.`);
      } else {
        setMessage("Created invite code.");
      }
      await loadInvites();
    } finally {
      setButtonBusy(submitBtn, false);
    }
  }

  async function revokeInvite(row, button) {
    const inviteId = row.dataset.inviteId || "";
    const code = row.dataset.inviteCode || inviteId;
    if (!(await openConfirmDialog({
      title: `Revoke invite code ${code}?`,
      message: `Revoking ${code} immediately prevents any further redemptions. Previously recorded locations remain in history.`,
      confirmLabel: "Revoke code",
      danger: true
    }))) return;
    setButtonBusy(button, true, "Revoking…");
    try {
      await api(`${invitesEndpoint}?id=${encodeURIComponent(inviteId)}`, { method: "DELETE" });
      setMessage(`Revoked invite code ${code}.`);
      await loadInvites();
      if (activeInviteDetail && activeInviteDetail.id === inviteId) {
        await inspectInvite(inviteId);
      }
    } finally {
      setButtonBusy(button, false);
    }
  }

  async function loadAdmin() {
    const dbReady = await loadDbStatus();
    await Promise.all([loadProviders(), loadLocalAuth()]);
    if (!dbReady) {
      setMessage("Database setup incomplete", true);
      return;
    }
    await Promise.all([loadUsers(), loadEvents(), loadClients(), loadTenants()]);
    setMessage("");
    await loadInvites().catch((error) => {
      if (window.location.hash === "#invites" || document.querySelector("[data-zeroth-default-section='#invites']")) setMessage(error.message, true);
    });
    // A service-client outage must not prevent other administration sections from loading.
    await loadServiceClients().catch((error) => {
      if (window.location.hash === "#service-clients" || document.querySelector("[data-zeroth-default-section='#service-clients']")) setMessage(error.message, true);
    });
  }

  async function runDbCleanup() {
    const confirmed = await openConfirmDialog({
      title: "Run expired state cleanup?",
      message: "Prune expired auth transactions, codes, challenges, magic links, password resets, rate limits, old revoked sessions/tokens, and expired rotated client secrets.",
      confirmLabel: "Run cleanup",
      danger: false
    });
    if (!confirmed) return;
    const button = $("zeroth-db-cleanup");
    setButtonBusy(button, true, "Cleaning…");
    try {
      const result = await api(dbCleanupEndpoint, { method: "POST" });
      setMessage(`Cleanup completed: deleted ${result.deletedRows || 0} expired row(s) and cleared ${result.clearedExpiredClientSecrets || 0} expired rotated secret(s).`);
      await loadDbStatus();
    } finally {
      setButtonBusy(button, false);
    }
  }

  async function ensureDbSchema() {
    const button = $("zeroth-db-ensure");
    setButtonBusy(button, true, "Applying…");
    try {
      await api(dbEnsureEndpoint, { method: "POST" });
      await loadAdmin();
      setMessage("Database migrations applied.");
    } finally {
      setButtonBusy(button, false);
    }
  }

  async function saveClient(event) {
    event.preventDefault();
    const submitBtn = form.querySelector("button[type='submit']");
    const data = new FormData(form);
    const payload = {
      id: form.elements.id.value.trim(),
      name: data.get("name"),
      redirectUris: splitLines(data.get("redirectUris") || ""),
      allowedOrigins: splitLines(data.get("allowedOrigins") || ""),
      allowedEmailDomains: splitLines(data.get("allowedEmailDomains") || ""),
      enterpriseProvider: String(data.get("enterpriseProvider") || ""),
      accountSharingMode: String(data.get("accountSharingMode") || "global"),
      accountTenantId: String(data.get("accountTenantId") || "").trim() || undefined,
      visibleLoginMethods: data.getAll("visibleLoginMethods").map((value) => String(value)),
      issuerTokenAudience: String(data.get("issuerTokenAudience") || "").trim() || undefined,
      issuerTokenTtlSeconds: (() => {
        const raw = String(data.get("issuerTokenTtlSeconds") || "").trim();
        if (!raw) return undefined;
        const value = Number.parseInt(raw, 10);
        return Number.isInteger(value) ? value : undefined;
      })(),
      confidential: data.get("type") === "confidential",
      disabled: form.elements.disabled.checked
    };
    const secret = (data.get("clientSecret") || "").trim();
    if (secret) {
      payload.clientSecret = secret;
      const graceRaw = Number.parseInt(String(data.get("rotateSecretGraceSeconds") || "0"), 10);
      if (Number.isInteger(graceRaw) && graceRaw > 0) {
        payload.rotateSecretGraceSeconds = graceRaw;
      }
    }
    if (form.elements.clearPreviousSecret && form.elements.clearPreviousSecret.checked) {
      payload.clearPreviousSecret = true;
    }
    setButtonBusy(submitBtn, true, "Saving…");
    try {
      await api(clientsEndpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      form.elements.clientSecret.value = "";
      if (form.elements.rotateSecretGraceSeconds) form.elements.rotateSecretGraceSeconds.value = "0";
      if (form.elements.clearPreviousSecret) form.elements.clearPreviousSecret.checked = false;
      setMessage("Saved");
      await loadClients();
    } finally {
      setButtonBusy(submitBtn, false);
    }
  }

  async function disableClient(row, button) {
    const client = clientFromRow(row);
    if (!(await openConfirmDialog({
      title: `Disable ${client.name || client.id}?`,
      message: `Disabling ${client.name || client.id} immediately blocks new authorizations and token exchanges for this application.`,
      confirmLabel: "Disable application",
      danger: true
    }))) return;
    setButtonBusy(button, true, "Disabling…");
    try {
      await api(`${clientsEndpoint}?client_id=${encodeURIComponent(client.id)}`, { method: "DELETE" });
      setMessage("Disabled");
      await loadClients();
    } finally {
      setButtonBusy(button, false);
    }
  }

  async function toggleUser(row) {
    const userId = row.dataset.userId || "";
    const disabled = row.dataset.userDisabled === "true";
    const userLabel = row.querySelector(".zeroth-row-title").textContent;
    if (!(await openConfirmDialog({
      title: disabled ? `Enable ${userLabel}?` : `Disable ${userLabel}?`,
      message: disabled
        ? "The user will be able to sign in again."
        : "Active sessions and refresh tokens will be revoked. Existing short-lived access tokens may remain valid until expiry.",
      confirmLabel: disabled ? "Enable user" : "Disable user",
      danger: !disabled
    }))) return;
    await api(`${usersEndpoint}?user_id=${encodeURIComponent(userId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ disabled: !disabled })
    });
    setMessage(disabled ? "User enabled. They can sign in again." : "User disabled. Active sessions and refresh tokens were revoked.");
    await loadUsers();
  }

  async function toggleAdmin(row) {
    const userId = row.dataset.userId || "";
    const admin = row.dataset.userAdmin === "true";
    const userLabel = row.querySelector(".zeroth-row-title").textContent;
    if (!(await openConfirmDialog({
      title: admin ? `Revoke admin access for ${userLabel}?` : `Grant admin access to ${userLabel}?`,
      message: admin
        ? `Revoke deployment administrator access for ${userLabel}?`
        : `Grant ${userLabel} administrator access to the entire Zeroth deployment? This includes all tenants, users, and audit history.`,
      confirmLabel: admin ? "Revoke admin" : "Grant admin",
      danger: true
    }))) return;
    await api(`${usersEndpoint}?user_id=${encodeURIComponent(userId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ admin: !admin })
    });
    setMessage(admin ? "Deployment administrator access revoked." : "Deployment administrator access granted.");
    await loadUsers();
  }

  async function registerPasskey(event) {
    event.preventDefault();
    if (!passkeysAvailable()) {
      throw new Error("Passkeys are not available in this browser");
    }
    const data = new FormData(passkeyForm);
    const payload = {
      email: String(data.get("email") || "").trim() || undefined,
      displayName: String(data.get("displayName") || "").trim() || undefined,
      label: String(data.get("label") || "").trim() || undefined,
      returnTo: `${window.location.origin}/admin`
    };
    setPasskeyStatus("Registering");
    const options = await api(passkeyRegisterOptionsEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const credential = await navigator.credentials.create({
      publicKey: creationOptionsFromServer(options)
    });
    if (!credential) throw new Error("Passkey registration was cancelled");
    await api(passkeyRegisterVerifyEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(registrationCredentialPayload(credential))
    });
    setPasskeyStatus("Registered");
    setMessage("Passkey registered");
    await loadAdmin();
  }

  async function signInWithPasskey() {
    if (!passkeysAvailable()) {
      throw new Error("Passkeys are not available in this browser");
    }
    setPasskeyStatus("Signing in");
    const options = await api(passkeyAuthenticateOptionsEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ returnTo: `${window.location.origin}/admin` })
    });
    const credential = await navigator.credentials.get({
      publicKey: requestOptionsFromServer(options)
    });
    if (!credential) throw new Error("Passkey sign in was cancelled");
    const result = await api(passkeyAuthenticateVerifyEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(authenticationCredentialPayload(credential))
    });
    setPasskeyStatus("Signed in");
    setMessage("Signed in");
    window.location.assign((result && result.returnTo) || "/admin");
  }

  function clearDisconnectedTables() {
    renderRows([]);
    renderDbStatus({});
    renderUserRows([]);
    renderProviderRows([]);
    renderLocalAuthRows([]);
    renderEventRows([]);
    renderTenantRows([]);
    renderServiceRows([]);
    renderInviteRows([], [], false, false);
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindSectionNav();
    window.addEventListener("hashchange", () => setMessage(""));
    // Actively purge any legacy token persisted in sessionStorage; bootstrap tokens stay in memory only.
    try { sessionStorage.removeItem(tokenKey); } catch (_) {}
    loadAdmin().catch((error) => {
      status.textContent = "Disconnected";
      setMessage(error.message, true);
      if (rows && !rows.children.length) {
        clearDisconnectedTables();
      }
    });
  });

  if (passkeyForm) {
    passkeyForm.addEventListener("submit", (event) => {
      registerPasskey(event).catch((error) => {
        setPasskeyStatus("Failed", true);
        setMessage(error.message, true);
      });
    });
  }

  const passkeyLogin = $("zeroth-passkey-login");
  if (passkeyLogin) {
    passkeyLogin.addEventListener("click", () => {
      signInWithPasskey().catch((error) => {
        setPasskeyStatus("Failed", true);
        setMessage(error.message, true);
      });
    });
  }

  $("zeroth-admin-token-form").addEventListener("submit", (event) => {
    event.preventDefault();
    inMemoryAdminToken = tokenInput.value.trim();
    try { sessionStorage.removeItem(tokenKey); } catch (_) {}
    loadAdmin().catch((error) => {
      status.textContent = "Disconnected";
      setMessage(error.message, true);
    });
  });

  $("zeroth-admin-clear").addEventListener("click", () => {
    inMemoryAdminToken = "";
    try { sessionStorage.removeItem(tokenKey); } catch (_) {}
    tokenInput.value = "";
    status.textContent = "Disconnected";
    if (eventFilterForm) eventFilterForm.reset();
    setMessage("");
    loadAdmin().catch((error) => {
      status.textContent = "Disconnected";
      setMessage(error.message, true);
      clearDisconnectedTables();
    });
  });

  const dbEnsureBtn = $("zeroth-db-ensure");
  if (dbEnsureBtn) {
    dbEnsureBtn.addEventListener("click", () => {
      ensureDbSchema().catch((error) => setMessage(error.message, true));
    });
  }

  const dbCleanupBtn = $("zeroth-db-cleanup");
  if (dbCleanupBtn) {
    dbCleanupBtn.addEventListener("click", () => {
      runDbCleanup().catch((error) => setMessage(error.message, true));
    });
  }

  $("zeroth-db-refresh").addEventListener("click", () => {
    loadDbStatus().catch((error) => setMessage(error.message, true));
  });

  $("zeroth-providers-refresh").addEventListener("click", () => {
    loadProviders().catch((error) => setMessage(error.message, true));
  });

  $("zeroth-local-auth-refresh").addEventListener("click", () => {
    loadLocalAuth().catch((error) => setMessage(error.message, true));
  });

  $("zeroth-users-refresh").addEventListener("click", () => {
    loadUsers().catch((error) => setMessage(error.message, true));
  });

  $("zeroth-events-refresh").addEventListener("click", () => {
    loadEvents(null, true).catch((error) => setMessage(error.message, true));
  });

  if (eventFilterForm) {
    eventFilterForm.addEventListener("input", () => {
      $("zeroth-events-page-status").textContent = "Filters changed. Apply filters to update history; export uses the displayed page.";
    });
    eventFilterForm.addEventListener("submit", (event) => {
      event.preventDefault();
      loadEvents().catch((error) => setMessage(error.message, true));
    });

    $("zeroth-events-filter-reset").addEventListener("click", () => {
      eventFilterForm.reset();
      loadEvents().catch((error) => setMessage(error.message, true));
    });
  }

  $("zeroth-clients-refresh").addEventListener("click", () => {
    loadClients().catch((error) => setMessage(error.message, true));
  });

  $("zeroth-client-new").addEventListener("click", () => {
    resetClientForm(true);
  });

  userRows.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : event.target.parentElement;
    const button = target && target.closest("button");
    if (!button || (!button.dataset.zerothToggleUser && !button.dataset.zerothToggleAdmin && !button.dataset.zerothViewUser)) return;
    const row = button.closest("tr");
    if (!row) return;
    if (button.dataset.zerothViewUser) { viewUser(row); return; }
    button.disabled = true;
    const operation = button.dataset.zerothToggleAdmin ? toggleAdmin(row) : toggleUser(row);
    operation.catch((error) => setMessage(error.message, true)).finally(() => { button.disabled = false; });
  });

  rows.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : event.target.parentElement;
    const button = target && target.closest("button");
    if (!button) return;
    const row = button.closest("tr");
    if (!row) return;
    if (button.dataset.zerothEditClient) {
      fillForm(clientFromRow(row), true);
    } else if (button.dataset.zerothCloneClient) {
      cloneClientFromRow(row).catch((error) => setMessage(error.message, true));
    } else if (button.dataset.zerothDisableClient) {
      disableClient(row, button).catch((error) => setMessage(error.message, true));
    }
  });

  $("zeroth-tenants-refresh").addEventListener("click", () => loadTenants().catch((error) => setMessage(error.message, true)));
  $("zeroth-tenant-new").addEventListener("click", () => editTenant());
  $("zeroth-tenant-add-client").addEventListener("click", () => {
    const picker = $("zeroth-tenant-client-picker");
    if (!picker.value) return;
    tenantForm.elements.clientIds.value = [...new Set([...splitLines(tenantForm.elements.clientIds.value), picker.value])].join("\n");
    picker.value = "";
  });
  for (const id of ["zeroth-tenant-close", "zeroth-tenant-cancel"]) $(id).addEventListener("click", () => { tenantEditor.hidden = true; });
  tenantForm.elements.id.addEventListener("input", refreshTenantClientPicker);
  tenantForm.elements.enterpriseProvider.addEventListener("change", () => {
    syncTenantProvider();
    invalidateProvisioningView("Save the changed corporate provider before configuring provisioning.");
    $("zeroth-tenant-connection-status").textContent = "Unsaved settings. Credential availability will be checked after saving.";
  });
  scimForm.addEventListener("submit", (event) => saveScim(event).catch((error) => setMessage(error.message, true)));
  directoryForm.addEventListener("submit", (event) => saveDirectory(event).catch((error) => setMessage(error.message, true)));
  $("zeroth-provisioning-refresh").addEventListener("click", () => { if (editingTenant) loadTenantProvisioning(editingTenant).catch((error) => setMessage(error.message, true)); });
  $("zeroth-directory-sync").addEventListener("click", () => syncDirectory().catch((error) => setMessage(error.message, true)));
  $("zeroth-scim-copy").addEventListener("click", async () => {
    const copyBtn = $("zeroth-scim-copy");
    try {
      await navigator.clipboard.writeText($("zeroth-scim-endpoint").value);
      setMessage("Copied the tenant SCIM endpoint.");
      if (copyBtn instanceof HTMLButtonElement) {
        const previous = copyBtn.textContent;
        copyBtn.textContent = "Copied";
        window.setTimeout(() => { copyBtn.textContent = previous; }, 1800);
      }
    } catch (_) {
      $("zeroth-scim-endpoint").select();
      setMessage("Select and copy the SCIM endpoint from the field.");
    }
  });
  tenantForm.addEventListener("submit", (event) => saveTenant(event).catch((error) => setMessage(error.message, true)));
  tenantRows.addEventListener("click", (event) => {
    const button = event.target instanceof Element && event.target.closest("button"); if (!button) return;
    const row = button.closest("tr"); if (!row) return;
    const tenant = loadedTenants.find((item) => item.id === row.dataset.tenantId);
    if (button.dataset.zerothEditTenant) { if (tenant) editTenant(tenant); else setMessage("Refresh the tenant list before editing.", true); }
    if (button.dataset.zerothTenantAudit) {
      eventFilterForm.reset(); eventFilterForm.elements.organization_id.value = row.dataset.tenantId;
      window.location.hash = "events"; loadEvents().catch((error) => setMessage(error.message, true));
    }
  });
  userFilterForm.addEventListener("submit", (event) => {
    event.preventDefault();
    loadUsers(null).catch((error) => setMessage(error.message, true));
  });
  userFilterForm.elements.search.addEventListener("input", () => {
    if (userSearchTimer !== null) window.clearTimeout(userSearchTimer);
    userSearchTimer = window.setTimeout(() => {
      loadUsers(null).catch((error) => setMessage(error.message, true));
    }, 250);
  });
  for (const name of ["tenant_id", "status", "role"]) {
    userFilterForm.elements[name].addEventListener("change", () => loadUsers(null).catch((error) => setMessage(error.message, true)));
  }
  userFilterForm.elements.tenant_access.addEventListener("change", applyUserFilters);
  const usersFirstBtn = $("zeroth-users-first");
  if (usersFirstBtn) {
    usersFirstBtn.addEventListener("click", () => loadUsers(null).catch((error) => setMessage(error.message, true)));
  }
  const usersNextBtn = $("zeroth-users-next");
  if (usersNextBtn) {
    usersNextBtn.addEventListener("click", () => {
      if (nextUserCursor) loadUsers(nextUserCursor).catch((error) => setMessage(error.message, true));
    });
  }
  $("zeroth-events-next").addEventListener("click", () => { if (nextEventCursor) loadEvents(nextEventCursor).catch((error) => setMessage(error.message, true)); });
  $("zeroth-events-latest").addEventListener("click", () => loadEvents(null, true).catch((error) => setMessage(error.message, true)));
  $("zeroth-events-export").addEventListener("click", () => exportEvents().catch((error) => setMessage(error.message, true)));

  form.addEventListener("submit", (event) => {
    saveClient(event).catch((error) => setMessage(error.message, true));
  });

  $("zeroth-client-reset").addEventListener("click", () => {
    resetClientForm();
  });

  if (inviteForm) {
    $("zeroth-invite-new").addEventListener("click", () => {
      if (inviteEditor) inviteEditor.hidden = false;
      if (inviteForm.elements.note) inviteForm.elements.note.focus();
    });
    $("zeroth-invites-refresh").addEventListener("click", () => loadInvites().catch((error) => setMessage(error.message, true)));
    for (const id of ["zeroth-invite-close", "zeroth-invite-cancel"]) {
      const btn = $(id);
      if (btn) btn.addEventListener("click", () => { if (inviteEditor) inviteEditor.hidden = true; inviteForm.reset(); });
    }
    inviteForm.addEventListener("submit", (event) => createInvite(event).catch((error) => setMessage(error.message, true)));
    const createdCopy = $("zeroth-invite-created-copy");
    if (createdCopy) {
      createdCopy.addEventListener("click", () => {
        const code = createdCopy.dataset.zerothCopyInvite || "";
        if (code) copyCodeToClipboard(code, createdCopy);
      });
    }
    const detailCopy = $("zeroth-invite-detail-copy");
    if (detailCopy) {
      detailCopy.addEventListener("click", () => {
        if (activeInviteDetail && activeInviteDetail.code) {
          copyCodeToClipboard(activeInviteDetail.code, detailCopy);
        }
      });
    }
    const detailClose = $("zeroth-invite-detail-close");
    if (detailClose) {
      detailClose.addEventListener("click", () => {
        if (inviteDetail) inviteDetail.hidden = true;
        activeInviteDetail = null;
      });
    }
    if (inviteFilterForm) {
      inviteFilterForm.addEventListener("submit", (event) => {
        event.preventDefault();
        loadInvites().catch((error) => setMessage(error.message, true));
      });
      const resetFilter = $("zeroth-invites-filter-reset");
      if (resetFilter) {
        resetFilter.addEventListener("click", () => {
          inviteFilterForm.reset();
          loadInvites().catch((error) => setMessage(error.message, true));
        });
      }
    }
    if (inviteRows) {
      inviteRows.addEventListener("click", (event) => {
        const button = event.target instanceof Element && event.target.closest("button");
        if (!button) return;
        if (button.dataset.zerothCopyInvite) {
          copyCodeToClipboard(button.dataset.zerothCopyInvite, button);
          return;
        }
        const row = button.closest("tr");
        if (!row) return;
        if (button.dataset.zerothInspectInvite) {
          inspectInvite(row.dataset.inviteId || "").catch((error) => setMessage(error.message, true));
        } else if (button.dataset.zerothRevokeInvite) {
          revokeInvite(row, button).catch((error) => setMessage(error.message, true));
        }
      });
    }
  }

  if (serviceForm) {
    $("zeroth-service-new").addEventListener("click", () => editServiceClient());
    $("zeroth-services-refresh").addEventListener("click", () => loadServiceClients().catch((error) => setMessage(error.message, true)));
    serviceTenantFilter.addEventListener("change", () => {
      serviceEditor.hidden = true; editingServiceClient = null;
      loadServiceClients().catch((error) => setMessage(error.message, true));
    });
    for (const id of ["zeroth-service-close", "zeroth-service-cancel"]) $(id).addEventListener("click", () => { if (!serviceBusy) { serviceEditor.hidden = true; serviceForm.reset(); editingServiceClient = null; } });
    serviceForm.addEventListener("submit", (event) => saveServiceClient(event).catch((error) => setMessage(error.message, true)));
    $("zeroth-service-revoke").addEventListener("click", () => { if (editingServiceClient) changeServiceClient(editingServiceClient, true).catch((error) => setMessage(error.message, true)); });
    serviceRows.addEventListener("click", (event) => {
      const button = event.target instanceof Element && event.target.closest("button");
      if (!button || serviceBusy) return;
      const row = button.closest("tr");
      const client = row && loadedServiceClients.find((item) => item.id === row.dataset.serviceClientId);
      if (!client) { setMessage("Refresh service clients before editing this record.", true); return; }
      if (button.dataset.zerothEditService) editServiceClient(client);
      else if (button.dataset.zerothToggleService) changeServiceClient(client).catch((error) => setMessage(error.message, true));
    });
  }
})();
