# zeroth-worker

Enterprise setup for Microsoft Entra and Google Workspace is documented in
[the HTML onboarding guide](../../docs/enterprise-sso-setup.html).
`npm run test:config` validates installer and secret-redaction behavior without
cloud credentials. `npm run config:enterprise` checks local enterprise binding
presence; it does not verify managed cloud secrets or a live login.

Cloudflare Worker deployment surface for Zeroth.

This crate is intentionally separate from `zeroth-server`. Cloudflare bindings,
Wrangler configuration, D1 migrations, and Worker APIs remain outside the
generic server and domain crates.

## Bindings

```toml
[[d1_databases]]
binding = "ZEROTH_DB"
database_name = "zeroth"
database_id = "..."
```

`PRODUCT_NAME` optionally brands the hosted Leptos UI without changing generic
code. `PUBLIC_BASE_URL` must be the deployed issuer origin because the Worker
uses it for provider callbacks, discovery metadata, and same-origin UI API
requests.

`DEFAULT_LOGIN_CLIENT_ID` optionally selects the registered client used by hosted
browser login URLs that omit `client_id`, for example `/login?return_to=...`.

`APPLE_APP_SITE_ASSOCIATION_JSON` optionally serves the public Apple App Site
Association payload at `/.well-known/apple-app-site-association`.

`ADMIN_TOKEN_SHA256` holds the SHA-256 hex digest of the bootstrap bearer token,
optionally prefixed with `sha256:`. Setting the plaintext `ADMIN_TOKEN` Worker
binding causes bootstrap authentication to fail.
After the first admin user has logged in through Zeroth, `ADMIN_USER_IDS` and
`ADMIN_EMAILS` can allow that first-party browser session to call the same admin
APIs. `ADMIN_EMAILS` only matches verified primary emails.

`POST /__zeroth/db/ensure` creates the generic migration ledger. It applies
embedded migrations not recorded in `zeroth_schema_migrations`. It repairs
compatibility columns from `zeroth-storage`. On a fresh D1 database, leave
`ADMIN_USER_IDS` and `ADMIN_EMAILS` unset and call this endpoint with the
bootstrap bearer token. This creates the schema, including the client-origin
index, before the first user signs in. Configure any admin allowlist after
this step. Once an administrator is active, use an authenticated admin
session with its CSRF token. The JSON response reports
`migrationsApplied` and `migrationsSkipped`. Registered clients live in
`zeroth_clients`. `/authorize` will not redirect to an upstream provider until
the `client_id` and `redirect_uri` match a non-disabled row.

The same generic D1 SQL can be inspected or used by deployment scripts through
the CLI:

```sh
cargo run -p zeroth-cli -- schema
cargo run -p zeroth-cli -- schema --only compatibility --format lines
```

The CLI also validates locally supplied secret material without printing it:

```sh
printf "%s" "$JWT_ML_DSA_44_PRIVATE_KEY" \
  | cargo run -p zeroth-cli -- validate-secret ml-dsa-44-private-key
printf "%s" "$APPLE_PRIVATE_KEY" \
  | cargo run -p zeroth-cli -- validate-secret apple-private-key
printf "%s" "$JWT_PREVIOUS_PUBLIC_JWKS_JSON" \
  | cargo run -p zeroth-cli -- validate-secret previous-public-jwks
```

Example public iOS client:

```sql
INSERT INTO zeroth_clients (
  id, name, confidential, redirect_uris_json, allowed_origins_json,
  allowed_email_domains_json, created_at, updated_at
) VALUES (
  'wavey-ios',
  'Wavey iOS',
  0,
  '["wavey://auth/callback"]',
  '[]',
  '[]',
  strftime('%s','now'),
  strftime('%s','now')
);
```

Example native loopback client:

```sql
INSERT INTO zeroth_clients (
  id, name, confidential, redirect_uris_json, allowed_origins_json,
  allowed_email_domains_json, created_at, updated_at
) VALUES (
  'infidelity-macos',
  'Infidelity macOS',
  0,
  '["http://localhost/oidc-callback"]',
  '[]',
  '[]',
  strftime('%s','now'),
  strftime('%s','now')
);
```

An unported loopback redirect such as `http://localhost/oidc-callback` allows
authorization requests with an ephemeral port on the same loopback host and
path, for example `http://localhost:49231/oidc-callback`. Custom-scheme and web
redirects still require exact registered URI matches.

Example web client:

```sql
INSERT INTO zeroth_clients (
  id, name, secret_hash, confidential, redirect_uris_json, allowed_origins_json,
  allowed_email_domains_json, created_at, updated_at
) VALUES (
  'wavey-web',
  'Wavey Web',
  'sha256:<sha256-hex-client-secret>',
  1,
  '["https://app.example.com/auth/callback"]',
  '["https://app.example.com"]',
  '["example.com"]',
  strftime('%s','now'),
  strftime('%s','now')
);
```

`allowed_email_domains_json` is an optional client policy. Leave it as `[]` for
public clients that accept any provider account. To restrict accounts, add
domains such as `["example.com"]`. Zeroth then requires a verified provider
email that matches the client allowlist before it issues a session or code.

The client row can also configure a short-lived bearer token for a downstream
issuer such as `yl-record-issuer`. Set `issuer_token_audience` to the fixed
audience the client should receive, and `issuer_token_ttl_seconds` to a value
between 60 and 600 seconds. Zeroth exposes these fields in the admin client UI
so deployments can update them without editing SQL. The token minting endpoint
uses the current signed-in browser session, the exact browser origin, and the
client's configured audience. It does not accept an audience from the request.

For confidential clients, `secret_hash` is the SHA-256 hex digest of the client
secret, optionally prefixed with `sha256:`. `/oauth/token` accepts
`client_secret_post` and `client_secret_basic`.

The same rows can be managed through `/clients` without direct SQL:

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  "https://id.example.com/clients"

curl -X POST "https://id.example.com/clients" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{
    "id": "wavey-ios",
    "name": "Wavey iOS",
    "redirectUris": ["wavey://auth/callback"],
    "allowedOrigins": [],
    "allowedEmailDomains": [],
    "confidential": false
  }'

curl -X DELETE -H "Authorization: Bearer $ADMIN_TOKEN" \
  "https://id.example.com/clients?client_id=old-client"
```

`GET /clients?client_id=...` returns one client.`GET /clients` returns at most
256 clients. `POST /clients` creates or updates a client. Confidential clients
may send `clientSecret` to have Zeroth hash it, or `secretHash` when the hash is
already produced outside the Worker. `allowedEmailDomains` accepts up to 32
ASCII domains and requires provider emails to be verified before matching.
`DELETE /clients?client_id=...` disables the client instead of deleting the row.

`enterpriseProvider` accepts `entra`, `google_workspace`, or `null`; the JSON
input also accepts `enterprise_provider`. Empty strings clear the requirement.
Client upsert replaces the complete client configuration: send the current
`enterpriseProvider` on every edit to preserve it. Omitting it or sending
`null` clears the enterprise-provider requirement. The hosted admin form sends
the selected value on every edit.

`GET /ready` is the public deployment preflight endpoint. It returns `200` only
when the issuer URL uses HTTPS and Zeroth signing material is valid. Apple,
Google, and Spotify provider credentials must also be configured. Empty values
and scaffold placeholders such as `replace-with-*`, `changeme`, or `<...>` are
treated as unconfigured so local templates cannot accidentally pass a live
readiness check. It also reports Apple App Site Association JSON status without
making that optional file block readiness.

`POST /tokens` and `POST /api/tokens` mint a short-lived signed bearer token for
the signed-in browser session's registered client. The request must come from an
allowed browser origin, must include `X-Zeroth-Token-Purpose:
yl-record-issuer`, and returns:

```json
{
  "accessToken": "<signed JWT>",
  "tokenType": "Bearer",
  "expiresIn": 300
}
```

The client must have `issuer_token_audience` configured in Zeroth. The token is
signed with Zeroth's active issuer key, uses the configured issuer, and is
intended for immediate use by the downstream `yl-record-issuer` worker. The
browser-readable `zeroth` profile cookie is not authentication and is not used
to mint this token.

Browser example:

```js
const tokenResponse = await fetch(
  "https://id.wavey.ai/api/tokens",
  {
    method: "POST",
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      "X-Zeroth-Token-Purpose": "yl-record-issuer",
    },
    body: "{}",
  }
);
if (!tokenResponse.ok) {
  throw new Error(`Zeroth token request failed: ${tokenResponse.status}`);
}
const { accessToken } = await tokenResponse.json();
```

`GET /admin` and `GET /admin/clients` serve the Leptos management UI for the
same APIs. The page can use the current Zeroth session when the user is
allowlisted by `ADMIN_USER_IDS` or `ADMIN_EMAILS`. It also accepts the bootstrap
admin bearer token in the browser and stores that token only in `sessionStorage`
for the current tab session. The admin page includes a first-party sign-in link
to `/login?return_to=<issuer>/admin`. Issuer-origin `/admin` and
`/admin/clients` returns are allowed only for the hosted management UI. The UI
also renders the admin-only D1 schema status from `/__zeroth/db/status`.

The UI loads this status before D1-backed users, events, and clients. An
incomplete database shows actionable missing-table or pending-migration rows.
API writes still go through
`/clients`, `/users`, `/events`, and `/providers/status`, so direct JSON and the
UI share validation and D1 persistence.

The embedded schema bootstrap endpoint is admin-only:

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  "https://id.example.com/__zeroth/db/status"

curl -X POST "https://id.example.com/__zeroth/db/ensure" \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

`GET /__zeroth/db/status` is read-only and reports whether required D1 tables,
embedded migrations, compatibility columns, and any registered clients are
present. It is separate from public `/ready` so launch checks can verify D1
persistence without adding D1 reads to the fast public readiness path.

User and provider management are also exposed as bounded JSON APIs:

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  "https://id.example.com/providers/status"

curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  "https://id.example.com/users"

curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  "https://id.example.com/users?user_id=usr_123"

curl -X PATCH "https://id.example.com/users?user_id=usr_123" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"disabled":true}'

curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  "https://id.example.com/events"
```

`GET /users` returns at most 100 users ordered by recent update time.
`GET /users?user_id=...` returns a single user with linked identities and active
sessions. `PATCH /users?user_id=...` reversibly disables or enables the user.
Disabling also revokes active browser sessions and active refresh tokens, but it
does not delete the user or identity rows.

`GET /events` returns at most 100 recent audit events. It accepts exact-match
filters for `event_type`, `user_id`, `client_id`, and `provider_id`. Events
store event metadata, hashed IP, user agent, and a small details JSON object.
Zeroth does not write provider secrets, access tokens, refresh tokens, auth
codes, or session cookie values into audit details. The hosted admin UI exposes
the same event filters and sends them directly to `/events`.

Browser calls use `allowed_origins_json` for CORS. Zeroth answers preflight for:

- `/oauth/token`, `/oauth/revoke`, and `/oauth/introspect`
- `/userinfo`, `/profile`, `/validate`, and `/logout`
- `/session`, `/sessions`, `/identities/link`, and `/identities`.

The `Origin` must exactly match an allowed origin for a non-disabled registered
client.

Schema initialization creates the origin index. Registering a client, changing
its origins, disabling it, re-enabling it, or deleting it updates the index
in the same database transaction.

## Secrets

Provider secrets should be configured with Wrangler secrets:

```sh
wrangler secret put GOOGLE_CLIENT_ID
wrangler secret put GOOGLE_CLIENT_SECRET
wrangler secret put APPLE_CLIENT_ID
wrangler secret put APPLE_CLIENT_SECRET # or APPLE_TEAM_ID/APPLE_KEY_ID/APPLE_PRIVATE_KEY
wrangler secret put SPOTIFY_CLIENT_ID
wrangler secret put SPOTIFY_CLIENT_SECRET
wrangler secret put JWT_ML_DSA_44_PRIVATE_KEY
# Set JWT_KEY_ID as a Worker variable or secret.
wrangler secret put JWT_KEY_ID
wrangler secret put JWT_PREVIOUS_PUBLIC_JWKS_JSON # optional rotation-only public JWKS
wrangler secret put ADMIN_TOKEN_SHA256
wrangler secret put RATE_LIMIT_KEY
wrangler secret put ADMIN_USER_IDS # optional first-party admin session allowlist
wrangler secret put ADMIN_EMAILS # optional verified primary-email allowlist
wrangler secret put APPLE_APP_SITE_ASSOCIATION_JSON # optional public AASA payload
wrangler secret put MAGIC_LINK_WEBHOOK_BEARER # optional webhook auth
wrangler secret put RESEND_API_KEY # optional for MAGIC_LINK_DELIVERY=resend
wrangler secret put MAILCHANNELS_API_KEY # optional for MAGIC_LINK_DELIVERY=mailchannels
```

Non-secret deployment vars include `PUBLIC_BASE_URL`, `SESSION_COOKIE_NAME`,
`TX_COOKIE_NAME`, `APPLE_NATIVE_CLIENT_IDS`, `GOOGLE_NATIVE_AUDIENCES_JSON`,
`MAGIC_LINK_FROM`, optional `MAGIC_LINK_VERIFICATION_CODE` (`true` to require a
6-digit code for cross-device magic-link sign-in; defaults to `false` so tapping
the link on any device logs in waiting browsers), optional
`MAGIC_LINK_DELIVERY`, optional `MAGIC_LINK_WEBHOOK_URL`, and optional
`SESSION_COOKIE_DOMAIN`.

`RATE_LIMIT_KEY` holds a 32-byte secret encoded as unpadded base64url. A missing
or invalid value returns HTTP 503 from token revocation, token introspection,
and both magic-link polling endpoints.

Leave `SESSION_COOKIE_DOMAIN` unset for a host-only Zeroth session cookie. Set it
to a parent domain such as `.example.com` when one registrable domain owns
multiple subdomain apps. This provides shared cookies across its first-party
subdomains. Unrelated domains still need OIDC redirects and app-local sessions.

`APPLE_NATIVE_CLIENT_IDS` lists Apple app Bundle IDs that Zeroth can accept for
native Sign in with Apple. For example, use `ai.wavey.id`.

Set `GOOGLE_NATIVE_AUDIENCES_JSON` to bind each registered Zeroth client ID to
its accepted Google ID-token audiences. For example:

```json
{"wavey-ios":["ios-id.apps.googleusercontent.com"],"wavey-desktop":["desktop-id.apps.googleusercontent.com"]}
```

Configure the map when registering an app that uses native Google login.
A missing mapping or an empty audience array disables native Google
exchange for that relying client. With multiple audiences for a client, the
request must select one with `provider_client_id`. The Worker verifies the
signed Google token against that audience. Hosted Google login uses its existing
provider configuration.

Native Spotify access-token exchange is rejected. Spotify's profile endpoint
proves the user associated with a token, but does not identify the OAuth client
that received it. A caller-supplied `provider_client_id` cannot supply that proof.
Use the hosted Spotify authorization-code flow instead. Existing
`SPOTIFY_NATIVE_CLIENT_IDS` settings no longer enable native exchange. The hosted
flow still uses Spotify `account_id` for account linking, with legacy `id` as a
fallback for older responses.

Password, magic-link, and passkey authentication currently require a registered
client with `account_sharing_mode=global`. Their credential and email lookups are
globally keyed, so tenant- and client-scoped clients are rejected until local
credentials support account namespaces. The check also runs when completing an
in-flight login. OAuth provider and wallet identities retain their namespace
support; wallet completion rechecks the client's current namespace and policy.

For clients with `allowedEmailDomains`, password and passkey login require
stored mailbox verification from Google, Apple, or a confirmed magic link.
Typing an address or registering a passkey does not verify that address.
Password signup cannot create a session for a domain-restricted client, and
cannot attach a password to an existing account by matching its email. Adding
or replacing a password on an existing account requires its browser session
and the `X-Zeroth-CSRF` token. Legacy passkey `email_verified` flags no longer
qualify for domain policy or `ADMIN_EMAILS` authorization; passkey admins can
continue to use explicit admin memberships or `ADMIN_USER_IDS`.

Deleting an account requires its hosted browser session and account CSRF token.
Ordinary OAuth access tokens, including tokens with `profile` scope or a `sid`
claim, cannot delete the account.

Magic-link account selection uses verified global identity evidence, rather than
an account's self-declared `primary_email`. A new mailbox signup gets a fresh
account even when an unverified password account already claims that address.
Confirmed mailbox identities use the separate `magic_link` provider ID, so they
cannot upgrade or reserve a password identity belonging to another account.
Multiple verified owners of the same address are refused; use the original
provider to sign in. Canonical identity records override stale legacy email
verification. Old links pinned to unverified accounts with existing credentials
or sessions must be requested again. Without `MAGIC_LINK_ALLOW_SIGNUP=true`,
mailbox login requires an existing verified identity (or a valid invite code).

### Invite codes with location tracking

Zeroth supports human-typeable invite codes (such as `K7M9-P4R2`), never invite
URLs or links. Manage codes in `/admin#invites` (`/admin/invites`) or via the
admin API at `/invites` (`GET`, `POST`, `PATCH`, `DELETE`). Public/authenticated
endpoints are available at `POST /invites/validate` and `POST /invites/redeem`.

Every validation and redemption records edge geolocation (`country`, `region`,
`city`, `timezone`, city-level coordinates, edge PoP, and network org) in
`zeroth_invite_code_redemptions` and audit events (`invite_code.create`,
`invite_code.redeem`, `invite_code.revoke`, `invite_code.rejected`). Codes can
carry an optional `intendedLocation` label, optional `allowedCountries`
(2-letter ISO codes) enforcement, and optional `features` keys that unlock extra
features on redeeming accounts (exposed as `features` on `/session`, `/validate`,
`/userinfo`, `/profile`, and `/invites/redeem`).

- `INVITE_CODES_ENABLED=true`: feature flag enabling the optional invite code
  field right after Email on hosted `/login` (and on `/account`) without
  requiring a code for signup.
- `INVITE_CODE_REQUIRED=true`: require a valid invite code to create new
  accounts (existing users can continue signing in without a code).
- `INVITE_CODE_SHOW_FIELD=true|false`: optional explicit override for showing or
  hiding the invite code input when `INVITE_CODE_REQUIRED` is false.

Passkey bootstrap also creates a fresh account; it does not attach an admin's
new passkey or membership to an account selected by email. Adding a passkey to
an existing account requires that account's authenticated browser session.

Magic-link local auth defaults to `MAGIC_LINK_DELIVERY=cloudflare_email`. That
requires `MAGIC_LINK_FROM` and a Worker `send_email` binding named `EMAIL`.
Set `MAGIC_LINK_DELIVERY=webhook` to use a generic HTTPS email sender instead.
Zeroth will POST JSON containing `kind`, `to`, `from`, `fromName`, `subject`,
`text`, `html`, `link`, and `productName` to `MAGIC_LINK_WEBHOOK_URL`. If
`MAGIC_LINK_WEBHOOK_BEARER` or `MAGIC_LINK_WEBHOOK_TOKEN` is configured as a
secret, Zeroth sends it as `Authorization: Bearer ...`.

Zeroth can also send magic links directly through provider REST APIs:

- `MAGIC_LINK_DELIVERY=resend` requires `RESEND_API_KEY` or
  `MAGIC_LINK_RESEND_API_KEY` and a Resend-verified sender domain.
- `MAGIC_LINK_DELIVERY=mailchannels` requires `MAILCHANNELS_API_KEY` or
  `MAGIC_LINK_MAILCHANNELS_API_KEY`, MailChannels Domain Lockdown for the sender
  domain, and SPF that authorizes MailChannels.

Webhook, Resend, and MailChannels delivery treat any 2xx response as sent and
record only bounded transport error classes in audit events.

Apple can be configured in either of two ways:

- `APPLE_CLIENT_SECRET`: a pre-minted Sign in with Apple client-secret JWT.
- `APPLE_TEAM_ID`, `APPLE_KEY_ID`, and `APPLE_PRIVATE_KEY`: Zeroth mints and
  caches the client-secret JWT at runtime. `APPLE_PRIVATE_KEY` is the `.p8` PKCS
  #8 PEM content. Escaped `\n` newlines are accepted. `APPLE_CLIENT_SECRET_TTL_SECONDS`
  optionally sets the JWT TTL and is capped at Apple's 180-day maximum.

A test `APPLE_CLIENT_SECRET` can still be minted locally without changing Apple
Developer records:

```sh
cargo run -p zeroth-cli -- apple-client-secret \
  --team-id "$APPLE_TEAM_ID" \
  --key-id "$APPLE_KEY_ID" \
  --client-id "$APPLE_CLIENT_ID" \
  --private-key "$APPLE_PRIVATE_KEY_PATH"
```

### Issuer signing and rotation

`JWT_SIGNING_ALG` defaults to `ML-DSA-44`. Configure a distinct `JWT_KEY_ID`
and store `JWT_ML_DSA_44_PRIVATE_KEY` as a Worker secret. The CLI encodes a
fresh 32-byte seed as `ml-dsa-44:` followed by unpadded base64url. The Worker
fails closed if the selected key is missing or invalid. Discovery reports the
active issuer algorithm.

```sh
umask 077
cargo run -p zeroth-cli -- signing-key --kid issuer-pq-1 --format json > /secure/issuer-pq-1.json
jq -r .jwt_ml_dsa_44_private_key /secure/issuer-pq-1.json | wrangler secret put JWT_ML_DSA_44_PRIVATE_KEY
```

For the first install, set `JWT_KEY_ID` to the generated key's ID
(`issuer-pq-1` in the example). Leave `JWT_SIGNING_ALG` and
`JWT_PREVIOUS_PUBLIC_JWKS_JSON` unset. Configure relying parties to verify
ML-DSA-44 with the published AKP key. A signature is 2,420 bytes before
base64url encoding.

When rotating an active issuer key, generate a new key with a distinct ID.
Prepublish its public key through `JWT_PREVIOUS_PUBLIC_JWKS_JSON` and allow
relying-party caches to refresh. Switch the active secret and ID together,
and include the retiring public key in `JWT_PREVIOUS_PUBLIC_JWKS_JSON`
until the last token signed with it expires.

Third-party provider tokens, Apple client secrets, passkeys, wallets and edge
TLS each have their own algorithm configuration.

## CPU Budget

Zeroth is intended to stay inside the Workers Free 10 ms CPU budget for normal
API calls. Network and D1 wait time are wall time, not CPU time, but local JSON,
hashing, JWT signing/verification, and loops count.

Current guardrails:

- The Worker shares the expanded private signing key and public JWKS across
  requests in an isolate. Changes to the algorithm, key ID, secret or rotation
  set invalidate the cache.
- Apple client-secret JWTs can be minted from deployment key material and cached
  per isolate until one hour before expiry, avoiding per-request PEM parsing.
- Apple/Google provider JWKS responses are cached per isolate with a short TTL,
  so repeated provider callbacks do not refetch and reparse the same key set.
- Apple/Google provider ID-token signatures are verified with Workers WebCrypto
  on the wasm Worker path instead of pure Rust RSA.
- Token issuance performs a single compact D1 user-claims lookup before signing
  so disabled users are rejected and scoped ID-token claims do not require
  unbounded identity scans.
- Token introspection verifies Zeroth access tokens locally before D1 checks. It
  requires confidential client authentication. Invalid tokens and inactive
  users, clients, or sessions receive the compact inactive RFC7662 response.
- Session-bound access and ID tokens include the standard `sid` claim. Token
  validation and introspection require the referenced D1 session to remain
  active. Only then can relying services receive that session ID.
- Auth-code consumption and refresh-token rotation use conditional indexed D1
  updates and `changes` metadata, avoiding extra post-write scans on the token
  endpoint.
- Provider callback state consumption uses the same conditional D1 metadata
  check before upstream token exchange, profile upsert, session creation, or
  Zeroth code issuance.
- Provider callbacks must also match a short-lived HttpOnly transaction cookie
  scoped to `/oauth2/callback`. It uses `SameSite=None` so Apple's cross-site
  `form_post` callback can still carry it.
- List endpoints are bounded. `/sessions` returns at most 100 active sessions,
  and `/identities` returns at most 16 linked identities. `/clients` returns at
  most 256 clients. `/users` and `/events` each return at most 100 rows.
- List queries use D1 indexes that match the bounded lookup shape so Worker code
  does not sort or scan unbounded rows.
- Event inspection stays bounded even when filtered because `/events` uses
  exact-match query parameters with indexed lookups and a fixed 100-row limit.
- Management writes are bounded. `POST /clients` accepts JSON bodies up to 8 KiB
  and uses one D1 upsert. It permits at most 32 redirect URIs, allowed origins,
  and allowed email domains. `PATCH /users` accepts a 1 KiB JSON body for the
  reversible disabled state.

- Audit details are bounded to 1 KiB and oversized details are replaced with a
  small truncation marker before they are inserted into D1.
- Profile writes are bounded: `PATCH /profile` accepts only JSON bodies up to 4
  KiB and validates the two mutable local profile fields before writing D1.
- Identity unlinking is guarded: `DELETE /identities` uses exact provider
  identity keys and will not remove the user's last linked identity.
- Identity linking is session-bound. `GET /identities/link` requires an active
  browser session. It stores the target user and session on the provider
  transaction. It rejects callback completion if another user owns the identity.
- Request-path maintenance is bounded. `/authorize` and provider-selected
  `/login` delete at most 64 expired provider transactions. They do this before
  they insert the next transaction.

- Hosted UI rendering is server-side Leptos with inline CSS and a tiny inline
  form handler. `/login`, `/account`, `/admin`, and `/admin/clients` perform only
  bounded D1 reads. The API paths already use these reads. API endpoints do not
  render the UI.
- Anonymous CORS preflight performs one indexed D1 lookup by exact origin.
- Provider callback routes still perform provider token exchange and D1 writes.
  They should be measured in Workers Logs before relying on the Free plan for
  production traffic.

## Current Flow

- `GET /login` renders the hosted Leptos provider picker for either a valid OIDC
  authorization-code request or a browser-session login request such as
  `/login?client_id=wavey-web&return_to=https%3A%2F%2Fapp.example.com%2F`.
  If `client_id` is omitted, the Worker uses `DEFAULT_LOGIN_CLIENT_ID`. Browser
  login URLs must match the selected client's redirect URIs or allowed origins.

- `GET /account` renders the hosted Leptos account UI for the current browser
  session, including local profile edits, linked identities, and active
  sessions. Identity-link returns to `/account` are allowed only on Zeroth's own
  issuer origin.
- `GET /admin` and `GET /admin/clients` render the hosted Leptos management UI
  for database status, providers, users, and registered clients. The UI can
  server-render bounded rows for an authorized request. Authorization can use an
  admin bearer token or allowlisted Zeroth browser session. Without either, the
  page lets an operator enter the bootstrap token or sign in through Zeroth.

  The client script retries the APIs with same-origin credentials. An allowlisted
  session can then administer the issuer without storing a bearer token.
- `GET|POST|DELETE /clients` exposes registered-client management. It requires
  an admin bearer token or allowlisted Zeroth browser session. It returns safe
  metadata without secret hashes. It creates or updates clients with bounded
  JSON and hashes a supplied `clientSecret`. It preserves an existing secret when
  omitted. Delete requests disable clients instead of deleting rows. Disabled
  clients are hidden from authorization, token, resource, validation, and CORS
  checks.
- `GET|PATCH /users` exposes bounded user inspection and reversible disable or
  enable. Disabling revokes active sessions and active refresh tokens.
- `GET /ready` reports public launch readiness without D1 reads or secret
  values. It returns `503` until issuer, signing, and Apple/Google/Spotify
  provider configuration are ready.
- `GET /providers/status` reports Apple, Google, and Spotify readiness booleans
  to admins without returning configured secret values.
- `GET /__zeroth/db/status` reports admin-only D1 schema readiness and
  registered-client count without mutating the database.
- `GET /events` exposes recent audit events for admin troubleshooting. It is
  bounded to 100 rows and can filter by event type, user, client, or provider.
- `GET /authorize` parses an OIDC authorization-code request and requires the
  `openid` scope. It supports only query-mode downstream code responses. It
  validates the registered client redirect URI and requires S256 PKCE for public
  clients. When `provider` is omitted, it renders the hosted provider picker.
  For Apple, Google, or Spotify, it stores a D1 transaction and redirects
  upstream through Zeroth's `/oauth2/callback`.

  When the validated request uses `prompt=none` and no provider selection is
  required, Zeroth checks the existing browser session. A session that satisfies
  `max_age` receives a Zeroth code on the registered redirect URI. A missing or
  old session redirects with `login_required`, original `state`, and Zeroth's
  `iss` parameter.

  `prompt=login` and failed `max_age` checks suppress current-session reuse in
  the hosted provider picker. After client and redirect validation,
  authorization errors redirect to the registered client. The response contains
  `error`, `error_description`, original `state`, and `iss` instead of JSON.
- `GET|POST /oauth2/callback` supports query callbacks and Apple's `form_post`.
  It resolves the stored D1 transaction. Callback `state` must match the
  short-lived browser transaction cookie. A conditional D1 update must consume
  exactly one provider state before the provider code exchange.

  Zeroth verifies Google and Apple RS256 ID tokens against provider JWKS. It uses
  a Zeroth provider nonce that is separate from the downstream app nonce. It
  stores verified Google and Apple users and identities. It preserves Apple's
  first-consent `user` JSON for display-name capture. It stores Spotify users and
  identities from the Spotify profile API.

  Zeroth creates a D1-backed browser session and sets the secure cookie. It
  clears the transaction cookie. It then uses the browser login `return_to` URL
  or issues a Zeroth authorization code. OIDC query responses contain `code`,
  supplied `state`, and Zeroth's issuer in `iss`.

  Provider authorization errors also use the stored D1 transaction. They consume
  the one-time state and redirect instead of returning generic JSON. OIDC error
  responses contain `error`, `error_description`, original app `state`, and
  `iss`.
- `POST /oauth/token` validates authorization-code exchanges. It checks S256
  PKCE for codes that used a challenge. It authenticates confidential clients
  through `client_secret_post` or `client_secret_basic`. A conditional D1 update
  must consume exactly one Zeroth code before credential issuance.

  The endpoint reloads the D1 user before signing and rejects missing or disabled
  users. For `offline_access`, it can store a hashed refresh token. The token is
  bound to the code's browser session and original `auth_time`. The endpoint
  returns signed access and ID tokens.

  ID tokens include standard `email`, `email_verified`, `name`, and `picture`
  claims only for the corresponding scopes. Access and ID tokens include `sid`
  when they are bound to a browser session.

  The endpoint accepts `grant_type=refresh_token` and rejects inactive refresh
  tokens. A conditional D1 rotation must change exactly one row. Only then does
  Zeroth store and return the replacement refresh token.

  Reuse of a rotated token by the same client is a replay. A lost conditional
  rotation race is also a replay. Zeroth revokes the active session-scoped token
  family and returns `invalid_grant`. Legacy rows without a session ID remain
  accepted. Replay revocation applies to their null-session user and client
  family.

  The same endpoint also accepts native provider token exchange for Swift/mobile
  apps. Apple and Google use provider ID tokens. Spotify uses a provider access
  token:

```sh
curl -X POST "https://id.example.com/oauth/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "client_id=wavey-ios" \
  --data-urlencode "provider=apple" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:id_token" \
  --data-urlencode "subject_token=$APPLE_IDENTITY_TOKEN" \
  --data-urlencode "provider_client_id=ai.wavey.id" \
  --data-urlencode "scope=openid email profile offline_access"
```

  `subject_token` is the `identityToken` returned by
  `ASAuthorizationAppleIDProvider`. `identity_token` is accepted as an alias for
  Swift clients that prefer the Apple term. `provider_client_id` must be one of
  `APPLE_NATIVE_CLIENT_IDS`. It can be omitted when exactly one native Apple
  client ID is configured. `nonce` is optional and, when supplied, must match the
  Apple ID-token nonce claim.

```sh
curl -X POST "https://id.example.com/oauth/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "client_id=wavey-ios" \
  --data-urlencode "provider=google" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:id_token" \
  --data-urlencode "subject_token=$GOOGLE_ID_TOKEN" \
  --data-urlencode "provider_client_id=$GOOGLE_IOS_CLIENT_ID" \
  --data-urlencode "scope=openid email profile offline_access"
```

  Google `subject_token` must be an RS256 ID token whose `aud` is mapped to the request’s
  registered Zeroth client in `GOOGLE_NATIVE_AUDIENCES_JSON`. `nonce` is optional and, when supplied, must match
  the ID-token nonce claim.

```sh
curl -X POST "https://id.example.com/oauth/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "client_id=wavey-ios" \
  --data-urlencode "provider=spotify" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "subject_token=$SPOTIFY_ACCESS_TOKEN" \
  --data-urlencode "provider_client_id=$SPOTIFY_IOS_CLIENT_ID" \
  --data-urlencode "scope=openid email profile offline_access"
```

  Spotify `subject_token` is a bearer access token with profile/email access.
  Zeroth verifies it through Spotify's current-user profile. It stores the
  Spotify user identity in D1 and uses `account_id` when present. It issues
  Zeroth-owned tokens for the registered client.
- `GET /.well-known/openid-configuration` advertises the authorization,
  token, revocation, introspection, userinfo, JWKS, and end-session endpoints,
  the configured issuer signing algorithm, `query` response mode, supported prompt values, and
  `authorization_response_iss_parameter_supported: true`.

  `prompt=none` performs silent SSO only with a fresh active session.
  `prompt=login` and `prompt=select_account` make the hosted picker ignore the
  current session. Zeroth parses `prompt=consent`, but it has no effect until
  consent records exist.
- `GET /.well-known/oauth-authorization-server` serves the same issuer-derived
  endpoint metadata for OAuth-only resource servers and advertises revocation
  and introspection client-auth methods.
- `POST /oauth/revoke` authenticates the registered client and revokes a matching
  Zeroth refresh token for that client. Unknown tokens, access-token hints, and
  tokens owned by another client are treated as successful no-ops.
- `POST /oauth/introspect` authenticates a confidential registered client and
  returns RFC7662-style metadata for active Zeroth access tokens. Refresh tokens
  introspect as active only for their owning client. Invalid, expired, rotated,
  revoked, disabled-user, disabled-client, or revoked session-bound tokens
  return `{"active":false}`.
- `OPTIONS /oauth/token|/oauth/revoke|/oauth/introspect|/userinfo|/session|/sessions|/profile|/identities/link|/identities|/validate|/logout`
  handles browser CORS preflight for exact registered origins. Actual responses
  include credentialed CORS headers only for permitted origins. The identified
  client or active session defines the permitted origins.
- `GET /.well-known/jwks.json` publishes the active issuer public signing key
  plus optional previous public keys configured for rotation.
- `GET /.well-known/apple-app-site-association` serves the configured
  `APPLE_APP_SITE_ASSOCIATION_JSON` payload for deployments that use Apple
  associated domains.
- `GET /userinfo` verifies a Zeroth bearer access token. It loads the user
  and active token client from D1. It rejects disabled users and disabled or
  missing clients. It rejects session-bound tokens without an active D1 session.
  It returns profile fields that the token scope permits.
- `GET /session` reads the secure session cookie and returns authenticated
  browser-session state without treating an anonymous request as an error.
- `GET /sessions` lists the current user's active browser sessions. `DELETE
  /sessions?session_id=...` revokes a session owned by the current user, revokes
  that session's refresh-token family, and also clears the browser cookie when
  the current session is revoked.
- `GET /profile` requires an active browser session and returns the user's basic
  profile fields.
- `PATCH /profile` requires an active browser session and accepts a bounded
  `application/json` body with `name` or `displayName` and `picture` or
  `pictureUrl`. String values update local profile fields. `null` clears them.
- `GET /identities` requires an active browser session and returns the current
  user's linked Apple, Google, and Spotify provider identities without raw
  provider profile JSON.
- `GET /identities/link?provider=...&return_to=...` requires an active browser
  session. It validates `return_to` against the client's redirect URIs or allowed
  origins. It starts an upstream provider authorization flow. On completion, it
  links the provider identity to the current user.
- `DELETE /identities?provider_id=...&provider_subject=...` requires an active
  browser session. It unlinks the identity only when the current user owns it and
  has at least one other login identity.

- `GET /validate` verifies a Zeroth bearer token or active browser session
  cookie. The referenced D1 user and client must remain active. Session-bound
  access tokens must reference an active D1 session. The response contains the
  validated subject, client, expiry, session ID, and scoped profile.
- `GET|POST /logout` revokes the current browser session row and its
  refresh-token family when present, then clears the session cookie. It is also
  the OIDC `end_session_endpoint`.

  When a return URL is present, Zeroth resolves the client. It uses the active
  session, `client_id`, or a valid `id_token_hint`. It validates the return URL
  against registered redirect URIs or allowed origins. It adds `state` when
  present and redirects after it clears the cookie.

## Local Worker/D1 HTTP integration

`npm run test:http` builds the real Worker and runs it in local workerd with an
isolated D1 database. It never deploys or uses cloud credentials. The harness
passes only build/system variables to child processes and forces
Wrangler's local mode. It creates synthetic tenants, dedicated source tokens,
opaque browser sessions, and immutable links representing prior verified logins.
It does not add test routes or bypasses to the Worker.

Install compatible tools in a temporary directory when they are unavailable:

```sh
npm install --prefix /tmp/zeroth-http-tools --no-save --package-lock=false wrangler@4.96.0
cargo install worker-build --version 0.8.3 --locked --root /tmp/zeroth-http-tools/builder
# Use the wasm-bindgen version recorded in the repository's Cargo.lock:
cargo install wasm-bindgen-cli --version 0.2.122 --locked --root /tmp/zeroth-http-tools/bindgen

WRANGLER_BIN=/tmp/zeroth-http-tools/node_modules/.bin/wrangler \
WORKER_BUILD_BIN=/tmp/zeroth-http-tools/builder/bin/worker-build \
WASM_BINDGEN_BIN=/tmp/zeroth-http-tools/bindgen/bin/wasm-bindgen \
ESBUILD_BIN=/tmp/zeroth-http-tools/node_modules/.bin/esbuild \
  npm run test:http
```

Node 22 and Python 3 are required. Run the command from this crate. An existing
built entry can be supplied with `WORKER_ENTRY`; otherwise the build and runtime
state are created in a private directory under the system temporary directory.
`ZEROTH_HTTP_TARGET_DIR` optionally selects a reusable Cargo build cache. The
harness prints its local diagnostic directory and retains synthetic state for
inspection; no generated credential or runtime state is added to the repository.

The checks exercise SCIM create/list/get/deactivate/delete, dedicated-token and
cross-tenant isolation, immutable external IDs, session-backed admin CSRF,
revocation and tombstone persistence, audit capture/outbox/stream checkpoints,
and a user shared across two tenants. Tenant A offboarding must not disable that
user globally or revoke tenant B's grants, while a B session must not restore A's
audit-reader access. Enterprise JWT signatures and the five-minute lifetime cap
are checked. These local tests do not contact a real upstream identity provider;
the Google adapter's mock transport tests cover directory scans separately.
