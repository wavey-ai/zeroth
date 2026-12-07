# zeroth-oidc

OIDC protocol helpers shared by the Zeroth issuer and relying-party apps.

The crate stays dependency-light and does not perform HTTP. Product Workers can
use it to:

- calculate and validate PKCE S256 challenges
- construct `/authorize` URLs for public browser/native clients
- parse callback responses while checking `state` and Zeroth's `iss`
- encode `/oauth/token` form bodies for code and refresh-token grants
- deserialize token responses
- verify Zeroth ML-DSA-44 and ES256 access and ID tokens against Zeroth's JWKS, issuer,
  audience, expiry, token use, and nonce
- check multiple protected path rules with exact/prefix matching, accepted
  roles, and required scopes after local token verification

Server-side product gates should redirect users to Zeroth. They should exchange
the returned code with the original `code_verifier`. They should validate the
returned Zeroth token for the product client. Then, they should issue a
product-local session cookie. The crate does
not fetch discovery, JWKS, or token endpoints. Product Workers decide how to
fetch and cache those HTTP responses.

For the low-latency path, product Workers should match the request path first.
They should verify the Zeroth access token locally from cached JWKS. Then, call
`authorize_protected_path` to enforce route roles and scopes. Calling Zeroth
`/validate` on every request gives immediate session-revocation awareness, but
adds a network and D1 hop, so reserve it for sensitive actions.


The issuer JWKS accepts ML-DSA-44 AKP keys (`pub`) and ES256 EC keys (`x`,
`y`). Rust callers constructing an ES256 `ZerothJwk` or `ServiceJwk` literal
should set `public_key: None`. Existing ES256 JWKS JSON requires no changes.
