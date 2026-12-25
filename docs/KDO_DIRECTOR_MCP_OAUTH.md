# KDO Director MCP OAuth 2.1 Authorization Layer

Status: implemented in source on this branch. `KDO_DIRECTOR_MCP_OAUTH_ENABLED`
defaults to **false**. Nothing here is activated, no gateway/Render environment
was changed, no production secret was provisioned, no migration was run, and no
external MCP client (including any ChatGPT-side transport binding) has been
connected or verified. Do not state otherwise in release notes.

## Purpose

The Director MCP resource (`POST /api/v1/director/mcp`, see
[`KDO_DIRECTOR_MCP_GATEWAY.md`](./KDO_DIRECTOR_MCP_GATEWAY.md)) previously
accepted only a KCPG session bearer or cookie. That is correct for first-party
traffic but cannot be used by an external MCP client runtime: a long-lived KCPG
JWT must never be handed to a third party, and there is no place to paste one in
a standards-based MCP client.

This layer adds a dedicated OAuth 2.1 authorization server for exactly one
resource, so a conforming MCP client can obtain a narrow, short-lived credential
without ever seeing a KCPG session, the backend transport token
(`KDO_DIRECTOR_MCP_TOKEN`) or the shared signing secret
(`KCPG_CONTEXT_SIGNING_SECRET`).

It is a protocol component, not a product integration. MCP is the transport; the
authorization layer is client agnostic and implements the MCP authorization
requirements. No plugin/connector registration workflow is implemented, and none
is required by this design.

## What it can never do

- No mutation surface. The five read-only Director tools are the only tools that
  exist on this resource; there is no dispatch, admission, approval, rejection,
  execution, publishing, deployment or any other write tool.
- No authority escalation. A token always means `viewer` + `control.read` for one
  workspace. It never carries a platform role, tenant override or second scope.
- No credential passthrough. The OAuth bearer is never forwarded to the backend;
  the forwarder keeps using the operator-provisioned transport token and the
  HMAC-signed KCPG context envelope.

## Standards implemented

| Specification | Version used | Used for |
|---|---|---|
| OAuth 2.1 | draft `draft-ietf-oauth-v2-1-13` | Authorization code grant, PKCE mandatory, exact redirect matching, no implicit/password/client-credentials grants |
| Native App OAuth | RFC 8252 §7.3 | Loopback redirect: the registered URI omits the port and the authorization request supplies an ephemeral one (see [Desktop loopback redirects](#desktop-loopback-redirects-rfc-8252-73)) |
| PKCE | RFC 7636 | `S256` only; `plain` is rejected |
| OAuth 2.0 Protected Resource Metadata | RFC 9728 | `/.well-known/oauth-protected-resource/api/v1/director/mcp` (+ root fallback) |
| OAuth 2.0 Authorization Server Metadata | RFC 8414 | `/.well-known/oauth-authorization-server` |
| Authorization Server Issuer Identification | RFC 9207 | `iss` parameter on every authorization response |
| Resource Indicators | RFC 8707 | `resource` parameter pinned to this MCP resource; becomes the token audience |
| Token Revocation | RFC 7009 | `POST …/oauth/revoke` |
| JWT client authentication | RFC 7523 §2.2, OpenID Connect Core §9 | `private_key_jwt` client assertions (`ES256`, `RS256`) |
| Client ID Metadata Documents | draft `draft-ietf-oauth-client-id-metadata-document-00` | Public-client registration; no DCR endpoint |
| MCP authorization | MCP specification `2025-11-25` | Discovery, `WWW-Authenticate` challenge, CIMD, PKCE, audience binding |
| OpenAI client-auth capabilities | <https://developers.openai.com/api/docs/mcp> | Only consulted to confirm that MCP clients may use CIMD with public-client token exchange (`none`) or `private_key_jwt`; no ChatGPT-specific behaviour is implemented or assumed |

Dynamic Client Registration (RFC 7591) is intentionally **not** implemented. The
MCP authorization specification makes DCR optional when CIMD is supported, and a
DCR endpoint would add an unauthenticated write surface for no benefit here.

## Endpoints

All paths are relative to the configured issuer (the public gateway origin).

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/.well-known/oauth-protected-resource/api/v1/director/mcp` | RFC 9728 protected resource metadata (path-insertion form) |
| `GET` | `/.well-known/oauth-protected-resource` | RFC 9728 root fallback, same document |
| `GET` | `/.well-known/oauth-authorization-server` | RFC 8414 authorization server metadata |
| `GET` | `/api/v1/director/mcp/oauth/authorize` | Authorization request; requires a KCPG session and renders consent |
| `POST` | `/api/v1/director/mcp/oauth/authorize/decision` | Consent decision (CSRF token + exact origin) |
| `POST` | `/api/v1/director/mcp/oauth/token` | `authorization_code` and `refresh_token` grants |
| `POST` | `/api/v1/director/mcp/oauth/revoke` | RFC 7009 revocation |

While the flag is off every path above returns `404`. While the flag is on but
the configuration is incomplete, the OAuth endpoints return `503
temporarily_unavailable` and log the failing **variable names** once.

`POST /api/v1/director/mcp` advertises the resource metadata URL in its
`WWW-Authenticate` challenge on `401`/`403`:

```text
WWW-Authenticate: Bearer resource_metadata="https://<issuer>/.well-known/oauth-protected-resource/api/v1/director/mcp", scope="control.read"
```

## Authorization flow

1. The client sends a `POST /api/v1/director/mcp` request without a credential and
   receives `401` with the challenge above.
2. The client fetches the protected resource metadata, then the authorization
   server metadata, then resolves its own client identifier.
3. The client generates a PKCE verifier and a `state`, and opens
   `GET …/oauth/authorize` with `response_type=code`, `client_id`,
   `redirect_uri`, `code_challenge`, `code_challenge_method=S256`, `state`,
   `resource` and `scope=control.read`.
4. The gateway requires a signed-in KCPG **human** principal. It resolves the
   active workspace server-side and shows a consent page. Nothing in the request
   can change the principal, workspace, tenant, role or scope.
5. On approval, the browser is redirected to the `redirect_uri` used in the
   request with `code`, `state` and `iss`. That is the registered value, or — for
   a desktop client using the [loopback exception](#desktop-loopback-redirects-rfc-8252-73)
   — the same loopback URI with the port the client actually selected.
6. The client exchanges the code at `POST …/oauth/token` with its verifier and
   receives an opaque access token (15 minutes) and a rotating refresh token
   (14 days).
7. The client calls `POST /api/v1/director/mcp` with
   `Authorization: Bearer kdo_at_…`.

## Client registration (CIMD)

The `client_id` **is** a metadata document URL, per the CIMD draft:

- absolute `https` URL (unencrypted HTTP only for loopback hosts outside
  production), no userinfo, no fragment, no query string, no dot segments, path
  required;
- the document must echo the same `client_id`;
- `redirect_uris` must be an array of absolute URIs, with no fragment, at most 20
  entries. HTTPS is required, except for the loopback hosts `127.0.0.1`,
  `[::1]` and `localhost`, which may use `http` in **every** environment
  (see below);
- `token_endpoint_auth_methods_supported` may contain only `none` and
  `private_key_jwt`; a document with `token_endpoint_auth_method` is also
  accepted; any shared secret field or `client_secret*` method is rejected;
- `private_key_jwt` requires an `https` `jwks_uri`.

Fetch protections (`src/services/oauthClientMetadata.js`):

- optional operator host allowlist; when set, any other host is refused before a
  DNS lookup;
- DNS is resolved exactly once, every answer is checked against private,
  loopback, link-local, CGNAT, multicast, documentation and IPv6 equivalents, and
  the validated address is pinned on the outbound connection (no second
  resolution, so DNS rebinding between check and connect is not possible);
- no redirects are followed (`3xx` is an error);
- `application/json` only, 5 KiB response cap, 5 s timeout;
- documents and JWKS are cached in Redis (default 1 h); failures are never
  cached;
- client assertion `jti` values are remembered in Redis for the assertion
  lifetime so a captured assertion cannot be replayed.

## Desktop loopback redirects (RFC 8252 §7.3)

Native desktop clients (for example the ChatGPT desktop app / Codex MCP runtime)
cannot hold a TLS certificate for `127.0.0.1` and cannot know their listening port
at registration time. RFC 8252 §7.3 solves this by having the client register the
loopback redirect **without** a port and bind an ephemeral port per authorization
request:

```text
registered  http://127.0.0.1/callback/<callback_id>
requested   http://127.0.0.1:<port>/callback/<callback_id>
```

This is the only exception to exact redirect matching, and it is deliberately
narrow. A requested redirect is accepted under it only when **all** of these hold:

- the registered URI is a loopback URI **with no port at all** and no userinfo or
  fragment, using one of the three supported loopback hosts `127.0.0.1`,
  `[::1]`, `localhost` (`contract.LOOPBACK_HOSTS`);
- the requested URI uses the same scheme as the registered URI (`http` or
  `https`), the exact same loopback host spelling and the exact same path, and
  the same query (queries are still rejected outright for redirect URIs);
- the requested URI has an explicit, non-zero, valid port (1–65535). A
  scheme-default port (`:80` for `http`, `:443` for `https`) is normalised away by
  the URL parser and is not treated as a dynamic port.

Everything else stays exact-match or is rejected outright:

- non-loopback redirects keep exact string matching; a different port, host,
  path, query or case on a non-loopback URI never matches;
- a registered URI that already contains a port is not eligible for the
  exception;
- mismatched scheme, host, path or query, malformed URIs, userinfo, fragments,
  dot segments, `0.0.0.0`, non-canonical loopback spellings (`127.1`,
  `[0:0:0:0:0:0:0:1]`, integer or hex hosts) and lookalike hosts
  (`localhost.evil.test`, `127.0.0.1.evil.test`, `localhost.`) are rejected;
- an unregistered redirect is still rejected **before** any redirect is emitted,
  so a rejected target is never reflected or navigated to.

`http` loopback redirects are accepted in production as well, because the
gateway never fetches the redirect target: the user agent opens it on the user's
own machine. The client identifier and the `jwks_uri` are fetched by the gateway
and keep the production HTTPS requirement, so the SSRF boundary is unchanged.

Binding guarantees for this exception:

- the authorization code is bound to the **actual** redirect URI that was used,
  including the ephemeral port, not to the portless registered value;
- `POST …/oauth/token` must present that exact actual URI as `redirect_uri`;
  the registered portless value and any other port are rejected with
  `invalid_grant`, and the failed attempts do not consume the code;
- the consent page displays the exact URI (with the port) and keeps the loopback
  warning, so the user sees which local port will receive the code;
- nothing else widens: the grant is still `authorization_code` + PKCE `S256`, the
  scope is still exactly `control.read`, the role is still `viewer`, and the
  principal and workspace still come from the KCPG session.

Compatibility caveats:

- only the three canonical loopback host spellings above are recognised; a client
  that registers or requests a different spelling of loopback is rejected;
- the client must use the same host spelling in its CIMD document and in the
  authorization request (`localhost` in one and `127.0.0.1` in the other does not
  match);
- a client that registers a fixed loopback port keeps exact matching only, so it
  must request that exact port.

## Consent binding

The consent record is created only after all of the following hold:

- a valid KCPG session (Bearer JWT or `HttpOnly` session cookie) exists;
- the principal is human (machine/species principals cannot consent);
- the principal has at least `viewer` in the active workspace, and
  `control.read`;
- the active workspace is not `platform` and is present in the operator
  `KDO_DIRECTOR_MCP_WORKSPACES` allowlist.

The page shows the client name and host, the signed-in principal, the exact
workspace, `viewer`, `control.read`, the five tool names and the exact redirect
URI (with a warning for loopback redirects). The decision POST requires the
server-side CSRF token and an exact `Origin` (or same-origin `Referer`) equal to
the issuer origin; the principal and workspace must still match at decision
time. The consent handle is single use.

## Tokens and session semantics

- **Access token**: opaque `kdo_at_…`, 256 bits of randomness, only its SHA-256
  hash is stored. Audience is exactly the MCP resource, scope is exactly
  `control.read`, role is exactly `viewer`, and it is bound to principal,
  workspace, tenant and client.
- **Refresh token**: opaque `kdo_rt_…`, SHA-256 at rest, single use. Redemption is
  an atomic compare-and-set in Redis; a second redemption revokes the whole
  family and returns `invalid_grant`.
- **Family**: every token chain has a family record. Revoking either token type
  revokes the family, which invalidates all its access tokens immediately (the
  family is checked on every MCP request).
- **Authorization code**: opaque `kdo_ac_…`, SHA-256 at rest, 5 minutes, single
  use, bound to client, redirect URI, PKCE challenge, principal, workspace and
  tenant. A wrong verifier is rejected **without** consuming the code, so an
  attacker cannot burn a victim's code; a successful redemption consumes it.
- **Accepted only here**: an OAuth access token is meaningless to every other
  gateway route (`/api/v1/auth/me` returns `401` with the same token).
- **No cookies**: the OAuth layer sets no cookies of its own; it reuses the
  existing session cookie, whose `HttpOnly`/`SameSite`/`Secure` flags are
  unchanged.

### Revalidation

| Moment | What is revalidated |
|---|---|
| Consent | session validity, human principal, viewer role, `control.read`, workspace allowed and not `platform` |
| Code redemption | code/client/redirect/PKCE binding, live workspace allowlist, and backend `POST /api/v1/auth/workspace` membership when identity exchange is enabled |
| Refresh | client binding, expiry, audience, family revocation, role/scope immutability, workspace allowlist, and backend membership |
| Every MCP request | token expiry, audience, exact role/scope, workspace allowlist and tenant match, family revocation, principal identifier shape |

The backend also independently verifies the signed envelope and its own
workspace→tenant map, so a gateway mistake alone cannot grant Director access.

## Storage

All OAuth state is in the existing shared Redis instance (`REDIS_URL`), which the
gateway already requires in production. No new service, no SQL table and no
migration is involved.

Redis is the only supported backend in production: `MemoryBackend` exists only
for tests. When the store is not connected the service fails closed
(`503 temporarily_unavailable`); it never falls back to process-local memory.

| Key | Purpose | TTL |
|---|---|---|
| `kcpg:director:oauth:consent:<handle>` | Pending consent record (holds CSRF + PKCE challenge) | consent TTL (600 s) |
| `kcpg:director:oauth:code:<sha256>` | Authorization code record | code TTL (300 s) |
| `kcpg:director:oauth:at:<sha256>` | Access token record | access TTL (900 s) |
| `kcpg:director:oauth:rt:<sha256>` | Refresh token record (with `used` flag) | refresh TTL (14 d) |
| `kcpg:director:oauth:fam:<family>` | Revocation marker for a token family | refresh TTL |
| `kcpg:director:oauth:jti:<sha256>` | Client assertion replay marker | assertion lifetime |
| `kcpg:director:oauth:client:<sha256>` | Cached client metadata document | metadata TTL (1 h) |
| `kcpg:director:oauth:jwks:<sha256>` | Cached JWKS | metadata TTL (1 h) |

Every key carries a TTL, so no cleanup job or schema migration is required, and a
rollback needs no data change. Multi-instance deployments work because every
mutation is atomic in Redis (Lua compare-and-set).

## Configuration

| Name | Required | Default | Notes |
|---|---|---|---|
| `KDO_DIRECTOR_MCP_OAUTH_ENABLED` | no | `false` | Separate from the bridge flag. Does not activate the bridge. |
| `KDO_DIRECTOR_MCP_OAUTH_ISSUER` | when enabled | – | Exact public gateway origin, `https`, no query/fragment/trailing slash. Loopback HTTP only outside production. |
| `KDO_DIRECTOR_MCP_OAUTH_RESOURCE` | no | `<issuer>/api/v1/director/mcp` | Must point at the Director MCP path. |
| `KDO_DIRECTOR_MCP_OAUTH_ACCESS_TOKEN_TTL_SECONDS` | no | `900` | 60–3600. |
| `KDO_DIRECTOR_MCP_OAUTH_REFRESH_TOKEN_TTL_SECONDS` | no | `1209600` | 1 h–90 d. |
| `KDO_DIRECTOR_MCP_OAUTH_CODE_TTL_SECONDS` | no | `300` | 60–600. |
| `KDO_DIRECTOR_MCP_OAUTH_CONSENT_TTL_SECONDS` | no | `600` | 60–1800. |
| `KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_TTL_SECONDS` | no | `3600` | 300–86400. |
| `KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_ALLOWED_HOSTS` | recommended | empty | Comma-separated CIMD hosts. Empty means any public host, still SSRF-guarded. |
| `KDO_DIRECTOR_MCP_OAUTH_RATE_LIMIT_MAX` | no | `60` | Per-IP requests per window, per bucket. |
| `KDO_DIRECTOR_MCP_OAUTH_RATE_LIMIT_WINDOW_MS` | no | `60000` | Window length. |
| `REDIS_URL` | yes in production | – | Shared store; localhost is rejected in production when OAuth is enabled. |
| `CORS_ORIGINS` | yes | – | Must contain the issuer origin exactly, because the consent form POSTs same-origin through the global origin guard. |

Invalid OAuth configuration makes the endpoints `503` and logs only variable
names (for example `KDO_DIRECTOR_MCP_OAUTH_ISSUER (https_required)`); no value is
ever logged.

## Operator setup

Nothing below has been performed. Treat it as the runbook for a deliberate,
reviewed activation.

1. Pick the issuer: the exact public gateway origin users already reach, for
   example `https://gateway.example.com`. It must be stable, because it is the
   `iss` value and the audience base.
2. Add that origin verbatim to `CORS_ORIGINS`.
3. Confirm the shared Redis instance is provisioned and `REDIS_REQUIRED=true`.
   No new paid resource is introduced by this layer; it reuses the gateway's
   existing Redis add-on.
4. Set `KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_ALLOWED_HOSTS` to the CIMD host(s)
   of the clients you actually intend to allow. Do not pre-populate guessed
   hosts.
5. Set the TTLs and rate limits you want; the defaults are the reviewed values.
6. Turn on `KDO_DIRECTOR_MCP_OAUTH_ENABLED` **only**. Leave
   `KDO_DIRECTOR_MCP_ENABLED` off until the backend transport token, signing
   secret and workspace map are provisioned and verified on both sides.
7. Verify before claiming anything:

```bash
curl -s https://<issuer>/.well-known/oauth-protected-resource/api/v1/director/mcp | jq
curl -s https://<issuer>/.well-known/oauth-authorization-server | jq
curl -si -X POST https://<issuer>/api/v1/director/mcp \
  -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"ping"}' \
  | grep -i '^www-authenticate'
```

   Then complete one authorization with a real MCP client runtime and confirm the
   consent page shows the expected principal, workspace and five tools, and that
   `tools/list` returns exactly five read-only tools.

8. The client-side binding is a separate step and a separate decision: which
   runtime is used, how it is configured, and whether its CIMD host is
   allowlisted. Until that succeeds for a real client, the correct status is
   "authorization layer implemented, no client verified".

Never place `KDO_DIRECTOR_MCP_TOKEN`, `KCPG_CONTEXT_SIGNING_SECRET`, a KCPG JWT or
any backend credential in a client configuration, ticket, screenshot or chat
message. This layer never returns them, and nothing in the flow requires them.

## Rollback

1. Set `KDO_DIRECTOR_MCP_OAUTH_ENABLED=false` and restart. Every OAuth endpoint
   returns `404`, and every OAuth access token is rejected immediately even if
   its Redis record has not expired (the flag is checked before any lookup).
2. If you also want to erase state, delete the namespace with
   `redis-cli --scan --pattern 'kcpg:director:oauth:*'` and `redis-cli DEL` on the
   returned keys. All keys expire on their own, so this is optional.
3. Keep `KDO_DIRECTOR_MCP_ENABLED=false` unless the bridge itself is intentionally
   active.
4. Revert the commit. No migration, schema or stored Director authority depends
   on this work.

## Known limitations

- No dynamic client registration, no OIDC (`openid`, ID token, UserInfo), no
  mTLS, no device or client-credentials grants. Only the two grants the MCP
  authorization flow needs.
- One scope (`control.read`) and one role (`viewer`) by design.
- Backend membership revalidation happens at code redemption and refresh, not on
  every MCP request; per-request checks are local (expiry, audience, allowlist,
  revocation). Short access-token TTL bounds the window, and the backend
  independently enforces workspace/tenant. A per-request backend call would add
  a hard dependency on the identity service for every tool call.
- Rate limiting is per client IP, per endpoint bucket, in Redis; it is not per
  KCPG principal.
- Token families are per authorization, so a user refreshing in two clients
  creates two independent families.
- The Director MCP backend adapter still has its own single-instance
  constraints, unchanged by this layer.
- A loopback redirect delivers the code to whatever local process holds the
  selected port, which is inherent to RFC 8252 §7.3 and cannot be verified by the
  gateway. PKCE, a five-minute single-use code and the consent page that shows
  the exact host, port and path bound the exposure; the client, not the gateway,
  is responsible for its local listener.

## Verification

```bash
node --test tests/services/oauth-store.test.js
node --test tests/contracts/kdo-director-oauth-metadata.test.js
node --test tests/security/kdo-director-oauth-client-metadata.test.js
node --test tests/security/kdo-director-oauth-flow.test.js
node --test tests/contracts/kdo-director-oauth-loopback-redirect.test.js
node --test tests/security/kdo-director-oauth-loopback-flow.test.js
npm run test:contracts
npm run lint
npm run typecheck
```

Coverage, by requirement:

- **Metadata:** PRM at the RFC 9728 path-insertion location and root fallback,
  exact resource, issuer list, scope, bearer method; AS metadata with issuer,
  authorization/token/revocation endpoints, response types, grant types, PKCE
  `S256`, `none`/`private_key_jwt`, `client_id_metadata_document_supported`, no
  `registration_endpoint`, no `openid`.
- **Discovery challenge:** unauthenticated MCP request returns `401` with
  `resource_metadata`, `scope` and `invalid_token`/`insufficient_scope` variants.
- **Authorization/PKCE:** valid flow, RFC 7636 test vector, invalid verifier
  (and no code-burn), code single use, code/client mismatch, redirect mismatch,
  unregistered redirect (no redirect emitted), resource mismatch, scope mismatch,
  missing state, `plain` PKCE, `iss` on responses.
- **Desktop loopback (RFC 8252 §7.3):** dynamic port accepted for
  `127.0.0.1`, `localhost` and `[::1]`; rejected for a wrong scheme, host, path,
  query, fragment, userinfo, zero/default/out-of-range port, non-canonical
  loopback spellings and lookalike hosts; non-loopback redirects stay exact and
  never accept an arbitrary port; the code is bound to the actual URI and the
  token request must repeat it exactly; a loopback redirect is registrable in
  production while every other URL keeps HTTPS.
- **Consent:** exact workspace, principal and tool list shown; CSRF mismatch,
  missing/wrong origin, session/workspace change and machine principal rejected;
  deny path.
- **CIMD/SSRF:** client-ID syntax rules, document validation rules, host
  allowlist, private/mixed DNS answers, single-resolution pinning, redirects,
  content type, malformed JSON, size cap, cache-on-success only, JWKS bounds.
- **private_key_jwt:** ES256 accepted; audience, expiry, future `iat`, `sub`/`iss`
  mismatch, missing `jti`, `alg none`, unknown `kid`, unregistered method,
  tampered signature and replay rejected.
- **Tokens:** expiry, exact audience, role and scope tampering, workspace
  allowlist/tenant mismatch, revoked family, cross-route rejection.
- **Refresh/revocation:** rotation, replay detection revoking the family, scope
  escalation, revoke access/refresh, foreign-client revocation no-op,
  backend membership revoked on refresh/code redemption.
- **CSRF/state/nonce:** covered by the consent and authorize cases above; the
  `state` is returned unchanged and never stored server-side as authority.
- **No leakage:** consent, token, MCP and metadata responses checked for the
  backend transport token, signing secret and service token; flag-off
  invalidation verified in a clean process.
- **Storage outage:** authorize, decision, token and MCP requests fail closed
  with `503`; metadata stays available.
- **Tool surface:** all five read-only tools reachable over OAuth, every mutation
  name rejected before forwarding, unknown methods rejected.
- **Regression:** KCPG session credentials still work with OAuth enabled; the
  disabled-by-default flags are asserted in a clean process.
