# KDO Director MCP Gateway Bridge

Status: read-only bridge and its dedicated OAuth 2.1 authorization layer are
implemented in source on this branch. Both feature flags are **off by default**.
The bridge is **not activated**, no production configuration or secret was added
by this change, and no MCP client binding (including any ChatGPT-side transport
binding) has been verified. See
[`KDO_DIRECTOR_MCP_OAUTH.md`](./KDO_DIRECTOR_MCP_OAUTH.md) for the authorization
layer.

This document describes the read-only KCPG transport for the merged KDO Director
MCP backend adapter. It is deliberately separate from the KDO System Testing MCP
bridge (`docs/KDO_SYSTEM_TESTING_MCP_GATEWAY.md`): different upstream, different
identity envelope, different tool surface. No System Testing tool, header or
secret is reused.

| Layer | State |
|---|---|
| Backend `POST /director/mcp` adapter | Merged upstream (backend PR #940, `b72a13e2`) and gated by `KDO_DIRECTOR_MCP_ENABLED`, default off. |
| This KCPG route (source) | Implemented on this branch. |
| Gateway feature flag `KDO_DIRECTOR_MCP_ENABLED` | Default **off**. A disabled bridge returns `503 KDO_DIRECTOR_MCP_NOT_ACTIVATED`. |
| OAuth 2.1 authorization layer (source) | Implemented on this branch, gated by `KDO_DIRECTOR_MCP_OAUTH_ENABLED` (**off by default**). |
| Gateway environment configuration | **Not changed by this work.** No Render env change, no secret provisioned. |
| Activation (both flags on, secrets provisioned, storage verified) | **Not done.** |
| MCP client binding (any client, including ChatGPT) | **Not established or claimed.** See [Client binding status](#client-binding-status). |

Source implementation, deployment of a given commit, activation and an actual
client connection are separate states. This document only asserts the first for
this branch; the gateway service itself is operated on Render separately from
this documentation.

The OAuth layer is a protocol-level authorization component for the MCP
resource. It is client agnostic: it implements the MCP authorization
requirements (OAuth 2.1, RFC 9728, RFC 8414, CIMD) so that a conforming MCP
client runtime can authenticate, and it makes no assumption about which product
or UI will host that client.

## Endpoint

```text
POST https://<gateway-host>/api/v1/director/mcp
```

The gateway forwards exactly one JSON-RPC 2.0 object to the backend transport:

```text
POST <PYTHON_CORE_BASE_URL>/director/mcp
```

The gateway is not a generic MCP proxy and not a Director proxy. It owns the
backend transport bearer token and the signed identity envelope, and it exposes
no Director route other than the five read projections.

## Authentication and authority

The route accepts exactly two credential types:

1. The established KCPG session: a Bearer JWT (or the gateway session cookie).
2. An OAuth access token issued by the dedicated authorization layer described
   in [`KDO_DIRECTOR_MCP_OAUTH.md`](./KDO_DIRECTOR_MCP_OAUTH.md), when
   `KDO_DIRECTOR_MCP_OAUTH_ENABLED=true`.

OAuth access tokens are opaque values with a fixed `kdo_at_` prefix. Only this
route resolves them, so the same token is rejected (HTTP 401) by every other
gateway route. Neither credential is ever forwarded to the backend: the
forwarder builds its own transport headers.

Both credential types are then mapped to the same server-side principal shape
and pass through the unchanged guard chain:

- `requireWorkspace` resolves the active, server-authorized workspace.
- The principal must have at least the `viewer` workspace role and the
  `control.read` scope. Machine/species identities are not workspace viewers.
- The actor is the server-verified KCPG `sub`; the workspace is the
  server-verified active workspace. Neither is read from a header, query string
  or JSON-RPC body. For OAuth credentials they are fixed at consent time and
  re-checked against the operator workspace allowlist on every request.
- The `platform` workspace is rejected.
- The gateway forces the backend workspace role to `viewer` for every call. An
  `operator`, `admin` or `owner` session gains no additional Director MCP
  authority.
- Caller-supplied `X-KCPG-*`, `X-KDO-*`, `X-Director-*`, `X-User-*`,
  `X-Tenant-*`, `X-Workspace-Id`, `X-Api-Key` and `X-Command-Id` headers are
  rejected with HTTP 403. Query parameters and top-level/`params` identity
  fields (`workspace_id`, `tenant_id`, `actor_id`, `role`, `scopes`, ...) are
  rejected with HTTP 400.

When the OAuth layer is enabled, `401` and `403` responses from this route carry
an RFC 9728 `WWW-Authenticate: Bearer resource_metadata="…", scope="control.read"`
challenge so a conforming MCP client can discover the authorization server.

## Trusted tenant resolution

The gateway has no trusted tenant claim in the KCPG session, so tenant is
resolved only from operator-owned gateway configuration:

```text
KDO_DIRECTOR_MCP_WORKSPACES={"<workspace-id>":"<tenant-id>",...}
```

- Tenant is never inferred from request data.
- A workspace without an exact own-property entry fails closed with HTTP 503
  `KDO_DIRECTOR_MCP_TENANT_NOT_CONFIGURED` (inherited object properties such as
  `toString` are never treated as mappings).
- The `platform` workspace cannot be mapped.
- The backend resolves the tenant from its own `KDO_DIRECTOR_MCP_WORKSPACES`
  allowlist. The two maps must list the same workspace→tenant pairs; the
  gateway map is an independent fail-closed gate, not the authority.

## Signed identity envelope

Every forwarded request carries the backend's exact KCPG context envelope:

```http
Authorization: Bearer <KDO_DIRECTOR_MCP_TOKEN>
X-KCPG-Context-Timestamp: <milliseconds since epoch>
X-KCPG-Context-Request-Id: <fresh server-generated UUID>
X-KCPG-Context-Workspace-Id: <server-verified workspace>
X-KCPG-Context-Actor-Id: <server-verified KCPG sub>
X-KCPG-Context-Actor-Role: viewer
X-KCPG-Context-Signature: <lowercase hex HMAC-SHA256>
```

The signature covers the backend canonical string exactly:

```text
timestamp|request_id|workspace_id|actor_id|actor_role
```

- The HMAC key is the existing `KCPG_CONTEXT_SIGNING_SECRET` (at least 32
  bytes) that the backend already verifies for signed Director actor context.
  This bridge introduces **no new signing key**.
- `X-KCPG-Context-Platform-Role` is never sent, so the backend verifies the
  five-field form. A platform super-admin does not gain cross-workspace access.
- `X-KCPG-Context-Workload-Htu` is never sent; the backend refuses a workload
  dispatch target on this read-only surface.
- The bearer token and signing secret are held only by the gateway and backend
  trusted environments. They are never returned to a client, logged or echoed
  in an error. No client header is copied to the backend request.
- The envelope `request_id` is generated by the gateway for every call. A
  client-supplied JSON-RPC `id` is preserved inside the body only.

## Method and tool allowlist

Allowed JSON-RPC methods:

- `initialize`
- `ping`
- `tools/list`
- `tools/call`
- `notifications/*` (forwarded, answered with HTTP 202 and no body)

Any other method is rejected at the gateway with JSON-RPC `-32601` before
forwarding. Batch requests are rejected with `-32600`; malformed JSON returns
HTTP 400 with `-32700`; oversized requests return HTTP 413 with `-32600`.

Allowed tools — the five read-only Director projections:

| Tool | Backend source route |
|---|---|
| `director_list_missions` | `GET /director/missions` |
| `director_mission_health` | `GET /director/missions/{mission_id}/health` |
| `director_task_status` | `GET /director/missions/{mission_id}/orchestration/tasks/{task_id}/evidence` |
| `director_task_evidence` | `GET /director/missions/{mission_id}/orchestration/tasks/{task_id}/evidence` |
| `director_list_proposals` | `GET /director/scheduled-mission-proposals` |

`tools/call` is inspected at the gateway: any unlisted tool is rejected with
JSON-RPC `-32601 tool_not_allowed` before forwarding, including every mutation,
dispatch, admission, approval, execution, publishing, deployment and recovery
name and every global/platform diagnostic. `tools/list` responses are filtered
to the same five tools, so a remote agent never sees a tool it cannot call.
Prompt text or client-side filtering is never trusted.

No authority is expanded anywhere on this path: the gateway adds no tool, no
scope, no role, no header and no query parameter to the backend request.

## Limits and failure behavior

- Request body: `KDO_DIRECTOR_MCP_MAX_REQUEST_BYTES` (default 65,536; maximum
  131,072, always below the backend's 256,000-byte cap). Declared
  `Content-Length` is checked before parsing and the re-serialized body is
  checked afterwards.
- Response body: `KDO_DIRECTOR_MCP_MAX_RESPONSE_BYTES` (default 262,144).
- Upstream timeout: `KDO_DIRECTOR_MCP_UPSTREAM_TIMEOUT_MS` (default 15,000,
  above the backend's own 10 s per-call timeout so the backend decides first).
- Rate limit: `KDO_DIRECTOR_MCP_RATE_LIMIT_MAX` per
  `KDO_DIRECTOR_MCP_RATE_LIMIT_WINDOW_MS` (default 60 per minute), keyed by
  authenticated actor and workspace.
- The rate limiter requires the shared Redis store and **fails closed**: an
  unready or erroring store returns `503
  KDO_DIRECTOR_MCP_RATE_LIMITER_UNAVAILABLE`. There is no process-local
  fallback.
- No redirects are followed (`maxRedirects: 0`), compression is not accepted
  and only `application/json` responses are treated as contract-valid.
- Responses are `Cache-Control: no-store` and carry
  `X-KCPG-Director-MCP-Bridge: director-read-only-v1`.

Status mapping:

| Upstream | Gateway response |
|---|---|
| `200` JSON-RPC | `200`, payload preserved (`tools/list` filtered) |
| `202` (notification) | `202` empty |
| `400` parse error | `400`, JSON-RPC payload preserved |
| `401` / `403` | `502 KDO_DIRECTOR_MCP_UPSTREAM_AUTH_FAILED` |
| `404` (backend flag off) | `503 KDO_DIRECTOR_MCP_BACKEND_UNAVAILABLE` |
| `413` | `413 -32600 request_too_large` |
| `429` | `429 KDO_DIRECTOR_MCP_UPSTREAM_RATE_LIMITED` + `Retry-After` |
| `5xx` | `502 KDO_DIRECTOR_MCP_UPSTREAM_ERROR` |
| non-JSON / oversized body | `502 KDO_DIRECTOR_MCP_UPSTREAM_SCHEMA_INVALID` / `..._TOO_LARGE` |
| timeout / reset | `504 KDO_DIRECTOR_MCP_UPSTREAM_TIMEOUT` |

Error bodies contain a stable code and a fixed message only. They never contain
the upstream URL, request headers, tokens, the signing secret or an upstream
response body. The gateway logs the request id, JSON-RPC method name, tool name
and mapped reason code — never credentials, headers or bodies.

## Replay protection and single-instance constraints

This is stated explicitly because the bridge does not provide distributed
replay protection:

- The gateway generates a fresh, server-side envelope `request_id` for every
  forwarded call. The backend rejects a replayed `(actor, request_id)` pair, so
  a client retry can never collide and the backend replay store is not used as
  a client-level replay defense.
- The gateway has **no client-level replay store**. A captured client request
  replayed with a valid KCPG session is admitted (it is read-only, and each call
  consumes the fail-closed shared rate-limit budget). Adding a shared replay
  store is a separate change and is not claimed here.
- The backend adapter's replay rejection and per-actor rate window are
  **process-local** and single-instance only; it fails closed when it detects
  more than one worker. Keep the Director MCP backend on exactly one instance.
- The gateway's Redis rate limiter is shared and fail-closed but is **not** a
  nonce replay store. Do not describe it as distributed replay protection.

## Configuration

Gateway variables (names only; values are never committed):

| Name | Required | Purpose |
|---|---|---|
| `KDO_DIRECTOR_MCP_ENABLED` | yes (default `false`) | Explicit activation flag. |
| `KDO_DIRECTOR_MCP_TOKEN` | when enabled | Backend transport bearer token, at least 32 characters. Must equal the backend value. |
| `KDO_DIRECTOR_MCP_WORKSPACES` | when enabled | JSON `{"workspace_id":"tenant_id"}` allowlist. Must match the backend map. |
| `KCPG_CONTEXT_SIGNING_SECRET` | when enabled | Existing shared signed-context secret, at least 32 bytes. Must equal the backend value. |
| `KDO_DIRECTOR_MCP_UPSTREAM_TIMEOUT_MS` | no | Backend timeout (default 15000). |
| `KDO_DIRECTOR_MCP_MAX_REQUEST_BYTES` | no | Request bound (default 65536, max 131072). |
| `KDO_DIRECTOR_MCP_MAX_RESPONSE_BYTES` | no | Response bound (default 262144). |
| `KDO_DIRECTOR_MCP_RATE_LIMIT_MAX` | no | Per actor/workspace limit (default 60). |
| `KDO_DIRECTOR_MCP_RATE_LIMIT_WINDOW_MS` | no | Rate-limit window (default 60000). |

OAuth variables are documented in
[`KDO_DIRECTOR_MCP_OAUTH.md`](./KDO_DIRECTOR_MCP_OAUTH.md#configuration). The
OAuth layer requires the shared `REDIS_URL` store and an exact `CORS_ORIGINS`
entry for the issuer origin; enabling it does not activate this bridge.

When `KDO_DIRECTOR_MCP_ENABLED=true` and the token, signing secret or workspace
map is missing or invalid, the bridge reports `503
KDO_DIRECTOR_MCP_NOT_CONFIGURED` and logs the failing variable **names** only.
When the flag is off, the route is indistinguishable from a disabled feature
(`503 KDO_DIRECTOR_MCP_NOT_ACTIVATED`).

Backend prerequisites (owned by the backend repo, not changed here):

| Name | Purpose |
|---|---|
| `KDO_DIRECTOR_MCP_ENABLED` | Backend flag. Off returns `404`. |
| `KDO_DIRECTOR_MCP_TOKEN` | Verifies the gateway transport bearer. |
| `KDO_DIRECTOR_MCP_WORKSPACES` | Backend workspace→tenant allowlist. |
| `KCPG_CONTEXT_SIGNING_SECRET` | Verifies the signed envelope. |
| `KDO_DIRECTOR_MISSION_RUNTIME_ENABLED` | Required for the mission tools to have a runtime. |

Current deployment state (names inspected only; no value was read or changed):

- Neither the gateway Render service nor the backend has
  `KDO_DIRECTOR_MCP_TOKEN` provisioned for this bridge.
- Neither service has `KDO_DIRECTOR_MCP_WORKSPACES` / a gateway workspace map.
- `KCPG_CONTEXT_SIGNING_SECRET` already exists on both sides for signed
  Director actor context and is reused, not rotated, by this change.

## Rollback

The change is additive and flag-gated. Rollback options, in order of least
impact:

1. Leave `KDO_DIRECTOR_MCP_ENABLED` unset or `false` on the gateway (default).
   The route then always returns `503 KDO_DIRECTOR_MCP_NOT_ACTIVATED`.
2. Turn the backend flag off. The backend returns `404` and the gateway maps it
   to `503 KDO_DIRECTOR_MCP_BACKEND_UNAVAILABLE`.
3. Turn `KDO_DIRECTOR_MCP_OAUTH_ENABLED` off. The OAuth endpoints and metadata
   then return `404` and no OAuth credential is accepted.
4. Revoke outstanding OAuth families first if OAuth was enabled (see the
   revocation step in `KDO_DIRECTOR_MCP_OAUTH.md#rollback`), because access
   tokens remain valid until expiry if only the flag is flipped back on later.
5. Revert the gateway commit. No migration, schema or Director authority depends
   on it.

No production environment variable, Render setting, deployment file, migration
or System Testing MCP behavior is changed by this work.

## Trust boundaries

```text
MCP client ──(KCPG session OR OAuth access token)──▶ KCPG bridge
KCPG OAuth endpoints ──(consent bound to KCPG principal + workspace)──▶ opaque token
KCPG bridge ──(Bearer KDO_DIRECTOR_MCP_TOKEN + HMAC envelope)──▶ backend /director/mcp
backend adapter ──(workspace-scoped store/runtime reads)──▶ Director data
```

- The client never sees the backend token or the signing secret.
- The client cannot choose actor, workspace, tenant, role or scope.
- The backend never trusts the client: it re-verifies the bearer, the envelope
  signature, the timestamp window, the replay key and its own workspace
  allowlist, then binds the tenant from that allowlist.
- The gateway does not interpret or transform Director results; it only filters
  `tools/list` and enforces the size cap.

## Client binding status

The deployed KDO MCP surface, its authorization, and the client-side transport
binding are three different layers. They must be reported separately:

| Layer | State |
|---|---|
| (a) KDO Director MCP server + KCPG Gateway route | Source implemented; flags off; no activation. |
| (b) Secure client authentication / authorization | OAuth 2.1 authorization server implemented in source (flag off), with PKCE S256, CIMD public clients, consent binding, refresh rotation and revocation. Not activated, not reviewed in a live deployment. |
| (c) Client-side transport binding | Not implemented here and not claimed. A client runtime must implement MCP plus the MCP authorization spec (discovery via `WWW-Authenticate`/well-known metadata, CIMD, PKCE S256, `resource` parameter, refresh) to connect. Which client runtime will be used, and how it is configured, is an open decision. |

Consequences to state plainly:

- No specific hosted product integration is a requirement of this design, and no
  plugin/connector registration workflow is implemented or tracked here. MCP is
  the protocol; the authorization layer is standards-based and client agnostic.
- This repository does not claim that any particular client (including a ChatGPT
  surface) can currently reach this route. Nothing in this change enables,
  configures or verifies a client-side binding.
- A static KCPG Bearer JWT must never be pasted into a third-party client as a
  substitute for OAuth. That would hand a long-lived KCPG credential to another
  party and is out of scope.
- The authorization server implements only the mechanisms the MCP authorization
  specification requires and that current OpenAI documentation states a client
  may use (`none` and `private_key_jwt` for CIMD clients). It does not implement
  grants or protocol features it cannot verify against a real client.

## Enabling the bridge and authorization layer

Enabling is a deliberate operator action and out of scope for this change. Two
independent flags exist:

- `KDO_DIRECTOR_MCP_ENABLED` — activates the JSON-RPC bridge. Requires the
  backend transport token, the shared context-signing secret and the workspace
  allowlist (see [Configuration](#configuration)).
- `KDO_DIRECTOR_MCP_OAUTH_ENABLED` — exposes the OAuth endpoints and metadata.
  Requires an issuer, a shared Redis store and an allowed `CORS_ORIGINS` entry
  for the issuer origin. It does **not** activate the bridge.

Provisioning, verification and rollback steps are documented in
[`KDO_DIRECTOR_MCP_OAUTH.md`](./KDO_DIRECTOR_MCP_OAUTH.md#operator-setup). No
database migration is required for either flag: the OAuth state lives in Redis
under expiring keys.

## Verification

Commands:

```bash
node --test tests/contracts/kdo-director-mcp-contract.test.js
node --test tests/security/kdo-director-mcp-gateway.test.js
node --test tests/security/kdo-director-mcp-unconfigured.test.js
node --test tests/services/oauth-store.test.js
node --test tests/contracts/kdo-director-oauth-metadata.test.js
node --test tests/security/kdo-director-oauth-client-metadata.test.js
node --test tests/security/kdo-director-oauth-flow.test.js
npm run test:contracts
```

Results on this branch (Node v24.22.3, sandbox):

- `tests/contracts/kdo-director-mcp-contract.test.js` — 12 passed.
- `tests/security/kdo-director-mcp-gateway.test.js` — 25 passed.
- `tests/security/kdo-director-mcp-unconfigured.test.js` — 2 passed.
- OAuth suites — 7 + 14 + 12 + 26 = 59 passed.
- `npm run test:contracts` (full CI contract set) — 328 passed, 0 failed
  (265 before this change, 63 added).
- `npm run lint` and `npm run typecheck` — passed.
- The repository-wide `node --test` run still has the pre-existing unrelated
  failures noted in the earlier milestone; this change adds no failure in the
  contract set.

Coverage:

- **Contract:** exact five-tool allowlist, exclusion of every
  mutation/dispatch/administrative name, method allowlist, batch/wrong-version
  rejection, `tools/list` filtering, backend canonical string and HMAC parity,
  fresh envelope request ids, disabled-by-default config, route/mount ordering,
  no credential logging, config and `.env.example` variable names, workspace-map
  parser rules.
- **Security:** unauthenticated/invalid token, missing workspace, `platform`
  scope, machine identity, missing `control.read`, caller-supplied authority
  headers and body/query identity, unknown tenant, inherited property names,
  exact signed envelope and forced `viewer` role, no platform-role or workload
  header, no client header forwarding, per-call fresh request id, five allowed
  tools forwarded, twelve excluded tools rejected before forwarding, unknown
  methods/batch/version rejection, notification `202`, request size cap,
  malformed JSON, POST-only namespace and closed 404, timeout, upstream 5xx /
  401 / 404 / 429 / 413 / non-JSON / oversized mappings, JSON-RPC error
  passthrough, fail-closed rate limiter (exhausted and unavailable store),
  non-cacheable responses.
- **Unconfigured:** enabled-but-unconfigured `503` naming only variables,
  absence of secret leakage, and independent System Testing behavior in the
  same process.
- **OAuth:** see [`KDO_DIRECTOR_MCP_OAUTH.md`](./KDO_DIRECTOR_MCP_OAUTH.md#verification)
  for the authorization-layer coverage.
