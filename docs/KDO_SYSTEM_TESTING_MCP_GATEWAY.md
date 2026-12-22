# KDO System Testing MCP Gateway Bridge

Status: implemented, disabled by default, not activated in any deployed
environment by this change.

This document describes the read-only KCPG transport for the KDO System Testing
MCP adapter. The gateway route is:

```text
POST https://<gateway-host>/api/v1/system-testing/mcp
```

The gateway forwards one JSON-RPC 2.0 request to the backend transport:

```text
POST <PYTHON_CORE_BASE_URL>/api/v1/kdo/system-testing/mcp
```

The gateway is not a generic MCP proxy. It is a narrow, authenticated,
read-only bridge that owns the backend service credentials and the HMAC
identity envelope.

## Authentication and authority

The gateway uses the existing KCPG authentication and workspace middleware:

- `requireAuth` verifies a KCPG Bearer JWT or the gateway session cookie.
- `requireWorkspace` resolves the active, server-authorized workspace.
- The authenticated principal must have at least the `viewer` role and the
  `control.read` scope.
- The actor is the server-verified KCPG `sub`. The workspace is the
  server-verified active workspace. Neither value is accepted from a request
  header, query string or JSON-RPC body.
- The bridge forces the backend role to `viewer` and the backend scope to
  `kdo.testing.read`. A caller with a higher KCPG role still receives only the
  read-only backend authority.
- The `platform` workspace is rejected.
- Caller-supplied `X-KDO-MCP-*`, `X-KCPG-*`, `X-User-*`, `X-Tenant-*`,
  `X-Workspace-Id`, `X-Api-Key` and workload/command authority headers are
  rejected. Query parameters and top-level JSON-RPC identity fields are also
  rejected.

A dedicated KCPG identity is recommended for each external MCP client and
workspace. The backend actor registry binds that identity's `sub` to exactly one
tenant, one workspace and one role. A single actor cannot span workspaces.

## Trusted tenant resolution

The gateway has no trusted tenant claim in the existing KCPG session. Tenant is
therefore resolved only from operator-owned gateway configuration:

```text
KDO_SYSTEM_TESTING_MCP_TENANT_MAP={"<workspace-id>":"<tenant-id>",...}
```

Rules:

- Tenant is never inferred from a header, query string, JSON-RPC field or
  arbitrary request data.
- A workspace without an explicit map entry fails closed with HTTP 503
  `KDO_MCP_TENANT_NOT_CONFIGURED`.
- The mapped tenant and the authenticated workspace must match the backend
  `KDO_SYSTEM_TESTING_MCP_ACTOR_ROLES` binding for the same actor. The backend
  rejects a mismatch with JSON-RPC `-32002 identity_scope_mismatch`.
- The `platform` workspace cannot be mapped.

## HMAC identity envelope

Every forwarded request carries:

```http
Authorization: Bearer <KDO_SYSTEM_TESTING_MCP_TOKEN>
X-KDO-MCP-Tenant-Id: <trusted tenant>
X-KDO-MCP-Workspace-Id: <server-verified workspace>
X-KDO-MCP-Actor-Id: <server-verified KCPG sub>
X-KDO-MCP-Role: viewer
X-KDO-MCP-Scopes: kdo.testing.read
X-KDO-MCP-Timestamp: <milliseconds since epoch>
X-KDO-MCP-Nonce: <cryptographically random 64-hex nonce>
X-KDO-MCP-Signature: <lowercase hex HMAC-SHA256>
```

The signature uses the exact backend canonical string:

```text
tenant_id|workspace_id|actor_id|role|comma_separated_scopes|timestamp|nonce
```

The HMAC key is `KDO_SYSTEM_TESTING_MCP_SIGNING_SECRET` (at least 32 bytes).
The gateway generates a fresh nonce and current timestamp for every request.
The gateway does not verify backend responses with a signature because the
backend contract does not define one.

The bearer token and signing secret are held only by the gateway and backend
trusted environments. They are never returned to a browser, MCP client, log or
error response. The gateway does not reuse `PYTHON_SERVICE_TOKEN`,
`KCPG_CONTEXT_SIGNING_SECRET` or `PYTHON_EVENT_SIGNING_SECRET`.

## Method and tool allowlist

Allowed JSON-RPC methods:

- `initialize`
- `ping`
- `tools/list`
- `tools/call`
- `notifications/*`

Every other method is rejected at the gateway with JSON-RPC `-32601` before
forwarding. Batch requests are rejected with `-32600`. Malformed JSON returns
HTTP 400 with `-32700`; oversized requests return HTTP 413 with `-32600`.

Allowed tools (12):

- `kdo_testing_catalog`
- `kdo_testing_diagnostics`
- `kdo_testing_health`
- `kdo_testing_run_status`
- `kdo_testing_list_runs`
- `kdo_testing_evidence`
- `kdo_testing_registry`
- `kdo_testing_verify_run`
- `kdo_testing_certification_gate`
- `kdo_testing_director_advisory`
- `kdo_testing_worker_state`
- `kdo_testing_schedules`

Excluded tools (5):

- `kdo_testing_enqueue_run` (mutate)
- `kdo_testing_execute_run` (mutate)
- `kdo_testing_recover` (mutate)
- `kdo_testing_certify` (certify)
- `kdo_testing_integration_probes` (read-only annotation, but `openWorldHint`
  is true and the tool performs outbound HTTP probes)

`tools/call` is inspected at the gateway. Any excluded, unknown or unlisted
tool is rejected with JSON-RPC `-32601 tool_not_allowed` before forwarding.
`tools/list` responses are filtered to the same 12-tool allowlist so a remote
agent never sees an excluded tool. The gateway does not rely on prompt text or
client-side filtering.

## Limits and failure behavior

- Request body limit: `KDO_SYSTEM_TESTING_MCP_MAX_REQUEST_BYTES` (default
  65,536).
- Response body limit: `KDO_SYSTEM_TESTING_MCP_MAX_RESPONSE_BYTES` (default
  262,144).
- Upstream timeout: `KDO_SYSTEM_TESTING_MCP_UPSTREAM_TIMEOUT_MS` (default
  10,000).
- Rate limit: `KDO_SYSTEM_TESTING_MCP_RATE_LIMIT_MAX` per
  `KDO_SYSTEM_TESTING_MCP_RATE_LIMIT_WINDOW_MS` (default 60 per minute), keyed
  by authenticated actor and workspace.
- The gateway rate limiter requires the shared Redis store in production. It
  fails closed with HTTP 503 when the store is unavailable. A process-local
  fallback is not accepted.
- The gateway does not follow redirects (`maxRedirects: 0`) and accepts only
  `application/json` responses.
- Backend JSON-RPC `200` responses and `400` parse errors are preserved.
  Notifications return an empty HTTP `202`. Backend `429` is mapped to a
  sanitized `429`. Backend `401`/`403` is mapped to a sanitized `502`; backend
  `404` to `503`; backend `5xx` to a sanitized `502`.
- Error responses do not include upstream URLs, request headers, tokens,
  signing secrets or backend response bodies.

## Configuration

Gateway configuration names (values are never committed):

| Name | Purpose |
|---|---|
| `KDO_SYSTEM_TESTING_MCP_ENABLED` | Explicit activation flag. Default `false`. |
| `KDO_SYSTEM_TESTING_MCP_TOKEN` | Backend MCP bearer token. Must match the backend value. |
| `KDO_SYSTEM_TESTING_MCP_SIGNING_SECRET` | Dedicated HMAC key, at least 32 bytes. Must match the backend value. |
| `KDO_SYSTEM_TESTING_MCP_TENANT_MAP` | Trusted JSON workspace-to-tenant map. |
| `KDO_SYSTEM_TESTING_MCP_UPSTREAM_TIMEOUT_MS` | Backend timeout. |
| `KDO_SYSTEM_TESTING_MCP_MAX_REQUEST_BYTES` | Request body bound. |
| `KDO_SYSTEM_TESTING_MCP_MAX_RESPONSE_BYTES` | Response body bound. |
| `KDO_SYSTEM_TESTING_MCP_RATE_LIMIT_MAX` | Per-actor/workspace limit. |
| `KDO_SYSTEM_TESTING_MCP_RATE_LIMIT_WINDOW_MS` | Rate-limit window. |

Backend configuration names required by the adapter:

| Name | Purpose |
|---|---|
| `KDO_SYSTEM_TESTING_MCP_TOKEN` | Bearer token accepted by the backend adapter. |
| `KDO_SYSTEM_TESTING_MCP_SIGNING_SECRET` | HMAC key used to verify the gateway envelope. |
| `KDO_SYSTEM_TESTING_MCP_ACTOR_ROLES` | Server-side actor registry binding each actor to one tenant, one workspace and one role. |

Current deployment prerequisites (names only; no values were read or changed):

- The gateway Render service currently has no
  `KDO_SYSTEM_TESTING_MCP_TOKEN` and no
  `KDO_SYSTEM_TESTING_MCP_SIGNING_SECRET`.
- The backend currently has no `KDO_SYSTEM_TESTING_MCP_TOKEN`, no
  `KDO_SYSTEM_TESTING_MCP_SIGNING_SECRET` and no
  `KDO_SYSTEM_TESTING_MCP_ACTOR_ROLES`.
- The existing `KCPG_CONTEXT_SIGNING_SECRET` and `PYTHON_SERVICE_TOKEN` are
  different trust layers and must not be repurposed.
- Until all three backend variables are provisioned, the backend adapter fails
  closed as unconfigured even if the gateway is enabled.
- The gateway fails startup when `KDO_SYSTEM_TESTING_MCP_ENABLED=true` and its
  token, signing secret or tenant map is missing or invalid. When the app is
  constructed without the startup check, the route returns a sanitized HTTP 503.

Example actor registry shape (not a secret):

```json
{
  "<kcpg-actor-sub>": {
    "role": "viewer",
    "tenant_id": "<tenant-id>",
    "workspace_id": "<workspace-id>"
  }
}
```

The actor id must be the exact KCPG `sub` presented by the MCP client. The
tenant and workspace must match the gateway tenant map and the client's active
workspace. A role-only registry entry is rejected by the backend.

## Deployment constraints

- The backend adapter's nonce replay tracking and per-actor rate limiting are
  process-local. The backend currently runs one instance. This bridge does not
  claim distributed replay protection.
- If `KDO_SYSTEM_TESTING_INSTANCE_COUNT` is greater than 1, the backend fails
  closed unless the operator explicitly acknowledges the in-process limitation
  with `KDO_SYSTEM_TESTING_MCP_ALLOW_IN_PROCESS_REPLAY_STATE=true`. That
  acknowledgement does not make the nonce state shared. Keep MCP on a single
  backend instance, or terminate MCP at a boundary that enforces nonce replay.
- The gateway's Redis rate limit is shared and fail-closed, but it is not a
  nonce replay store. Do not describe it as distributed replay protection.
- No live mutation, publishing, schedule change or production data change is
  part of this bridge.

## Client connectivity

A trusted MCP client can connect today if it can send:

```http
Authorization: Bearer <KCPG JWT>
Content-Type: application/json
```

The JWT must be issued by KCPG's configured issuer with audience `kcpg`, a
`workspace_id` claim, a `viewer` (or higher) role, and the `control.read` scope.
Server-to-server clients do not send an `Origin` header. Browser-based MCP
clients must use an allowed KCPG origin.

The ChatGPT hosted connector UI uses an OAuth authorization flow. KCPG does not
currently expose an OAuth 2.1 authorization server, dynamic client
registration, or a connector token-exchange flow. ChatGPT therefore cannot
connect through its standard connector UI without an additional OAuth or
API-token exchange design. A static KCPG Bearer JWT works only for clients that
can set that header directly. Browser session cookies are not usable by
external MCP clients.

## Verification

Relevant tests:

```bash
node --test tests/contracts/kdo-system-testing-mcp-contract.test.js
node --test tests/security/kdo-system-testing-mcp-gateway.test.js
node --test tests/security/kdo-system-testing-mcp-unconfigured.test.js
```

The tests cover signed forwarding, exact canonicalization, role/scope forcing,
actor/workspace/tenant binding, tools/list filtering, every excluded mutation
tool, unknown methods, batch and malformed JSON rejection, request/response
size bounds, timeout and upstream error sanitization, notification `202`,
fail-closed rate limiting, missing configuration, and absence of secret
leakage.
