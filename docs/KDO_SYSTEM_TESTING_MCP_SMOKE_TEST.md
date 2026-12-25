# KDO System Testing MCP Authenticated Smoke Test

Status: implemented, disabled until the existing read-only MCP bridge is enabled
and configured, and never run automatically.

This document describes the operator-triggered authenticated smoke test for the
existing gateway to backend read-only MCP path. It exists so a verified KCPG
workspace operator can confirm that the live `initialize`, `tools/list` and
read-only health call work end to end without a ChatGPT connector and without
handling any backend credential.

It does not add a new MCP transport, OAuth server, connector, mutation tool or
authority path. It reuses the existing read-only bridge and its trust boundary.

## Endpoint

```text
POST https://<gateway-host>/api/v1/system-testing/mcp-smoke
```

The endpoint is POST-only and takes no request body, no query parameters and no
identity headers. It is mounted at
`/api/v1/system-testing/mcp-smoke`, before the system-testing BFF, so it can
never fall through to a broader proxy surface.

It is not invoked on deploy, startup, a schedule, a health probe or a webhook.
It only runs when an authenticated operator explicitly sends the request.

## Authority

The smoke test uses the exact same guard chain as the production read-only MCP
route:

- `requireAuth` verifies the KCPG Bearer JWT or the gateway session cookie.
- `requireWorkspace` resolves the server-authorized active workspace.
- The principal must have the canonical `operator` or `admin` workspace role
  (owner is above admin and also passes). A viewer-only session is denied.
  Machine/species roles are excluded by the canonical role model. The
  `control.read` scope is still required. No role is elevated and no scope is
  added. The production read-only bridge remains viewer-accessible; only this
  operator diagnostic is narrower.
- The `platform` workspace is rejected.
- The actor is the verified KCPG `sub`. The workspace is the verified active
  workspace. The tenant is resolved only from the operator-owned
  `KDO_SYSTEM_TESTING_MCP_TENANT_MAP`.
- Caller-supplied actor, tenant, role, scope, signature, nonce, bearer token or
  identity headers are rejected. So are query parameters, request bodies and
  `X-KDO-MCP-*`, `X-KCPG-*`, `X-User-*`, `X-Tenant-*`, `X-Workspace-Id`,
  `X-Api-Key` and `X-Command-Id`.

The backend identity is always forced to role `viewer` and scope
`kdo.testing.read`, exactly as in the production bridge.

## Exact invocation from an authenticated Command Center / KCPG session

The Command Center exchanges its browser session for a KCPG JWT through the
canonical identity exchange. Use that JWT as a Bearer token. The JWT must carry
a `workspace_id` claim, an `operator` or `admin` (or owner) role and the
`control.read` scope. Server-to-server calls must not send an `Origin` header.

```bash
# KCPG_JWT is the session minted by the canonical identity exchange.
# Do not paste backend MCP credentials here; this caller never needs them.
curl --fail-with-body --silent --show-error \
  --request POST \
  --header "Authorization: Bearer ${KCPG_JWT}" \
  --header "Accept: application/json" \
  "https://<gateway-host>/api/v1/system-testing/mcp-smoke"
```

From a first-party browser page on an allowed KCPG origin, the same call uses
the session cookie:

```javascript
const response = await fetch('/api/v1/system-testing/mcp-smoke', {
  method: 'POST',
  credentials: 'include',
  headers: { Accept: 'application/json' },
});
const report = await response.json();
```

A custom MCP or API client can call the endpoint with the same KCPG Bearer JWT.
No ChatGPT plugin, OAuth authorization server or connector is involved.

Send no request body. A bodyless POST (zero bytes, no `Transfer-Encoding`) is
the only accepted form. The gateway rejects any supplied body: a non-zero
`Content-Length`, any `Transfer-Encoding` (including an empty chunked stream),
a parsed array (including `[]`), a primitive, or a non-empty object. This
matters because `express.json()` only parses `application/json`; a chunked
`text/plain` request has no `Content-Length` and leaves `req.body` as an empty
object, so the guard checks the transport headers as well as the parsed body.

## What it exercises

For every invocation the gateway makes exactly three bounded JSON-RPC calls
through the same signing and forwarding function as the production route
(`src/services/kdoMcpForwarder.js`):

1. `initialize` with protocol version `2025-06-18`.
2. `tools/list`.
3. `tools/call` for the read-only `kdo_testing_health` tool with empty
   arguments.

Each call uses a fresh nonce, a current timestamp and a fresh HMAC-SHA256
signature over the canonical identity string. The secret, token and signature
stay inside the gateway request. The allowlist is unchanged: only the 12
read-only tools are visible, and `enqueue_run`, `execute_run`, `recover`,
`certify` and `integration_probes` can never be reached.

If `tools/list` advertises excluded or unknown tools, the gateway filters them
out and reports only the count that was filtered. The filtered list must still
contain `kdo_testing_health`; otherwise the step fails with
`health_tool_not_advertised`.

The handshake is only a success when the backend returns the exact expected
protocol version (`2025-06-18`). A missing version fails with
`protocol_version_missing`; a different version fails with
`protocol_version_mismatch`. The health call is only a success when the tool
result contains a recognized, non-empty health status. An empty result fails
with `health_status_missing`; an unknown status fails with
`health_status_unrecognized`. A smoke run can never report `ok: true` while any
step is unresolved.

### Meaning of `ok`

The endpoint separates transport/tool-call success from reported health:

- Step-level `steps.health.ok` means the call completed and returned a
  recognized status. It does **not** mean the backend is healthy.
- `health.state` classifies the reported status:
  `healthy`, `degraded` or `unhealthy`.
- `health.healthy` is `true` only for a `healthy` state.
- `transportOk` is `true` when all three calls complete and the health status is
  recognized.
- Top-level `ok` is `true` only when `transportOk` is `true` **and**
  `health.state` is `healthy`. A degraded, warning or unhealthy backend reports
  `ok: false` even though the call itself succeeded.

Status classification:

| Reported status | `health.state` | `steps.health.ok` | top-level `ok` |
|---|---|---|---|
| `ok`, `healthy`, `up`, `pass`, `passing`, `ready` | `healthy` | true | true |
| `degraded`, `warn`, `warning`, `starting`, `initializing`, `unknown` | `degraded` | true | false |
| `error`, `failed`, `fail`, `down`, `unavailable`, `unhealthy`, `critical`, `not_ready`, `notready` | `unhealthy` | true | false |
| missing status | `null` | false | false |
| unrecognized status | `null` | false | false |

## Sanitized response

The response is HTTP `200` once authority, configuration, tenant and rate-limit
checks pass. A backend failure is reported as a test result, not as a gateway
error:

```json
{
  "ok": true,
  "transportOk": true,
  "readOnly": true,
  "workspaceId": "ws-a",
  "protocolVersion": "2025-06-18",
  "expectedProtocolVersion": "2025-06-18",
  "toolCount": 12,
  "tools": [
    "kdo_testing_catalog",
    "kdo_testing_diagnostics",
    "kdo_testing_health"
  ],
  "health": { "status": "ok", "state": "healthy", "healthy": true, "reason": "healthy" },
  "steps": {
    "initialize": { "ok": true, "reason": null, "errorCode": null, "latencyMs": 21, "protocolVersion": "2025-06-18", "expectedProtocolVersion": "2025-06-18" },
    "toolsList": { "ok": true, "reason": null, "errorCode": null, "latencyMs": 14, "toolCount": 12, "tools": ["..."], "excludedFiltered": 5 },
    "health": { "ok": true, "reason": null, "errorCode": null, "latencyMs": 17, "status": "ok", "state": "healthy", "healthy": true, "reasonDetail": "healthy" }
  },
  "elapsedMs": 52,
  "requestId": "b1c2..."
}
```

A successful call that reports a degraded or unhealthy backend returns HTTP
`200` with `ok: false`, `transportOk: true` and the reported
`health.state`, for example:

```json
{ "ok": false, "transportOk": true, "health": { "status": "degraded", "state": "degraded", "healthy": false, "reason": null } }
```

The response never contains the bearer token, HMAC secret, signature, nonce,
raw upstream headers, upstream URLs, upstream bodies or arbitrary tool payloads.
Only sanitized scalar values are projected: protocol version, allowlisted tool
names, health status/state and reason, per-step success and stable reason codes.

## Failure behavior

Authority, configuration, tenant and rate-limit failures keep their normal HTTP
status and a `{ error: { code, message } }` body:

| Condition | Status | Code |
|---|---|---|
| Missing or invalid session | 401 | `UNAUTHORIZED` |
| No active workspace / workspace denied | 403 | `FORBIDDEN` |
| Viewer-only session (operator/admin required) | 403 | `FORBIDDEN` |
| Bridge not activated | 503 | `KDO_MCP_NOT_ACTIVATED` |
| Bridge enabled but unconfigured | 503 | `KDO_MCP_NOT_CONFIGURED` |
| Workspace has no trusted tenant | 503 | `KDO_MCP_TENANT_NOT_CONFIGURED` |
| Shared rate limit exceeded | 429 | `KDO_MCP_RATE_LIMITED` |
| Rate-limit store unavailable | 503 | `KDO_MCP_RATE_LIMITER_UNAVAILABLE` |
| Body or caller identity supplied | 400 / 403 | `KDO_MCP_SMOKE_BODY_NOT_ACCEPTED` / `FORBIDDEN` |
| Non-POST method | 405 | `KDO_MCP_SMOKE_METHOD_NOT_ALLOWED` |

A request body is any supplied content, not just a non-empty object: a parsed
array (including `[]`), a primitive, a non-empty object or any non-zero body
bytes are all rejected. A bodyless request (no bytes) is the only accepted
form.

Backend-level failures return HTTP `200` with `ok: false` and stable, sanitized
step reasons:

| Condition | Step reason |
|---|---|
| Backend rejected gateway identity (401/403) | `upstream_auth_rejected` |
| Backend route missing (404) | `backend_unavailable` |
| Backend rate limited (429) | `upstream_rate_limited` |
| Non-JSON or malformed response | `upstream_schema_invalid` |
| JSON-RPC error | `jsonrpc_error` (numeric `errorCode` only) |
| Timeout / connection failure | `KDO_MCP_UPSTREAM_TIMEOUT` / `KDO_MCP_UPSTREAM_UNAVAILABLE` |
| `initialize` result has no valid protocol version | `protocol_version_missing` |
| `initialize` reports a version other than `2025-06-18` | `protocol_version_mismatch` |
| `tools/list` does not advertise `kdo_testing_health` | `health_tool_not_advertised` |
| Health result has no status | `health_status_missing` |
| Health status is not a recognized value | `health_status_unrecognized` |
| Health tool reports `isError: true` | `tool_reported_error` |

## Limits

- One shared rate-limit token is consumed per smoke invocation, keyed by the
  authenticated actor and workspace, from the existing fail-closed Redis store.
- Each of the three backend calls uses the configured
  `KDO_SYSTEM_TESTING_MCP_UPSTREAM_TIMEOUT_MS`, request bound and response
  bound. The whole invocation is at most three bounded calls.
- No new environment variable, configuration key or database migration is
  added. The smoke test only runs when `KDO_SYSTEM_TESTING_MCP_ENABLED` is true
  and the bridge is fully configured.
- Audit logs record `kdo_mcp_smoke_started` and `kdo_mcp_smoke_completed` with
  the request id, actor, workspace, sanitized step outcomes and latency. They
  never contain credentials, signatures, nonces or payloads.

## Verification

```bash
node --test tests/security/kdo-system-testing-mcp-smoke.test.js
node --test tests/security/kdo-system-testing-mcp-unconfigured.test.js
node --test tests/security/kdo-system-testing-mcp-gateway.test.js
node --test tests/contracts/kdo-system-testing-mcp-contract.test.js
```

The tests cover a successful handshake over the signed path, the operator/admin
role gate (viewer-only denied, operator/admin/owner pass), missing
authentication, missing workspace, missing tenant mapping, caller-supplied
identity rejection, any supplied request body (arrays, primitives, objects,
text, chunked requests without Content-Length), invalid upstream
authentication, backend timeout, JSON-RPC errors, non-JSON responses, a missing
or mismatched protocol version, a missing health tool advertisement, a missing
or unrecognized health status, each health status class (healthy, degraded,
unhealthy), fail-closed rate limiting, POST-only handling, fresh nonces,
allowlist filtering and absence of secret leakage.
