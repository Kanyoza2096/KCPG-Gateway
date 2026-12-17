# KCPG Read-Only Workspace Inspection Adapter — Stage 1

**Status:** Implemented on a feature branch. **Adapter integration is pending the
backend contract merge** (`AI-Automation-Platform` PR #815). Nothing in this
change deploys, activates, or calls production.
**Base branch:** `KDO`
**Activation:** `INSPECTION_ADAPTER_ENABLED=false` by default. The endpoint is
fail-closed until an operator deliberately enables it after the backend contract
is merged and verified.

## 1. Purpose

KCPG exposes the backend Stage 1 read-only Workspace Inspection API to an
authenticated human control-plane session. The adapter is a bounded GET-only
surface. It is not a command path, not an execution path, and not a general
backend proxy.

## 2. Endpoint map

All routes are mounted at `/api/v1/inspection` **before** the generic `/api/v1`
BFF. Only `GET` (and Express's implicit `HEAD`) is accepted.

| Method | KCPG path | Backend path |
|---|---|---|
| GET | `/api/v1/inspection/workspace/:workspaceId/sources` | `/api/v1/inspection/workspace/{workspace_id}/sources` |
| GET | `/api/v1/inspection/workspace/:workspaceId/decisions` | `/api/v1/inspection/workspace/{workspace_id}/decisions` |
| GET | `/api/v1/inspection/workspace/:workspaceId/executions` | `/api/v1/inspection/workspace/{workspace_id}/executions` |
| GET | `/api/v1/inspection/workspace/:workspaceId/action-intents` | `/api/v1/inspection/workspace/{workspace_id}/action-intents` |
| GET | `/api/v1/inspection/workspace/:workspaceId/agents` | `/api/v1/inspection/workspace/{workspace_id}/agents` |
| GET | `/api/v1/inspection/workspace/:workspaceId/runs` | `/api/v1/inspection/workspace/{workspace_id}/runs` |

`limit` is optional, integer, `1..100`, default `25`. `offset` is optional,
integer, `0..10000`, default `0`. `sources` accepts no query parameters.
Unknown collections and unmatched inspection paths return `404`; the namespace
does not fall through to the BFF or any broader proxy.

## 3. Security model

1. **Human session required.** `requireAuth` runs first. The principal must be a
   human with a workspace role (`viewer`, `operator`, `admin`, `owner`) and the
   `control.read` scope. Machine/service principals are rejected.
2. **Active workspace required.** The session must carry an active
   `workspace_id`. The path workspace must equal that active workspace.
   `platform` is refused. There is no platform-wide endpoint and no
   cross-workspace query.
3. **No caller-selected tenancy.** Caller-supplied `X-Workspace-ID` that differs
   from the active workspace is rejected. Caller-supplied `workspace_id` query
   or body values are rejected. Caller-supplied `X-User-*` and
   `X-KCPG-Context-*` identity headers are rejected. The gateway never selects a
   workspace from those headers.
4. **Trusted signed context only.** The gateway forwards the session's human
   actor, role, workspace, and request ID through the existing HMAC-signed
   `X-KCPG-Context-*` envelope (`pythonClient`). The backend binds the human
   identity only when the signature verifies. The adapter deliberately omits a
   platform role so the backend treats the request as workspace-scoped.
5. **No command or workload authority.** The adapter uses no workload token,
   DPoP proof, `ActionIntent`, command gateway, command transaction, execution
   lease, or mutation verb. It sends no `X-Director-Workload-*` or
   `X-Command-ID` headers.
6. **Fail-closed activation.** `INSPECTION_ADAPTER_ENABLED` defaults to `false`.
   While disabled, authenticated inspection requests return `503`
   `INSPECTION_NOT_ACTIVATED`.
7. **Fail-closed shared rate limiting.** Inspection reads use the dedicated
   Redis-backed store `kcpg:rl:inspection:read` with the canonical
   `RedisRateLimitStore`. A missing store, unready connection, transport error,
   or invalid counter result returns `503`
   `INSPECTION_RATE_LIMITER_UNAVAILABLE`. There is no process-local fallback.
   The key is `{principal_id}:{workspace_id}` with a 60-request / 60-second
   window by default. Over-limit returns `429` with `Retry-After`.
8. **No caching.** Responses set `Cache-Control: no-store`, `Pragma: no-cache`,
   `Expires: 0`, and `Vary: Authorization, Cookie`. The adapter does not use the
   overview cache or any other cache.
9. **Bounded upstream.** The upstream request has a configurable timeout
   (default 8s) and a hard response-size limit (default 256 KiB) enforced by
   axios. A second post-validation byte check rejects an oversized sanitized
   payload. Timeouts return `504`; oversize returns `502`.
10. **Strict response validation.** The adapter does not pass upstream JSON
    through. It validates the exact schema, stage, collection, workspace,
    pagination, source, coverage, and authority fields; rejects unexpected
    top-level or nested fields; rejects nested item values and sensitive item
    keys; bounds item key counts and string lengths; and rejects private-key
    material. It rebuilds a sanitized payload. Bearer tokens and email addresses
    in projected strings are redacted as defense in depth.
11. **Provenance preserved.** `X-Correlation-ID` and `X-Inspection-Stage` are
    copied from the backend when present and safe. `X-Request-Id` is the
    gateway's correlation ID. `X-KCPG-Inspection-Integration:
    stage1-pending-backend-merge` marks the adapter state.
12. **Errors do not leak upstream internals.** Upstream 401/403, 400, 5xx, and
    transport failures map to fixed gateway error codes and generic messages.
    Upstream response bodies are never returned in error responses.

## 4. Upstream status mapping

| Upstream | Gateway | Code |
|---|---|---|
| `200` valid | `200` | sanitized payload |
| `200` invalid shape | `502` | `INSPECTION_UPSTREAM_SCHEMA_INVALID` |
| `200` over size limit | `502` | `INSPECTION_UPSTREAM_TOO_LARGE` |
| timeout | `504` | `INSPECTION_UPSTREAM_TIMEOUT` |
| `400` | `502` | `INSPECTION_UPSTREAM_REJECTED` |
| `401` / `403` | `502` | `INSPECTION_UPSTREAM_AUTH_FAILED` |
| `404` | `503` | `INSPECTION_BACKEND_UNAVAILABLE` (route may be unmounted while the backend PR is unmerged) |
| `429` | `429` | `INSPECTION_RATE_LIMITED` with `Retry-After` |
| `503` | `503` | `INSPECTION_BACKEND_UNAVAILABLE` |
| other `5xx` / transport | `502` | `INSPECTION_UPSTREAM_ERROR` / `INSPECTION_UPSTREAM_UNAVAILABLE` |

## 5. Configuration

| Variable | Default | Meaning |
|---|---|---|
| `INSPECTION_ADAPTER_ENABLED` | `false` | Deliberate activation gate |
| `INSPECTION_UPSTREAM_TIMEOUT_MS` | `8000` | Upstream timeout |
| `INSPECTION_MAX_RESPONSE_BYTES` | `262144` | Upstream and sanitized response size cap |
| `INSPECTION_RATE_LIMIT_MAX` | `60` | Reads per window per principal/workspace |
| `INSPECTION_RATE_LIMIT_WINDOW_MS` | `60000` | Shared rate-limit window |

No production Render setting, environment value, or deployment is changed by
this feature branch.

## 6. Tests

`npm run test:inspection` runs:

- `tests/security/inspection-gateway-adapter.test.js` — HTTP-level coverage for
  unauthenticated, missing/mismatched/platform/machine principals, workspace and
  identity spoofing, every non-GET verb, unknown collections, pagination bounds,
  no-store headers, provenance, timeout, oversize, malformed/nested/sensitive
  payloads, backend 429/503, activation fail-closed, rate-limiter fail-closed and
  429, and the signed-context/no-workload-credential assertions.
- `tests/contracts/inspection-adapter-contract.test.js` — static route and mount
  checks, BFF exclusion, no process-local limiter, and validator/limiter unit
  tests.

Both files are also included in `npm run test:contracts`, which the repository
CI runs.

## 7. Non-goals

- No platform-wide inspection endpoint, cross-workspace search, or aggregates.
- No overview cache, generic BFF proxy, or passthrough.
- No command, admission, dispatch, agent spawn, publish, or mutation authority.
- No new durable store, audit ledger, telemetry system, or feature flag service.
- No production deployment, Render configuration change, production request, or
  production data mutation in this change.
