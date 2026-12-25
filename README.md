# Kanyoza Control Plane Gateway (KCPG)

Node.js **authoritative control plane + BFF + realtime edge** for the Kanyoza Python autonomous core.

```
React Control Plane  →  KCPG (this service)  →  Python Autonomous Core
                              ↕
                           Redis events
```

**KCPG owns:** authentication, scopes, workspace authorization, command contracts, durable transactions, idempotency, event verification, desired/observed state, generation fencing, REST BFF, and workspace-isolated realtime fan-out.

**Production invariant:** Redis is required for authoritative multi-instance realtime, command transaction state, replay protection, and rate-limit behavior; the proxy escape hatch is disabled in production. Command transaction records use a configurable sliding retention window (`COMMAND_TRANSACTION_TTL_MS`, default 30 days). This is bounded operational recovery/idempotency retention, not an immutable audit ledger; production Redis persistence, backup, and restore guarantees must be verified separately.  
**Python owns:** Director, Council, Meta, Condition, pipelines, publish, organisms, LLM.

## Quick start

```bash
cp .env.example .env
# edit JWT_SECRET, PYTHON_CORE_BASE_URL, REDIS_URL as needed

npm install
npm run dev
```

- HTTP: `http://localhost:3100`
- Health: `GET /health/live` · `GET /health/ready`
- Socket.IO: path `/socket.io`, namespaces `/dashboard`, `/system`, `/council`

For local UI work without a real JWT issuer:

```env
AUTH_DISABLED=true
```

**Never** enable `AUTH_DISABLED` in production (blocked by config).

## Main routes

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health/live` | Process liveness |
| GET | `/health/ready` | Redis + Python checks |
| GET | `/api/v1/auth/me` | Current principal |
| GET | `/api/v1/control-plane/overview` | Aggregated Command Center DTO |
| GET | `/api/v1/control-plane/autonomy` | Autonomy detail |
| GET | `/api/v1/control-plane/engines` | Engine status |
| GET | `/api/v1/control-plane/organisms` | Species/organism scale |
| GET | `/api/v1/commands` | List allowlisted commands |
| POST | `/api/v1/commands/:id` | Execute allowlisted command |
| GET | `/api/v1/commands/:id/transactions/:transactionId` | Recover a durable command transaction |
| GET | `/api/v1/inspection/workspace/:workspaceId/{sources,decisions,executions,action-intents,agents,runs}` | Read-only workspace inspection adapter (disabled by default; pending backend contract merge) |
| POST | `/api/v1/system-testing/mcp` | Read-only KDO System Testing MCP bridge (disabled by default; see `docs/KDO_SYSTEM_TESTING_MCP_GATEWAY.md`) |
| POST | `/api/v1/director/mcp` | Read-only KDO Director MCP bridge (disabled by default; see `docs/KDO_DIRECTOR_MCP_GATEWAY.md`) |
| POST | `/api/v1/system-testing/mcp-smoke` | Operator-triggered authenticated smoke test of the read-only MCP path (POST-only, never automatic; see `docs/KDO_SYSTEM_TESTING_MCP_SMOKE_TEST.md`) |
| * | `/api/v1/proxy/*` | Disabled escape-hatch; production uses explicit BFF routes |

The KDO System Testing MCP bridge is a POST-only, read-only JSON-RPC transport.
It uses KCPG authentication and workspace middleware, forces the backend role to
`viewer` with scope `kdo.testing.read`, resolves tenant only from trusted
operator configuration, and enforces the same 12-tool read-only allowlist at
both `tools/list` and `tools/call`. It is disabled until the dedicated backend
token, signing secret and actor registry are provisioned. It is not a generic
MCP proxy and exposes no mutation, probe, shell or publishing tool.

The operator smoke test at `POST /api/v1/system-testing/mcp-smoke` reuses the
same guard chain and the same signed forwarding function as the bridge, but
requires the canonical `operator` or `admin` workspace role (viewer-only is
denied; owner also passes). It makes exactly three read-only calls
(`initialize`, `tools/list`, `tools/call kdo_testing_health`), returns only
sanitized results, and never runs automatically. See
`docs/KDO_SYSTEM_TESTING_MCP_SMOKE_TEST.md`.

The KDO Director MCP bridge at `POST /api/v1/director/mcp` is a separate,
read-only JSON-RPC transport for the backend `POST /director/mcp` adapter. It
requires a `viewer` workspace session with `control.read`, derives actor and
workspace from the verified session, resolves the tenant only from an explicit
operator-owned workspace map, and forwards the backend's signed KCPG context
envelope with a dedicated transport token. It exposes exactly five read-only
Director projections (`director_list_missions`, `director_mission_health`,
`director_task_status`, `director_task_evidence`, `director_list_proposals`)
and rejects every other tool and method at the gateway. It is disabled by
default, is not deployed or activated by this change, and provides no ChatGPT
connectivity; see `docs/KDO_DIRECTOR_MCP_GATEWAY.md` for the exact
configuration, trust boundaries, single-instance limits, rollback and the
remaining OAuth gap.

The inspection adapter is a GET-only, workspace-scoped read surface. It is
mounted before the generic BFF, requires a human session and an active
workspace, forwards identity only through the signed KCPG human-context
envelope, and fails closed when disabled or when the shared Redis rate limiter
is unavailable. See `docs/INSPECTION_GATEWAY_STAGE1_ADAPTER.md`. It is not
activated by this change; the backend contract is on an unmerged PR.

## Commands (allowlist)

| Id | Min role |
|----|----------|
| `publish.dry_run` | operator |
| `director.hands` | owner |


## Personal Gmail Triage

KCPG exposes explicit owner-authorized routes for the personal Gmail triage vertical. The manual inbox-empty action requires a human platform super-admin, an authorized workspace, and the `control.write` scope; it forwards an empty request body with gateway-signed actor/workspace context. Gmail pagination and bounded Trash batches remain backend-owned.

| Method | Path | Minimum gateway authority |
|--------|------|---------------------------|
| GET | `/api/v1/email-triage/accounts` | super-admin + `control.read` |
| POST | `/api/v1/email-triage/accounts/:accountId/manual-empty-inbox` | super-admin + `control.write` |

## AI Software Engineering Vertical

KCPG exposes explicit authenticated routes for the KDO Engineering Console; it does not use the generic proxy escape hatch for these operations.

| Method | Path | Minimum gateway authority |
|--------|------|---------------------------|
| GET | `/api/v1/engineering/console/capabilities` | viewer + `control.read` |
| GET | `/api/v1/engineering/console/tasks` | viewer + `control.read` |
| POST | `/api/v1/engineering/console/tasks` | operator + `control.write` |
| GET | `/api/v1/engineering/console/tasks/:taskId` | viewer + `control.read` |
| GET | `/api/v1/engineering/console/tasks/:taskId/events` | viewer + `control.read` |
| POST | `/api/v1/engineering/console/tasks/:taskId/plan` | operator + `control.write` |
| POST | `/api/v1/engineering/console/tasks/:taskId/decision` | operator + `control.write` |
| POST | `/api/v1/engineering/console/tasks/:taskId/build/admit` | operator + `control.write` |

The gateway validates the authenticated workspace before forwarding. It sends a separate HMAC-signed end-user context (`KCPG_CONTEXT_SIGNING_SECRET`) alongside the internal `PYTHON_SERVICE_TOKEN`, allowing the backend to attribute plan reviews to the actual gateway user rather than the shared service identity. Configure the same random secret (at least 32 characters) on KCPG and the Python backend. Never expose either secret to the frontend.

Build admission is separate from plan approval. KCPG forwards only the server-selected workspace and signed actor context; it does not accept caller-supplied Council decisions or execution receipts. The backend requires its own default-off `KDO_ENGINEERING_BUILD_ADMISSION_ENABLED` gate, a fresh Council decision, a high-risk Action Kernel execution and canonical receipt verification. Admission only creates a claimable durable job; it does not start the worker or execute a build.

See `src/contracts/commands.js`.

## Auth

Browser authentication uses `POST /api/v1/auth/session` with a gateway-signed HS256 JWT credential. The gateway validates it and issues an encrypted `HttpOnly` session cookie. Browser API and Socket.IO requests use that cookie; privileged credentials are never stored in browser storage. Bearer JWT remains supported for trusted non-browser integrations.

Claims used:

- `sub` — user id  
- `role` — `owner` | `operator` | `viewer` (also accepts `admin` → owner)  
- `workspace_id` / `workspaceId` — default room scope  

Socket.IO: browser clients authenticate with the gateway session cookie; trusted integrations may pass `auth: { token }` or an Authorization header. Query-string credentials are rejected.

## Events (Redis → Socket)

Python publishes JSON to channel `kanyoza:events` (configurable):

```json
{
  "type": "system.health.changed",
  "event_id": "evt_01J...",
  "issued_at": "2026-08-29T09:00:00.000Z",
  "workspace_id": "platform",
  "data": { "status": "nominal" }
}
```

KCPG validates the event envelope, replay window, event type, command correlation, expected result contract, and resource generation before authoritative completion/fan-out. In production, Python events also require an independent HMAC signature. Event names live in `src/contracts/events.js`.

## Python core integration (aligned)

KCPG talks to the FastAPI autonomous core using the **same auth the core expects**:

```http
Authorization: Bearer <PYTHON_SERVICE_TOKEN>
X-Workspace-ID: <workspace>
X-Request-Id: <id>
```

Set a dedicated `PYTHON_SERVICE_TOKEN` for the private gateway → Python trust boundary. Do not expose this credential to the browser.

### Paths used by the BFF

| KCPG | Python core |
|------|-------------|
| Overview assembly | `GET /api/v1/organism/body` + `/species/scale` + `/council/status` + `/health/*` |
| `publish.dry_run` | `POST /api/v1/e2e/publish` `{ dry_run: true, workspace_id, topic }` |
| `director.hands` | `GET /api/v1/e2e/director-hands` |

Realtime: KCPG consumes the authenticated event bridge, validates workspace/correlation/verification semantics, deduplicates event IDs within a bounded replay window, and fans out only to authorized workspace rooms. Redis is mandatory in production.



## Project layout

```
server.js                 # listen + lifecycle
src/app.js                # Express app
src/config/               # env validation
src/middleware/           # auth, cors, rate limit, errors
src/routes/               # health, BFF, commands, proxy
src/socket/               # Socket.IO namespaces
src/services/             # python client, durable tx/state, event bus, aggregator
src/contracts/            # events + command allowlist
```

## Deploy (Render)

See `render.yaml`. Set env vars from `.env.example`. Bind only this service publicly; keep Python core on a private network or protected by the dedicated service credential.

## Scripts

```bash
npm start
npm run dev
npm test
npm run typecheck
npm run lint
npm run test:contracts
npm run test:contract
```

`typecheck` and `lint` are real JavaScript syntax gates for this CommonJS gateway. CI should run them before tests and deployment. A lockfile must be generated and committed by the release environment with network access; this archive was repaired without fabricating dependency integrity metadata.


## Authority model

A successful HTTP dispatch is **not** command completion. A command remains `verifying` until a valid correlated result event satisfies its contract; transport ambiguity becomes `uncertain` rather than being incorrectly declared failed. Resource observations are fenced by generation, and desired-state generation changes are concurrency-protected.

### Python event signature

Production event ingress requires:

`X-KCPG-Event-Signature = HMAC-SHA256(PYTHON_EVENT_SIGNING_SECRET, event_id|issued_at|workspace_id|correlation_id|command_id|canonical_event_type)`

The Python service credential and event-signing secret are intentionally separate trust layers.

## Phase 40 status

Implementation hardening is complete for distributed transaction evidence, early-event races, event authentication, generation fencing, freshness calculation, workspace fail-closed behavior, and transaction recovery. **Live certification is still required** with the real Python core and Redis across multi-instance, restart, timeout, replay, and concurrency scenarios.
