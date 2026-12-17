# Python → KCPG Event Bridge Contract (Phase 40)

Production event ingress uses two independent trust layers:

1. `Authorization: Bearer <PYTHON_SERVICE_TOKEN>` authenticates the Python service.
2. `X-KCPG-Event-Signature` authenticates the event payload and prevents tampering.

## Signature

`HMAC-SHA256(PYTHON_EVENT_SIGNING_SECRET, canonical_string)`

`canonical_string` is:

`event_id|issued_at|workspace_id|correlation_id|command_id|canonical_event_type|sha256(canonical_json(event_envelope))`

`canonical_json` recursively sorts object keys and preserves array order before JSON serialization.

## Required command-result fields

A result event that participates in command completion should contain:

- `event_id`
- `issued_at`
- `workspace_id`
- `correlation_id`
- `command_id` — the KCPG transaction id from `X-Command-ID`
- `type` — one of the canonical KCPG event types or a registered Python alias
- `data` and/or `resource`

Resource-bearing result events must include:

- `resource.kind`
- `resource.id`
- `resource.observed_generation`
- `resource.observed_state`
- `resource.health`

## Completion semantics

KCPG completes a transaction only when the event is in the same workspace, has the transaction correlation, matches the command's expected event contract, matches the expected resource when defined, and satisfies the expected resulting state when defined.

An HTTP timeout does not imply failure. If the side effect may have reached Python, KCPG records `uncertain` until valid evidence resolves the transaction.

## Scheduler → Director scheduled-content mission request

The KDO `BrandScheduler` emits one mission-intake request per scheduled slot. KCPG must accept the exact canonical name and fan it out on the workforce stream:

| Field | Value |
|---|---|
| Event type | `director.scheduled_content_mission.requested` |
| Contract constant | `EVENTS.DIRECTOR_SCHEDULED_CONTENT_MISSION_REQUESTED` |
| Socket.IO namespace | `/workforce`, mirrored to `/dashboard` |
| Envelope `source` | `python-core` |

The bridge flattens the `kdo.director.scheduled-content-mission-request.v1`
request into the envelope, so the payload also carries `schema_version`,
`request_id`, `workspace_id`, `brand_id`, `automation_job_id`, `job_id`,
`automation_job_idempotency_key`, `idempotency_key`, `correlation_id`,
`trigger_source`, `scheduled_slot`, `platform`, `objective`,
`expected_outcome`, `governance`, and `request_fingerprint`.

Ingress invariants for this event:

- The Python service credential and the HMAC signature are still required; the
  signature covers the raw event type.
- The event is notification-only. KCPG never admits a mission, runs an agent,
  dispatches a command, or publishes because of it. `governance.external_actions_authorized`
  is `false` in the backend contract, and publishing remains owned by the
  existing Action Kernel.
- Fan-out is scoped to the authenticated workspace room. A replayed `event_id`
  is delivered once within the replay window.
- An unregistered event name is rejected with HTTP 400 `Unknown event type`
  before any fan-out. New Scheduler event names must be declared in
  `src/contracts/events.js` and covered by `tests/routes/internal-events-ingress.test.js`.
