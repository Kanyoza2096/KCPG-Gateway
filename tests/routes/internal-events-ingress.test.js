'use strict';

/*
 * End-to-end ingress tests for the Scheduler -> Director scheduled-content
 * mission request event.
 *
 * These exercise the real HTTP ingress route, the real event contract, the
 * real command-transaction store, and the real Socket.IO fan-out. They exist
 * because the allowlist regression that produced "Unknown event type" in
 * production was only covered by a contract unit test that CI did not run.
 */

process.env.NODE_ENV = 'test';
process.env.LOG_LEVEL = 'error';
process.env.PYTHON_SERVICE_TOKEN = 'test-python-service-token-0123456789';
process.env.JWT_SECRET = 'test-jwt-secret-0123456789abcdef';
process.env.KCPG_EVENT_SIGNING_SECRET = 'test-event-signing-secret-0123456789';
process.env.REQUIRE_EVENT_SIGNATURE = 'true';
process.env.REDIS_REQUIRED = 'false';
process.env.PROXY_ENABLED = 'false';
process.env.RATE_LIMIT_MAX = '1000';
process.env.CORS_ORIGINS = 'http://localhost:5173';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const jwt = require('jsonwebtoken');
const { io: createClient } = require('socket.io-client');

const { createApp } = require('../../src/app');
const { createSocketServer } = require('../../src/socket');
const config = require('../../src/config');
const { EVENTS, NAMESPACES } = require('../../src/contracts/events');
const commandTransactions = require('../../src/services/commandTransaction');

const WORKSPACE = 'ws-ingress-test';
const OTHER_WORKSPACE = 'ws-ingress-other';
const SERVICE_TOKEN = config.python.serviceToken;
const MISSION_TYPE = 'director.scheduled_content_mission.requested';

function workspaceToken(workspaceId) {
  return jwt.sign(
    {
      sub: `user-${workspaceId}`,
      role: 'operator',
      workspace_id: workspaceId,
      workspace_ids: [workspaceId],
    },
    config.auth.jwtSecret,
    { algorithm: 'HS256', audience: config.auth.audience },
  );
}

function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === 'object') {
    return Object.keys(value).sort().reduce((acc, key) => {
      acc[key] = canonicalize(value[key]);
      return acc;
    }, {});
  }
  return value;
}

function payloadDigest(body) {
  return crypto
    .createHash('sha256')
    .update(JSON.stringify(canonicalize(body)))
    .digest('hex');
}

function signEvent(body) {
  const canonical = [
    body.event_id || '',
    body.issued_at || '',
    body.workspace_id || '',
    body.correlation_id || '',
    body.command_id || '',
    body.type || '',
    payloadDigest(body),
  ].join('|');
  return crypto
    .createHmac('sha256', config.events.signingSecret)
    .update(canonical)
    .digest('hex');
}

function missionRequest(overrides = {}) {
  return {
    schema_version: 'kdo.director.scheduled-content-mission-request.v1',
    request_id: crypto.randomUUID(),
    workspace_id: WORKSPACE,
    brand_id: 'brand-1',
    automation_job_id: 'automation-job-1',
    job_id: 'job-1',
    automation_job_idempotency_key: 'slot-key-1',
    idempotency_key: 'scheduled-content:slot-key-1',
    correlation_id: crypto.randomUUID(),
    trigger_source: 'scheduled',
    scheduled_slot: { date: '2026-12-17', hour: 9, timezone: 'Africa/Johannesburg' },
    platform: 'facebook',
    objective: 'Fulfil the brand scheduled content slot',
    expected_outcome: 'A reviewed content draft with supporting evidence',
    governance: {
      advisory_only: true,
      mission_admission_required: true,
      external_actions_authorized: false,
      publishing_must_use_existing_action_kernel: true,
    },
    request_fingerprint: 'a'.repeat(64),
    event_id: `evt_${crypto.randomUUID()}`,
    issued_at: new Date().toISOString(),
    type: MISSION_TYPE,
    source: 'python-core',
    ...overrides,
  };
}

async function startGateway() {
  const server = http.createServer(createApp());
  const io = createSocketServer(server);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { server, io, port: server.address().port };
}

function connectSocket(port, namespace, workspaceId) {
  return createClient(`http://127.0.0.1:${port}${namespace}`, {
    auth: { token: workspaceToken(workspaceId) },
    transports: ['websocket'],
    forceNew: true,
    reconnection: false,
  });
}

function waitForConnect(socket) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('socket connect timeout')), 4000);
    socket.once('connect', () => { clearTimeout(timer); resolve(); });
    socket.once('connect_error', (err) => { clearTimeout(timer); reject(err); });
  });
}

function collectEvents(socket) {
  const events = [];
  socket.onAny((type, envelope) => events.push({ type, envelope }));
  return events;
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function postEvent(port, body, options = {}) {
  const headers = { 'content-type': 'application/json' };
  if (options.auth !== false) headers.authorization = `Bearer ${options.token || SERVICE_TOKEN}`;
  if (options.signature !== false) headers['x-kcpg-event-signature'] = options.signature || signEvent(body);

  const response = await fetch(`http://127.0.0.1:${port}/api/v1/internal/events`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
  });
  return { status: response.status, body: await response.json() };
}

test('ingress accepts the Scheduler -> Director mission request and routes it to workforce and dashboard', async () => {
  const { server, io, port } = await startGateway();
  const workforce = connectSocket(port, NAMESPACES.WORKFORCE, WORKSPACE);
  const dashboard = connectSocket(port, NAMESPACES.DASHBOARD, WORKSPACE);
  const workforceEvents = collectEvents(workforce);
  const dashboardEvents = collectEvents(dashboard);

  try {
    await Promise.all([waitForConnect(workforce), waitForConnect(dashboard)]);

    const body = missionRequest();
    const response = await postEvent(port, body);

    assert.equal(response.status, 202);
    assert.equal(response.body.ok, true);
    assert.equal(response.body.accepted, true);
    assert.equal(response.body.type, EVENTS.DIRECTOR_SCHEDULED_CONTENT_MISSION_REQUESTED);
    assert.equal(response.body.workspace_id, WORKSPACE);
    assert.equal(response.body.correlation_id, body.correlation_id);
    assert.equal(response.body.verification_satisfied, false);

    await delay(150);
    for (const events of [workforceEvents, dashboardEvents]) {
      assert.equal(events.length, 1, 'exactly one event is fanned out');
      assert.equal(events[0].type, EVENTS.DIRECTOR_SCHEDULED_CONTENT_MISSION_REQUESTED);
      assert.equal(events[0].envelope.workspace_id, WORKSPACE);
      assert.equal(events[0].envelope.data.event_id, body.event_id);
    }

    // Ingress is notification-only: no publish, command, or decision event may
    // be produced merely by accepting a mission request.
    const forbidden = workforceEvents.filter(({ type }) => (
      type.startsWith('publish.') || type.startsWith('command.') || type.startsWith('director.decision')
    ));
    assert.deepEqual(forbidden, []);
  } finally {
    workforce.close();
    dashboard.close();
    io.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('ingress fans out only to the authenticated workspace room', async () => {
  const { server, io, port } = await startGateway();
  const other = connectSocket(port, NAMESPACES.WORKFORCE, OTHER_WORKSPACE);
  const otherEvents = collectEvents(other);

  try {
    await waitForConnect(other);
    const response = await postEvent(port, missionRequest());
    assert.equal(response.status, 202);

    await delay(200);
    assert.deepEqual(otherEvents, []);
  } finally {
    other.close();
    io.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('ingress still rejects unknown event types', async () => {
  const { server, io, port } = await startGateway();
  const workforce = connectSocket(port, NAMESPACES.WORKFORCE, WORKSPACE);
  const events = collectEvents(workforce);

  try {
    await waitForConnect(workforce);
    const body = missionRequest({ type: 'director.scheduled_content_mission.published' });
    const response = await postEvent(port, body);

    assert.equal(response.status, 400);
    assert.equal(response.body.error.code, 'BAD_REQUEST');
    assert.match(response.body.error.message, /Unknown event type/);

    await delay(150);
    assert.deepEqual(events, []);
  } finally {
    workforce.close();
    io.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('ingress rejects malformed envelopes and stale timestamps', async () => {
  const { server, io, port } = await startGateway();
  try {
    const missingWorkspace = missionRequest({ workspace_id: undefined });
    delete missingWorkspace.workspace_id;
    const missing = await postEvent(port, missingWorkspace);
    assert.equal(missing.status, 400);
    assert.match(missing.body.error.message, /workspace_id, correlation_id, event type and issued_at\/ts are required/);

    const invalidDate = missionRequest({ issued_at: 'not-a-date' });
    const invalid = await postEvent(port, invalidDate);
    assert.equal(invalid.status, 400);
    assert.match(invalid.body.error.message, /Invalid event envelope/);

    const stale = missionRequest({ issued_at: new Date(Date.now() - config.events.maxSkewMs - 60_000).toISOString() });
    const staleResponse = await postEvent(port, stale);
    assert.equal(staleResponse.status, 400);
    assert.match(staleResponse.body.error.message, /Event timestamp outside accepted replay window/);
  } finally {
    io.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('ingress requires the Python service credential and a valid signature', async () => {
  const { server, io, port } = await startGateway();
  try {
    const body = missionRequest();

    const noAuth = await postEvent(port, body, { auth: false });
    assert.equal(noAuth.status, 401);
    assert.match(noAuth.body.error.message, /Python service authentication required/);

    const wrongAuth = await postEvent(port, body, { token: 'not-the-service-token' });
    assert.equal(wrongAuth.status, 401);

    const noSignature = await postEvent(port, body, { signature: false });
    assert.equal(noSignature.status, 401);
    assert.match(noSignature.body.error.message, /Invalid event signature/);

    const badSignature = await postEvent(port, body, { signature: 'deadbeef' });
    assert.equal(badSignature.status, 401);

    const valid = await postEvent(port, body);
    assert.equal(valid.status, 202);
  } finally {
    io.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('ingress keeps command-transaction tenant, correlation, and event contracts enforced', async () => {
  const { server, io, port } = await startGateway();
  try {
    const requestId = `req-${crypto.randomUUID()}`;
    const { transaction } = await commandTransactions.create({
      commandId: 'director.mission.stage',
      actorId: 'user-1',
      workspaceId: WORKSPACE,
      intent: 'scheduled mission ingress contract test',
      risk: 'low',
      requestId,
      idempotencyKey: `idem-${crypto.randomUUID()}`,
      expectedEventTypes: ['workflow.completed'],
    });

    const unexpectedType = await postEvent(port, missionRequest({
      command_id: transaction.transactionId,
      correlation_id: requestId,
    }));
    assert.equal(unexpectedType.status, 400);
    assert.match(unexpectedType.body.error.message, /Unexpected event type for command transaction/);

    const correlationMismatch = await postEvent(port, missionRequest({
      command_id: transaction.transactionId,
      correlation_id: `other-${crypto.randomUUID()}`,
    }));
    assert.equal(correlationMismatch.status, 400);
    assert.match(correlationMismatch.body.error.message, /Command correlation mismatch/);

    const crossWorkspace = await postEvent(port, missionRequest({
      workspace_id: OTHER_WORKSPACE,
      command_id: transaction.transactionId,
      correlation_id: requestId,
    }));
    assert.equal(crossWorkspace.status, 400);
    assert.match(crossWorkspace.body.error.message, /Unknown command transaction for workspace/);
  } finally {
    io.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('replayed mission requests remain idempotent at the fan-out boundary', async () => {
  const { server, io, port } = await startGateway();
  const workforce = connectSocket(port, NAMESPACES.WORKFORCE, WORKSPACE);
  const events = collectEvents(workforce);

  try {
    await waitForConnect(workforce);
    const body = missionRequest();

    const first = await postEvent(port, body);
    const replay = await postEvent(port, body);

    assert.equal(first.status, 202);
    assert.equal(replay.status, 202);
    assert.equal(replay.body.event_id, first.body.event_id);

    await delay(200);
    assert.equal(events.length, 1, 'a replayed event_id is delivered once');
    assert.equal(events[0].envelope.data.event_id, body.event_id);
  } finally {
    workforce.close();
    io.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

