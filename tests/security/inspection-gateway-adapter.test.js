'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.CORS_ORIGINS = 'http://localhost:5173';
process.env.PYTHON_SERVICE_TOKEN = 'test-internal-service-token';
process.env.KCPG_CONTEXT_SIGNING_SECRET = 'test-context-signing-secret-long-enough';
process.env.INSPECTION_ADAPTER_ENABLED = 'true';
process.env.INSPECTION_UPSTREAM_TIMEOUT_MS = '400';
process.env.INSPECTION_MAX_RESPONSE_BYTES = '4096';
process.env.INSPECTION_RATE_LIMIT_MAX = '60';
process.env.INSPECTION_RATE_LIMIT_WINDOW_MS = '60000';

const COLLECTIONS = ['decisions', 'executions', 'action-intents', 'agents', 'runs'];

function listen(server, port = 0) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
}

function request(port, { method = 'GET', path, headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method,
      path,
      headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...headers },
    }, (res) => {
      let raw = '';
      res.on('data', (chunk) => { raw += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(raw); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, body: json, raw });
      });
    });
    req.once('error', reject);
    if (body) req.end(JSON.stringify(body)); else req.end();
  });
}

function iso() {
  return new Date().toISOString();
}

function baseAuthority() {
  return {
    read_only: true,
    action_authority_granted: false,
    mutation_allowed: false,
    execution_allowed: false,
  };
}

function coverage() {
  return { complete: false, note: 'Stage 1 exposes one bounded durable workspace-scoped table.' };
}

function sourcesPayload(workspaceId) {
  return {
    schema: 'KDO.WorkspaceInspectionSources/v1',
    stage: 'stage1_read_only',
    workspace_id: workspaceId,
    observed_at: iso(),
    correlation_id: 'corr-upstream',
    collections: COLLECTIONS.map((name) => ({
      name,
      table: `table_${name.replace(/-/g, '_')}`,
      description: `Bounded ${name} projection.`,
      migration: 'migrations/000_example.sql',
      path: `/api/v1/inspection/workspace/{workspace_id}/${name}`,
      durable: true,
      tenant_scoped: true,
      read_only: true,
    })),
    coverage: coverage(),
    authority: baseAuthority(),
  };
}

function itemFor(collection, extra = {}) {
  const common = { status: 'observed', created_at: iso(), updated_at: iso(), ...extra };
  switch (collection) {
    case 'decisions': return { decision_id: 'dec-1', approved: true, risk_level: 'low', ...common };
    case 'executions': return { execution_id: 'exe-1', action: 'demo', attempt: 1, provider: 'internal', ...common };
    case 'action-intents': return { intent_id: 'int-1', action_type: 'demo', decision_id: 'dec-1', attempts: 0, ...common };
    case 'agents': return { agent_id: 'agent-1', agent_class: 'worker', version: 1, ...common };
    case 'runs': return { run_id: 'run-1', agent_id: 'agent-1', plan_id: 'plan-1', version: 1, attempt: 1, ...common };
    default: return { id: 'id-1', ...common };
  }
}

function collectionPayload(workspaceId, collection, { limit = 25, offset = 0, items, total = null } = {}) {
  const rows = items || [itemFor(collection)];
  const returned = rows.length;
  let nextOffset = null;
  if (typeof total === 'number') {
    nextOffset = offset + returned < total ? offset + returned : null;
  } else {
    nextOffset = returned === limit ? offset + returned : null;
  }
  return {
    schema: 'KDO.WorkspaceInspection/v1',
    stage: 'stage1_read_only',
    collection,
    workspace_id: workspaceId,
    observed_at: iso(),
    source: {
      kind: 'durable_table',
      table: `table_${collection.replace(/-/g, '_')}`,
      adapter: 'services.intelligence_brain_read_model.SupabaseTableSource',
      tenant_scope: 'workspace_id',
      migration: 'migrations/000_example.sql',
      read_only: true,
    },
    pagination: { limit, offset, returned, total, next_offset: nextOffset },
    items: rows,
    coverage: coverage(),
    authority: baseAuthority(),
    correlation_id: 'corr-upstream',
    request_id: 'corr-upstream',
  };
}

function writeJson(res, payload, status = 200, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
    'x-correlation-id': 'corr-upstream',
    'x-inspection-stage': 'stage1_read_only',
    ...extraHeaders,
  });
  res.end(body);
}

let createApp;
let config;
let inspectionRateLimit;
let gateway;
let upstream;
const upstreamRequests = [];

test.before(async () => {
  upstream = await listen(http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const parts = url.pathname.split('/').filter(Boolean);
    // /api/v1/inspection/workspace/{workspace}/<collection>
    const workspaceId = decodeURIComponent(parts[4] || '');
    const collection = parts[5] || '';
    const limit = Number(url.searchParams.get('limit') ?? 25);
    const offset = Number(url.searchParams.get('offset') ?? 0);
    upstreamRequests.push({ method: req.method, url: req.url, headers: req.headers, workspaceId, collection });

    if (workspaceId === 'ws-timeout') {
      setTimeout(() => {
        try {
          if (!res.writableEnded) writeJson(res, collectionPayload(workspaceId, collection, { limit, offset }));
        } catch { /* client already timed out */ }
      }, 1000);
      return;
    }

    if (workspaceId === 'ws-oversize') {
      writeJson(res, collectionPayload(workspaceId, collection, {
        limit,
        offset,
        items: [itemFor(collection, { note: 'x'.repeat(8192) })],
      }));
      return;
    }

    if (workspaceId === 'ws-upstream-429') {
      writeJson(res, { detail: 'inspection_rate_limited' }, 429, { 'retry-after': '17' });
      return;
    }

    if (workspaceId === 'ws-upstream-503') {
      writeJson(res, { detail: 'inspection_unavailable' }, 503);
      return;
    }

    if (workspaceId === 'ws-malformed') {
      writeJson(res, { schema: 'KDO.WorkspaceInspection/v1' });
      return;
    }

    if (workspaceId === 'ws-extra') {
      const payload = collectionPayload(workspaceId, collection, { limit, offset });
      payload.unexpected = true;
      writeJson(res, payload);
      return;
    }

    if (workspaceId === 'ws-bad-authority') {
      const payload = collectionPayload(workspaceId, collection, { limit, offset });
      payload.authority.mutation_allowed = true;
      writeJson(res, payload);
      return;
    }

    if (workspaceId === 'ws-bad-pagination') {
      const payload = collectionPayload(workspaceId, collection, { limit, offset });
      payload.pagination.returned = 99;
      writeJson(res, payload);
      return;
    }

    if (workspaceId === 'ws-nested') {
      writeJson(res, collectionPayload(workspaceId, collection, {
        limit,
        offset,
        items: [itemFor(collection, { nested: { opaque: 'payload' } })],
      }));
      return;
    }

    if (workspaceId === 'ws-sensitive') {
      writeJson(res, collectionPayload(workspaceId, collection, {
        limit,
        offset,
        items: [itemFor(collection, { secret_token: 'do-not-expose' })],
      }));
      return;
    }

    if (workspaceId === 'ws-email') {
      writeJson(res, collectionPayload(workspaceId, collection, {
        limit,
        offset,
        items: [itemFor(collection, { action_name: 'notify owner@example.test' })],
      }));
      return;
    }

    if (workspaceId === 'ws-private-key') {
      writeJson(res, collectionPayload(workspaceId, collection, {
        limit,
        offset,
        items: [itemFor(collection, { action_name: '-----BEGIN RSA PRIVATE KEY-----' })],
      }));
      return;
    }

    if (workspaceId === 'ws-plain') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('ok');
      return;
    }

    if (workspaceId === 'ws-paginated') {
      writeJson(res, collectionPayload(workspaceId, collection, {
        limit,
        offset,
        items: [itemFor(collection)],
        total: 5,
      }));
      return;
    }

    if (collection === 'sources') {
      writeJson(res, sourcesPayload(workspaceId));
      return;
    }

    writeJson(res, collectionPayload(workspaceId, collection, { limit, offset }));
  }), 0);

  process.env.PYTHON_CORE_BASE_URL = `http://127.0.0.1:${upstream.port}`;
  ({ createApp } = require('../../src/app'));
  config = require('../../src/config');
  inspectionRateLimit = require('../../src/services/inspectionRateLimit');
  gateway = await listen(http.createServer(createApp()));
});

test.after(async () => {
  inspectionRateLimit.__resetStoreForTests();
  if (gateway?.server) await new Promise((resolve) => gateway.server.close(resolve));
  if (upstream?.server) await new Promise((resolve) => upstream.server.close(resolve));
});

test.beforeEach(() => {
  inspectionRateLimit.__setStoreForTests({
    isReady: () => true,
    increment: async () => ({ totalHits: 1, resetTime: new Date(Date.now() + 60_000) }),
  });
});

function token({
  role = 'viewer',
  workspaceId = 'ws-a',
  principalType = 'human',
  sub = 'actor-1',
  omitWorkspace = false,
} = {}) {
  const payload = {
    sub,
    email: 'actor@example.test',
    role,
    principal_type: principalType,
  };
  if (!omitWorkspace) payload.workspace_id = workspaceId;
  return jwt.sign(payload, config.auth.jwtSecret, { algorithm: 'HS256', audience: config.auth.audience });
}

function get(path, { auth = true, tokenOptions, headers = {} } = {}) {
  return request(gateway.port, {
    method: 'GET',
    path,
    headers: {
      ...(auth ? { authorization: `Bearer ${token(tokenOptions)}` } : {}),
      ...headers,
    },
  });
}

function lastUpstream() {
  return upstreamRequests.at(-1);
}

test('unauthenticated inspection request is rejected', async () => {
  const before = upstreamRequests.length;
  const res = await get('/api/v1/inspection/workspace/ws-a/sources', { auth: false });
  assert.equal(res.status, 401);
  assert.equal(res.body.error.code, 'UNAUTHORIZED');
  assert.equal(upstreamRequests.length, before);
});

test('missing active workspace is rejected', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-a/sources', { tokenOptions: { omitWorkspace: true } });
  assert.equal(res.status, 403);
  assert.equal(res.body.error.code, 'FORBIDDEN');
});

test('workspace path that differs from the active session is rejected', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-b/sources', { tokenOptions: { workspaceId: 'ws-a' } });
  assert.equal(res.status, 403);
  assert.equal(res.body.error.code, 'FORBIDDEN');
});

test('platform scope is not exposed', async () => {
  const res = await get('/api/v1/inspection/workspace/platform/sources', { tokenOptions: { workspaceId: 'platform' } });
  assert.equal(res.status, 403);
  assert.equal(res.body.error.code, 'FORBIDDEN');
});

test('machine principals cannot use the human inspection surface', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-a/sources', { tokenOptions: { principalType: 'machine' } });
  assert.equal(res.status, 403);
  assert.equal(res.body.error.code, 'FORBIDDEN');
});

test('caller-supplied workspace and identity headers are rejected', async () => {
  const before = upstreamRequests.length;
  const spoofedWorkspace = await get('/api/v1/inspection/workspace/ws-a/sources', {
    headers: { 'x-workspace-id': 'ws-b' },
  });
  assert.equal(spoofedWorkspace.status, 403);

  const spoofedActor = await get('/api/v1/inspection/workspace/ws-a/sources', {
    headers: { 'x-kcpg-context-actor-id': 'attacker' },
  });
  assert.equal(spoofedActor.status, 403);

  const spoofedUser = await get('/api/v1/inspection/workspace/ws-a/sources', {
    headers: { 'x-user-id': 'attacker' },
  });
  assert.equal(spoofedUser.status, 403);

  const spoofedCommand = await get('/api/v1/inspection/workspace/ws-a/sources', {
    headers: { 'x-command-id': 'cmd-attacker' },
  });
  assert.equal(spoofedCommand.status, 403);

  const spoofedWorkload = await get('/api/v1/inspection/workspace/ws-a/sources', {
    headers: { 'x-director-workload-token': 'workload-attacker' },
  });
  assert.equal(spoofedWorkload.status, 403);

  const spoofedRole = await get('/api/v1/inspection/workspace/ws-a/sources', {
    headers: { 'x-kcpg-context-actor-role': 'owner' },
  });
  assert.equal(spoofedRole.status, 403);

  const spoofedQuery = await get('/api/v1/inspection/workspace/ws-a/sources?workspace_id=ws-b');
  assert.equal(spoofedQuery.status, 403);

  assert.equal(upstreamRequests.length, before);
});

test('all non-GET verbs are denied', async () => {
  const before = upstreamRequests.length;
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']) {
    const res = await request(gateway.port, {
      method,
      path: '/api/v1/inspection/workspace/ws-a/sources',
      headers: { authorization: `Bearer ${token()}` },
    });
    assert.equal(res.status, 405, `${method} must be denied`);
    assert.match(String(res.headers.allow || ''), /GET/);
    if (method !== 'HEAD') {
      assert.equal(res.body.error.code, 'INSPECTION_METHOD_NOT_ALLOWED');
    }
  }
  assert.equal(upstreamRequests.length, before);
});

test('unknown collection is rejected', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-a/unknown');
  assert.equal(res.status, 404);
});

test('pagination and query bounds are enforced', async () => {
  for (const suffix of [
    '?limit=0',
    '?limit=101',
    '?limit=abc',
    '?limit=1.5',
    '?limit=1&limit=2',
    '?offset=-1',
    '?offset=10001',
    '?unexpected=1',
  ]) {
    const res = await get(`/api/v1/inspection/workspace/ws-a/decisions${suffix}`);
    assert.equal(res.status, 400, `${suffix} must be rejected`);
    assert.equal(res.body.error.code, 'BAD_REQUEST');
  }

  const sourcesQuery = await get('/api/v1/inspection/workspace/ws-a/sources?limit=1');
  assert.equal(sourcesQuery.status, 400);

  const max = await get('/api/v1/inspection/workspace/ws-a/decisions?limit=100&offset=10000');
  assert.equal(max.status, 200);
});

test('sources returns a sanitized bounded descriptor set and preserves provenance', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-a/sources');
  assert.equal(res.status, 200);
  assert.equal(res.body.schema, 'KDO.WorkspaceInspectionSources/v1');
  assert.equal(res.body.workspace_id, 'ws-a');
  assert.equal(res.body.collections.length, COLLECTIONS.length);
  assert.deepEqual(res.body.collections.map((c) => c.name), COLLECTIONS);
  assert.equal(res.body.authority.execution_allowed, false);
  assert.equal(res.headers['x-correlation-id'], 'corr-upstream');
  assert.equal(res.headers['x-inspection-stage'], 'stage1_read_only');
});

test('collection response is sanitized, bounded and marked no-store', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-a/decisions?limit=25&offset=0');
  assert.equal(res.status, 200);
  assert.equal(res.body.schema, 'KDO.WorkspaceInspection/v1');
  assert.equal(res.body.collection, 'decisions');
  assert.equal(res.body.workspace_id, 'ws-a');
  assert.equal(res.body.items[0].decision_id, 'dec-1');
  assert.equal(res.body.authority.action_authority_granted, false);
  assert.equal(res.body.coverage.complete, false);
  assert.equal(res.headers['cache-control'], 'no-store');
  assert.equal(res.headers.pragma, 'no-cache');
  assert.match(String(res.headers.vary || ''), /Authorization/i);
  assert.match(String(res.headers.vary || ''), /Cookie/i);
  assert.equal(res.headers['x-kcpg-inspection-integration'], 'stage1-pending-backend-merge');
});

test('pagination next_offset is preserved when the backend supplies a total', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-paginated/runs?limit=1&offset=0', {
    tokenOptions: { workspaceId: 'ws-paginated' },
  });
  assert.equal(res.status, 200);
  assert.equal(res.body.pagination.returned, 1);
  assert.equal(res.body.pagination.total, 5);
  assert.equal(res.body.pagination.next_offset, 1);
});

test('gateway redacts obvious email addresses in projected strings', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-email/decisions', {
    tokenOptions: { workspaceId: 'ws-email' },
  });
  assert.equal(res.status, 200);
  assert.match(res.body.items[0].action_name, /\[redacted:email\]/);
  assert.doesNotMatch(res.body.items[0].action_name, /owner@example\.test/);
});

test('private key material is rejected rather than exposed', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-private-key/decisions', {
    tokenOptions: { workspaceId: 'ws-private-key' },
  });
  assert.equal(res.status, 502);
  assert.equal(res.body.error.code, 'INSPECTION_UPSTREAM_SCHEMA_INVALID');
});

test('unexpected, nested, sensitive and malformed upstream shapes are rejected', async () => {
  const cases = [
    ['ws-malformed', 'decisions', 'INSPECTION_UPSTREAM_SCHEMA_INVALID'],
    ['ws-extra', 'decisions', 'INSPECTION_UPSTREAM_SCHEMA_INVALID'],
    ['ws-bad-authority', 'decisions', 'INSPECTION_UPSTREAM_SCHEMA_INVALID'],
    ['ws-bad-pagination', 'decisions', 'INSPECTION_UPSTREAM_SCHEMA_INVALID'],
    ['ws-nested', 'decisions', 'INSPECTION_UPSTREAM_SCHEMA_INVALID'],
    ['ws-sensitive', 'decisions', 'INSPECTION_UPSTREAM_SCHEMA_INVALID'],
    ['ws-plain', 'decisions', 'INSPECTION_UPSTREAM_SCHEMA_INVALID'],
  ];
  for (const [workspaceId, collection, code] of cases) {
    const res = await get(`/api/v1/inspection/workspace/${workspaceId}/${collection}`, {
      tokenOptions: { workspaceId },
    });
    assert.equal(res.status, 502, `${workspaceId} must be rejected`);
    assert.equal(res.body.error.code, code);
    assert.equal(res.body.error.details, undefined);
  }
});

test('upstream timeout is reported without upstream internals', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-timeout/decisions', {
    tokenOptions: { workspaceId: 'ws-timeout' },
  });
  assert.equal(res.status, 504);
  assert.equal(res.body.error.code, 'INSPECTION_UPSTREAM_TIMEOUT');
  assert.equal(res.body.error.details, undefined);
});

test('oversized upstream response is rejected before exposure', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-oversize/decisions', {
    tokenOptions: { workspaceId: 'ws-oversize' },
  });
  assert.equal(res.status, 502);
  assert.equal(res.body.error.code, 'INSPECTION_UPSTREAM_TOO_LARGE');
});

test('backend 429 is surfaced as a bounded rate limit', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-upstream-429/decisions', {
    tokenOptions: { workspaceId: 'ws-upstream-429' },
  });
  assert.equal(res.status, 429);
  assert.equal(res.body.error.code, 'INSPECTION_RATE_LIMITED');
  assert.equal(res.headers['retry-after'], '17');
});

test('backend 503 is surfaced as backend unavailable', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-upstream-503/decisions', {
    tokenOptions: { workspaceId: 'ws-upstream-503' },
  });
  assert.equal(res.status, 503);
  assert.equal(res.body.error.code, 'INSPECTION_BACKEND_UNAVAILABLE');
  assert.equal(res.body.error.details, undefined);
});

test('adapter activation is fail-closed until explicitly enabled', async () => {
  const original = config.inspection.enabled;
  config.inspection.enabled = false;
  try {
    const res = await get('/api/v1/inspection/workspace/ws-a/sources');
    assert.equal(res.status, 503);
    assert.equal(res.body.error.code, 'INSPECTION_NOT_ACTIVATED');
  } finally {
    config.inspection.enabled = original;
  }
});

test('rate limiter is fail-closed when the shared store is not ready', async () => {
  inspectionRateLimit.__setStoreForTests({
    isReady: () => false,
    increment: async () => { throw new Error('must not be called'); },
  });
  const before = upstreamRequests.length;
  const res = await get('/api/v1/inspection/workspace/ws-a/sources');
  assert.equal(res.status, 503);
  assert.equal(res.body.error.code, 'INSPECTION_RATE_LIMITER_UNAVAILABLE');
  assert.equal(upstreamRequests.length, before);
});

test('rate limiter is fail-closed when the shared store errors', async () => {
  inspectionRateLimit.__setStoreForTests({
    isReady: () => true,
    increment: async () => { throw new Error('redis transport failure'); },
  });
  const res = await get('/api/v1/inspection/workspace/ws-a/sources');
  assert.equal(res.status, 503);
  assert.equal(res.body.error.code, 'INSPECTION_RATE_LIMITER_UNAVAILABLE');
});

test('rate limiter rejects over-limit reads with Retry-After', async () => {
  inspectionRateLimit.__setStoreForTests({
    isReady: () => true,
    increment: async () => ({ totalHits: 61, resetTime: new Date(Date.now() + 30_000) }),
  });
  const before = upstreamRequests.length;
  const res = await get('/api/v1/inspection/workspace/ws-a/sources');
  assert.equal(res.status, 429);
  assert.equal(res.body.error.code, 'INSPECTION_RATE_LIMITED');
  assert.ok(Number(res.headers['retry-after']) >= 1);
  assert.equal(upstreamRequests.length, before);
});

test('trusted signed context is used and no workload or command credentials are sent', async () => {
  const res = await get('/api/v1/inspection/workspace/ws-a/decisions');
  assert.equal(res.status, 200);
  const forwarded = lastUpstream();
  const headers = forwarded.headers;

  assert.equal(headers['x-kcpg-context-workspace-id'], 'ws-a');
  assert.equal(headers['x-kcpg-context-actor-id'], 'actor-1');
  assert.equal(headers['x-kcpg-context-actor-role'], 'viewer');
  assert.equal(headers['x-workspace-id'], 'ws-a');
  assert.ok(headers['x-kcpg-context-signature']);

  const canonical = [
    headers['x-kcpg-context-timestamp'],
    headers['x-kcpg-context-request-id'],
    'ws-a',
    'actor-1',
    'viewer',
    '',
  ].join('|');
  const expected = crypto
    .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
    .update(canonical)
    .digest('hex');
  assert.equal(headers['x-kcpg-context-signature'], expected);

  assert.equal(headers['x-director-workload-token'], undefined);
  assert.equal(headers['x-director-workload-proof'], undefined);
  assert.equal(headers['x-command-id'], undefined);
  assert.equal(headers['authorization'], undefined);
  assert.equal(headers['x-user-id'], undefined);
  assert.equal(headers['x-user-role'], undefined);
  assert.ok(headers['x-api-key']);
});
