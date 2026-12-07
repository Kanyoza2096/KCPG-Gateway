'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.CORS_ORIGINS = 'http://localhost:5173';
process.env.PYTHON_CORE_BASE_URL = 'http://127.0.0.1:10071';
process.env.PYTHON_SERVICE_TOKEN = 'test-internal-service-token';
process.env.KCPG_CONTEXT_SIGNING_SECRET = 'test-context-signing-secret-long-enough';

const { createApp } = require('../../src/app');
const config = require('../../src/config');

function listen(app, port = 0) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(app);
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
}

function request(port, { method = 'GET', path, headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port, method, path,
      headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...headers },
    }, (res) => {
      let raw = '';
      res.on('data', (chunk) => { raw += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(raw); } catch {}
        resolve({ status: res.statusCode, body: json, raw });
      });
    });
    req.once('error', reject);
    if (body) req.end(JSON.stringify(body)); else req.end();
  });
}

function token(role = 'operator', workspaceId = 'workspace-1', extra = {}) {
  return jwt.sign({ sub: 'actor-123', email: 'actor@example.test', role, workspace_id: workspaceId, ...extra }, config.auth.jwtSecret,
    { algorithm: 'HS256', audience: config.auth.audience });
}

let upstream;
let gateway;
let upstreamRequests = [];
test.before(async () => {
  upstream = await listen((req, res) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk.toString(); });
    req.on('end', () => {
      upstreamRequests.push({ method: req.method, url: req.url, headers: req.headers, body: raw ? JSON.parse(raw) : undefined });
      const repositoryBinding = req.url.startsWith('/api/v1/engineering/console/tasks/') && req.url.endsWith('/repository');
      const response = req.url.endsWith('/build/admit')
        ? {
          status: 'admitted', task_id: 'task-1', workspace_id: 'workspace-1',
          job_id: 'kdojob-1', admission_receipt_verified: true, execution_started: false,
        }
        : repositoryBinding
          ? { task_id: 'task-1', status: 'repository_bound', revision: 2 }
          : req.url.startsWith('/api/v1/engineering/console/tasks')
            ? { task_id: 'task-1', status: 'proposed', revision: 1 }
            : { provider_configured: true, database_connected: true, dynamic_agent_planning: false };
      res.writeHead(
        (req.method === 'POST' && (req.url.endsWith('/tasks') || req.url.endsWith('/build/admit'))) ? 202 : 200,
        { 'content-type': 'application/json' },
      );
      res.end(JSON.stringify(response));
    });
  }, 10071);
  gateway = await listen(createApp());
});

test.after(async () => {
  if (gateway?.server) await new Promise((resolve) => gateway.server.close(resolve));
  if (upstream?.server) await new Promise((resolve) => upstream.server.close(resolve));
});

test('engineering capabilities are explicitly forwarded with signed actor and workspace context', async () => {
  const response = await request(gateway.port, {
    path: '/api/v1/engineering/console/capabilities',
    headers: { authorization: `Bearer ${token()}` },
  });
  assert.equal(response.status, 200);
  assert.equal(response.body.provider_configured, true);
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.url, '/api/v1/engineering/console/capabilities?workspace_id=workspace-1');
  assert.equal(forwarded.headers['x-kcpg-context-actor-id'], 'actor-123');
  assert.equal(forwarded.headers['x-kcpg-context-workspace-id'], 'workspace-1');
  assert.match(forwarded.headers['x-kcpg-context-signature'], /^[a-f0-9]{64}$/);
  assert.equal(forwarded.headers['x-api-key'], 'test-internal-service-token');
});

test('task intake forwards server-selected workspace and rejects browser workspace spoofing', async () => {
  const before = upstreamRequests.length;
  const denied = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks',
    headers: { authorization: `Bearer ${token()}` },
    body: { objective: 'Create a safe feature', workspace_id: 'another-workspace' },
  });
  assert.equal(denied.status, 403);
  assert.equal(upstreamRequests.length, before);

  const accepted = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks',
    headers: { authorization: `Bearer ${token()}` },
    body: { objective: 'Create a safe feature', acceptance_criteria: ['Tests pass'], idempotency_key: 'task-request-1' },
  });
  assert.equal(accepted.status, 202);
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.body.workspace_id, 'workspace-1');
  assert.equal(forwarded.body.objective, 'Create a safe feature');
  assert.equal(forwarded.headers['x-kcpg-context-actor-id'], 'actor-123');
});

test('repository binding is operator-gated, revision-bound, and workspace-scoped', async () => {
  const before = upstreamRequests.length;
  const denied = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/repository',
    headers: { authorization: `Bearer ${token('viewer')}` },
    body: { repository_full_name: 'owner/repo', base_ref: 'main', expected_revision: 1 },
  });
  assert.equal(denied.status, 403);
  assert.equal(upstreamRequests.length, before);

  const invalid = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/repository',
    headers: { authorization: `Bearer ${token()}` },
    body: { repository_full_name: 'owner/repo', base_ref: 'main', expected_revision: 0 },
  });
  assert.equal(invalid.status, 400);
  assert.equal(upstreamRequests.length, before);

  const accepted = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/repository',
    headers: { authorization: `Bearer ${token()}` },
    body: {
      repository_full_name: 'Kanyoza2096/react-native_calculator',
      base_ref: 'main',
      expected_revision: 3,
      workspace_id: 'attacker-workspace',
      base_sha: 'forged-sha',
      tenant_id: 'attacker-tenant',
    },
  });
  assert.equal(accepted.status, 200);
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.method, 'POST');
  assert.equal(forwarded.url, '/api/v1/engineering/console/tasks/task-1/repository');
  assert.deepEqual(forwarded.body, {
    repository_full_name: 'Kanyoza2096/react-native_calculator',
    base_ref: 'main',
    expected_revision: 3,
    workspace_id: 'workspace-1',
  });
  assert.equal(forwarded.headers['x-kcpg-context-actor-id'], 'actor-123');
  assert.equal(forwarded.headers['x-kcpg-context-workspace-id'], 'workspace-1');
  assert.match(forwarded.headers['x-kcpg-context-signature'], /^[a-f0-9]{64}$/);
});

test('repository binding rejects malformed repository refs and unsafe revision values', async () => {
  const before = upstreamRequests.length;
  for (const body of [
    { repository_full_name: 'https://github.com/owner/repo', expected_revision: 1 },
    { repository_full_name: 'owner/repo', base_ref: 'bad ref', expected_revision: 1 },
    { repository_full_name: 'owner/repo', base_ref: 'main', expected_revision: 1.5 },
  ]) {
    const response = await request(gateway.port, {
      method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/repository',
      headers: { authorization: `Bearer ${token()}` },
      body,
    });
    assert.equal(response.status, 400);
  }
  assert.equal(upstreamRequests.length, before);
});

test('viewer cannot mutate engineering tasks', async () => {
  const before = upstreamRequests.length;
  const response = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks',
    headers: { authorization: `Bearer ${token('viewer')}` },
    body: { objective: 'Should be denied' },
  });
  assert.equal(response.status, 403);
  assert.equal(upstreamRequests.length, before);
});

test('plan review decisions require a positive expected revision', async () => {
  const response = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/decision',
    headers: { authorization: `Bearer ${token()}` },
    body: { decision: 'approve', expected_revision: 0 },
  });
  assert.equal(response.status, 400);
});


test('AI plan generation is operator-gated and forwards only the server-selected workspace', async () => {
  const before = upstreamRequests.length;
  const denied = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/plan/generate',
    headers: { authorization: `Bearer ${token('viewer')}` },
  });
  assert.equal(denied.status, 403);
  assert.equal(upstreamRequests.length, before);

  const accepted = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/plan/generate',
    headers: { authorization: `Bearer ${token()}` },
  });
  assert.equal(accepted.status, 200);
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.url, '/api/v1/engineering/console/tasks/task-1/plan/generate');
  assert.equal(forwarded.body.workspace_id, 'workspace-1');
  assert.equal(forwarded.headers['x-kcpg-context-actor-id'], 'actor-123');
});


test('governed build admission requires operator control.write and forwards only server-selected workspace', async () => {
  const before = upstreamRequests.length;
  const denied = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/build/admit',
    headers: { authorization: `Bearer ${token('viewer')}` },
    body: { workspace_id: 'attacker-workspace', decision_id: 'forged-decision', receipt: { verified: true } },
  });
  assert.equal(denied.status, 403);
  assert.equal(upstreamRequests.length, before);

  const spoofed = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/build/admit',
    headers: { authorization: `Bearer ${token()}` },
    body: { workspace_id: 'attacker-workspace' },
  });
  assert.equal(spoofed.status, 403);
  assert.equal(upstreamRequests.length, before);

  const accepted = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/build/admit',
    headers: { authorization: `Bearer ${token()}` },
    body: {
      actor_id: 'attacker',
      decision_id: 'forged-decision',
      intent_id: 'forged-intent',
      execution_id: 'forged-execution',
      receipt: { verified: true },
    },
  });
  assert.equal(accepted.status, 202);
  assert.equal(accepted.body.admission_receipt_verified, true);
  assert.equal(accepted.body.execution_started, false);
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.url, '/api/v1/engineering/console/tasks/task-1/build/admit');
  assert.deepEqual(forwarded.body, { workspace_id: 'workspace-1' });
  assert.equal(forwarded.headers['x-kcpg-context-actor-id'], 'actor-123');
  assert.equal(forwarded.headers['x-kcpg-context-workspace-id'], 'workspace-1');
});

test('repository binding is operator-gated and forwards the exact backend route with signed context', async () => {
  const before = upstreamRequests.length;
  const denied = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/repository',
    headers: { authorization: `Bearer ${token('viewer')}` },
    body: { repository_full_name: 'Kanyoza2096/KCPG-Gateway', expected_revision: 1 },
  });
  assert.equal(denied.status, 403);
  assert.equal(upstreamRequests.length, before, 'unauthorized role must be rejected before backend forwarding');

  const spoofed = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/repository',
    headers: { authorization: `Bearer ${token()}` },
    body: {
      repository_full_name: 'Kanyoza2096/KCPG-Gateway',
      expected_revision: 1,
      workspace_id: 'attacker-workspace',
    },
  });
  assert.equal(spoofed.status, 403);
  assert.equal(upstreamRequests.length, before, 'conflicting browser workspace must be rejected before forwarding');

  const accepted = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/repository',
    headers: { authorization: `Bearer ${token()}` },
    body: {
      repository_full_name: 'Kanyoza2096/KCPG-Gateway',
      base_ref: 'main',
      expected_revision: 1,
    },
  });
  assert.equal(accepted.status, 200);
  assert.equal(accepted.body.status, 'repository_bound');
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.method, 'POST');
  assert.equal(forwarded.url, '/api/v1/engineering/console/tasks/task-1/repository');
  assert.deepEqual(forwarded.body, {
    repository_full_name: 'Kanyoza2096/KCPG-Gateway',
    base_ref: 'main',
    expected_revision: 1,
    workspace_id: 'workspace-1',
  });
  assert.equal(forwarded.headers['x-workspace-id'], 'workspace-1');
  assert.equal(forwarded.headers['x-kcpg-context-actor-id'], 'actor-123');
  assert.equal(forwarded.headers['x-kcpg-context-actor-role'], 'operator');
  assert.equal(forwarded.headers['x-kcpg-context-platform-role'], '');
  assert.equal(forwarded.headers['x-kcpg-context-workspace-id'], 'workspace-1');
  const canonical = [
    forwarded.headers['x-kcpg-context-timestamp'],
    forwarded.headers['x-kcpg-context-request-id'],
    forwarded.headers['x-kcpg-context-workspace-id'],
    forwarded.headers['x-kcpg-context-actor-id'],
    forwarded.headers['x-kcpg-context-actor-role'],
    forwarded.headers['x-kcpg-context-platform-role'],
  ].join('|');
  const expectedSignature = crypto.createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
    .update(canonical).digest('hex');
  assert.equal(forwarded.headers['x-kcpg-context-signature'], expectedSignature);
});

test('repository binding permits workspace owners and preserves signed platform role context', async () => {
  const accepted = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/repository',
    headers: {
      authorization: `Bearer ${token('owner', 'workspace-1', { principal_type: 'human', platform_role: 'super_admin' })}`,
    },
    body: { repository_full_name: 'Kanyoza2096/KCPG-Gateway', expected_revision: 2 },
  });
  assert.equal(accepted.status, 200);
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.url, '/api/v1/engineering/console/tasks/task-1/repository');
  assert.deepEqual(forwarded.body, {
    repository_full_name: 'Kanyoza2096/KCPG-Gateway',
    expected_revision: 2,
    workspace_id: 'workspace-1',
  });
  assert.equal(forwarded.headers['x-kcpg-context-actor-role'], 'owner');
  assert.equal(forwarded.headers['x-kcpg-context-platform-role'], 'super_admin');
  assert.equal(forwarded.headers['x-kcpg-context-workspace-id'], 'workspace-1');
});

test('repository binding rejects unauthenticated and malformed requests before forwarding', async () => {
  const before = upstreamRequests.length;
  const unauthenticated = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/repository',
    body: { repository_full_name: 'Kanyoza2096/KCPG-Gateway', expected_revision: 1 },
  });
  assert.equal(unauthenticated.status, 401);

  const missingRepository = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/repository',
    headers: { authorization: `Bearer ${token()}` },
    body: { expected_revision: 1 },
  });
  assert.equal(missingRepository.status, 400);

  const invalidRevision = await request(gateway.port, {
    method: 'POST', path: '/api/v1/engineering/console/tasks/task-1/repository',
    headers: { authorization: `Bearer ${token()}` },
    body: { repository_full_name: 'Kanyoza2096/KCPG-Gateway', expected_revision: 0 },
  });
  assert.equal(invalidRevision.status, 400);
  assert.equal(upstreamRequests.length, before);
});
