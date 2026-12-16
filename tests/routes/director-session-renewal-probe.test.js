'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.CORS_ORIGINS = 'http://localhost:5173';
process.env.IDENTITY_EXCHANGE_ENABLED = 'true';
process.env.PYTHON_SERVICE_TOKEN = 'test-python-service-token-which-is-long-enough';
process.env.PYTHON_CORE_BASE_URL = 'http://127.0.0.1:10000';
process.env.KCPG_CONTEXT_SIGNING_SECRET = 'test-kcpg-context-secret-that-is-long-enough';
process.env.RATE_LIMIT_MAX = '1000';

const { createApp } = require('../../src/app');
const config = require('../../src/config');

const PROBE_PATH = '/director/workload/session-renewal-probe';
const AUTHORITY_PATH = '/director/workload/identities/director/publish-handoff-authority';
const SIGNING_SECRET = process.env.KCPG_CONTEXT_SIGNING_SECRET;
const IDENTITIES = Object.freeze({
  'owner@example.test': { role: 'owner', sub: 'owner-user' },
  'admin@example.test': { role: 'admin', sub: 'admin-user' },
  'operator@example.test': { role: 'operator', sub: 'operator-user' },
  'viewer@example.test': { role: 'viewer', sub: 'viewer-user' },
});

let mockBackend;
let mockBaseUrl;
let probeRequests = [];
let authorityRequests = [];

function listen(app) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(app);
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
}

function request(port, options = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method: options.method || 'GET',
      path: options.path || '/',
      headers: {
        ...(options.body ? { 'content-type': 'application/json' } : {}),
        ...(options.headers || {}),
      },
    }, (res) => {
      let body = '';
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(body); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, body: json, raw: body });
      });
    });
    req.once('error', reject);
    if (options.body) req.end(JSON.stringify(options.body)); else req.end();
  });
}

async function login(port, email) {
  const response = await request(port, {
    method: 'POST',
    path: '/api/v1/auth/session',
    headers: { origin: 'http://localhost:5173' },
    body: { email, password: 'valid-password' },
  });
  assert.equal(response.status, 200);
  return response.headers['set-cookie'][0].split(';')[0];
}

function machineToken() {
  const now = Math.floor(Date.now() / 1000);
  return jwt.sign({
    sub: 'director-workload-agent',
    role: 'admin',
    workspace_id: 'workspace-1',
    workspace_ids: ['workspace-1'],
    principal_type: 'machine',
    platform_role: 'super_admin',
    iat: now,
    exp: now + 3600,
  }, process.env.JWT_SECRET, { algorithm: 'HS256', audience: config.auth.audience });
}

function signedContext(headers) {
  const parts = [
    headers['x-kcpg-context-timestamp'],
    headers['x-kcpg-context-request-id'],
    headers['x-kcpg-context-workspace-id'],
    headers['x-kcpg-context-actor-id'],
    headers['x-kcpg-context-actor-role'],
  ];
  if (headers['x-kcpg-context-platform-role'] !== undefined) {
    parts.push(headers['x-kcpg-context-platform-role']);
  }
  return crypto.createHmac('sha256', SIGNING_SECRET).update(parts.join('|')).digest('hex');
}

test.before(async () => {
  mockBackend = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      if (req.url === '/api/v1/auth/exchange' && req.method === 'POST') {
        const payload = JSON.parse(raw || '{}');
        const identity = IDENTITIES[String(payload.email || '').toLowerCase()];
        if (!identity || payload.password !== 'valid-password') {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ ok: false, error: 'invalid_credentials' }));
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({
          ok: true,
          sub: identity.sub,
          role: identity.role,
          workspaceId: 'workspace-1',
          platformRole: null,
        }));
      }
      if (req.url === AUTHORITY_PATH && req.method === 'POST') {
        authorityRequests.push({ headers: req.headers, body: JSON.parse(raw || '{}') });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({
          authority_added: true,
          publish_handoff_route_only: true,
          unrestricted_execution_authority: false,
          workspace_id: req.headers['x-workspace-id'],
        }));
      }
      if (req.url === PROBE_PATH && req.method === 'POST') {
        probeRequests.push({ headers: req.headers, body: JSON.parse(raw || '{}') });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({
          status: 'not_due',
          renewal_attempted: false,
          workspace_id: req.headers['x-workspace-id'],
          dispatch_triggered: false,
          authority_added: false,
        }));
      }
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false }));
    });
  });
  await new Promise((resolve, reject) => {
    mockBackend.once('error', reject);
    mockBackend.listen(0, '127.0.0.1', resolve);
  });
  mockBaseUrl = `http://127.0.0.1:${mockBackend.address().port}`;
});

test.beforeEach(() => {
  probeRequests = [];
  authorityRequests = [];
  config.python.baseUrl = mockBaseUrl;
});

test.after(() => {
  if (mockBackend) mockBackend.close();
});

test('owner session forwards a signed workspace-owner envelope to the renewal probe', async () => {
  const { server, port } = await listen(createApp());
  try {
    const cookie = await login(port, 'owner@example.test');
    const response = await request(port, {
      method: 'POST',
      path: PROBE_PATH,
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.workspace_id, 'workspace-1');
    assert.equal(response.body.dispatch_triggered, false);
    assert.equal(probeRequests.length, 1);
    const headers = probeRequests[0].headers;
    assert.equal(headers['x-kcpg-context-actor-id'], 'owner-user');
    assert.equal(headers['x-kcpg-context-actor-role'], 'owner');
    assert.equal(headers['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.equal(headers['x-workspace-id'], 'workspace-1');
    assert.equal(headers['x-kcpg-context-signature'], signedContext(headers));
    assert.equal(headers.authorization, `Bearer ${process.env.PYTHON_SERVICE_TOKEN}`);
    assert.deepEqual(probeRequests[0].body, {});
  } finally {
    server.close();
  }
});

test('owner session forwards a signed workspace-owner envelope to the publish-handoff authority route', async () => {
  const { server, port } = await listen(createApp());
  try {
    const cookie = await login(port, 'owner@example.test');
    const reason = 'Authorize the single mission-bound Action Kernel handoff only.';
    const response = await request(port, {
      method: 'POST',
      path: AUTHORITY_PATH,
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body: { reason },
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.authority_added, true);
    assert.equal(authorityRequests.length, 1);
    const headers = authorityRequests[0].headers;
    assert.equal(headers['x-kcpg-context-actor-id'], 'owner-user');
    assert.equal(headers['x-kcpg-context-actor-role'], 'owner');
    assert.equal(headers['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.equal(headers['x-workspace-id'], 'workspace-1');
    assert.equal(headers['x-kcpg-context-signature'], signedContext(headers));
    assert.equal(headers.authorization, `Bearer ${process.env.PYTHON_SERVICE_TOKEN}`);
    assert.deepEqual(authorityRequests[0].body, { reason });
    assert.equal(probeRequests.length, 0);
  } finally {
    server.close();
  }
});

test('admin session forwards signed context while operator sessions cannot grant publish-handoff authority', async () => {
  const { server, port } = await listen(createApp());
  try {
    const adminCookie = await login(port, 'admin@example.test');
    const adminResponse = await request(port, {
      method: 'POST',
      path: AUTHORITY_PATH,
      headers: { cookie: adminCookie, 'X-Workspace-ID': 'workspace-1' },
      body: { reason: 'Authorize the single mission-bound Action Kernel handoff only.' },
    });
    assert.equal(adminResponse.status, 200);
    assert.equal(authorityRequests.length, 1);
    assert.equal(authorityRequests[0].headers['x-kcpg-context-actor-role'], 'admin');
    assert.equal(authorityRequests[0].headers['x-kcpg-context-signature'], signedContext(authorityRequests[0].headers));

    const operatorCookie = await login(port, 'operator@example.test');
    const operatorResponse = await request(port, {
      method: 'POST',
      path: AUTHORITY_PATH,
      headers: { cookie: operatorCookie, 'X-Workspace-ID': 'workspace-1' },
      body: { reason: 'Authorize the single mission-bound Action Kernel handoff only.' },
    });
    assert.equal(operatorResponse.status, 403);
    assert.equal(authorityRequests.length, 1);
  } finally {
    server.close();
  }
});

test('admin session forwards a signed workspace-admin envelope to the renewal probe', async () => {
  const { server, port } = await listen(createApp());
  try {
    const cookie = await login(port, 'admin@example.test');
    const response = await request(port, {
      method: 'POST',
      path: PROBE_PATH,
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
    });
    assert.equal(response.status, 200);
    assert.equal(probeRequests.length, 1);
    const headers = probeRequests[0].headers;
    assert.equal(headers['x-kcpg-context-actor-id'], 'admin-user');
    assert.equal(headers['x-kcpg-context-actor-role'], 'admin');
    assert.equal(headers['x-kcpg-context-signature'], signedContext(headers));
  } finally {
    server.close();
  }
});

test('ordinary member and operator sessions are rejected before forwarding', async () => {
  const { server, port } = await listen(createApp());
  try {
    for (const email of ['operator@example.test', 'viewer@example.test']) {
      const cookie = await login(port, email);
      const response = await request(port, {
        method: 'POST',
        path: PROBE_PATH,
        headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      });
      assert.equal(response.status, 403, `${email} must be rejected`);
    }
    assert.equal(probeRequests.length, 0);
  } finally {
    server.close();
  }
});

test('workload machine principals are rejected before forwarding', async () => {
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: PROBE_PATH,
      headers: {
        authorization: `Bearer ${machineToken()}`,
        'X-Workspace-ID': 'workspace-1',
      },
    });
    assert.equal(response.status, 403);
    assert.equal(probeRequests.length, 0);
  } finally {
    server.close();
  }
});

test('missing or invalid identity is rejected before forwarding', async () => {
  const { server, port } = await listen(createApp());
  try {
    const anonymous = await request(port, {
      method: 'POST',
      path: PROBE_PATH,
      headers: { 'X-Workspace-ID': 'workspace-1' },
    });
    assert.equal(anonymous.status, 401);

    const forged = jwt.sign({ sub: 'forged-user', role: 'owner', workspace_id: 'workspace-1' },
      'not-the-gateway-signing-secret', { algorithm: 'HS256', audience: config.auth.audience });
    const invalid = await request(port, {
      method: 'POST',
      path: PROBE_PATH,
      headers: { authorization: `Bearer ${forged}`, 'X-Workspace-ID': 'workspace-1' },
    });
    assert.equal(invalid.status, 401);
    assert.equal(probeRequests.length, 0);
  } finally {
    server.close();
  }
});

test('caller-supplied identity and context headers never override the verified envelope', async () => {
  const { server, port } = await listen(createApp());
  try {
    const cookie = await login(port, 'admin@example.test');
    const response = await request(port, {
      method: 'POST',
      path: PROBE_PATH,
      headers: {
        cookie,
        'X-Workspace-ID': 'workspace-1',
        'X-User-Id': 'attacker-user',
        'X-User-Role': 'owner',
        'X-KCPG-Context-Actor-Id': 'attacker-user',
        'X-KCPG-Context-Actor-Role': 'owner',
        'X-KCPG-Context-Workspace-ID': 'workspace-2',
        'X-KCPG-Context-Platform-Role': 'super_admin',
        'X-KCPG-Context-Signature': 'deadbeef',
      },
    });
    assert.equal(response.status, 200);
    assert.equal(probeRequests.length, 1);
    const headers = probeRequests[0].headers;
    assert.equal(headers['x-user-id'], 'admin-user');
    assert.equal(headers['x-user-role'], 'admin');
    assert.equal(headers['x-kcpg-context-actor-id'], 'admin-user');
    assert.equal(headers['x-kcpg-context-actor-role'], 'admin');
    assert.equal(headers['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.equal(headers['x-kcpg-context-platform-role'], undefined);
    assert.notEqual(headers['x-kcpg-context-signature'], 'deadbeef');
    assert.equal(headers['x-kcpg-context-signature'], signedContext(headers));
  } finally {
    server.close();
  }
});

test('workspace binding is preserved and an unbound workspace is rejected', async () => {
  const { server, port } = await listen(createApp());
  try {
    const cookie = await login(port, 'admin@example.test');
    const response = await request(port, {
      method: 'POST',
      path: PROBE_PATH,
      headers: { cookie, 'X-Workspace-ID': 'workspace-2' },
    });
    assert.equal(response.status, 403);
    assert.equal(probeRequests.length, 0);
  } finally {
    server.close();
  }
});
