'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');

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

const NONCE_PATH = '/director/workload/session-renewal-nonce';
const RENEW_PATH = '/director/workload/session-renewal';
const PROBE_PATH = '/director/workload/session-renewal-probe';
const SIGNING_SECRET = process.env.KCPG_CONTEXT_SIGNING_SECRET;

const IDENTITIES = Object.freeze({
  'owner@example.test': { role: 'owner', sub: 'owner-user' },
  'admin@example.test': { role: 'admin', sub: 'admin-user' },
  'operator@example.test': { role: 'operator', sub: 'operator-user' },
});

let mockBackend;
let mockBaseUrl;
let forwarded = [];
let unexpected = [];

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

function record(headers, body) {
  return {
    headers,
    body,
    authorization: headers.authorization,
    dpop: headers.dpop,
    workspaceHeader: headers['x-workspace-id'],
    userIdHeader: headers['x-user-id'],
    userRoleHeader: headers['x-user-role'],
    contextActor: headers['x-kcpg-context-actor-id'],
    contextSignature: headers['x-kcpg-context-signature'],
  };
}

test.before(async () => {
  mockBackend = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      let body = null;
      try { body = raw ? JSON.parse(raw) : null; } catch {}

      if (req.url === '/api/v1/auth/exchange' && req.method === 'POST') {
        const identity = IDENTITIES[String(body?.email || '').toLowerCase()];
        if (!identity || body?.password !== 'valid-password') {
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

      if (req.method === 'POST' && [NONCE_PATH, RENEW_PATH, PROBE_PATH].includes(req.url)) {
        forwarded.push({ path: req.url, ...record(req.headers, body) });

        if (req.url === RENEW_PATH && body?.workspace_id === 'foreign-workspace') {
          res.writeHead(403, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: { code: 'WORKLOAD_WORKSPACE_MISMATCH' } }));
        }
        if (req.url === RENEW_PATH && req.headers.dpop === 'malformed-proof') {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: { code: 'INVALID_DPOP_PROOF' } }));
        }
        if (req.url === NONCE_PATH) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({
            nonce: 'nonce-1',
            purpose: 'renewal',
            expires_in: 60,
            workspace_id: body?.workspace_id,
          }));
        }
        if (req.url === RENEW_PATH) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({
            status: 'active',
            workspace_id: body?.workspace_id,
            expires_in: 900,
            authority_added: false,
          }));
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({
          status: 'not_due',
          renewal_attempted: false,
          dispatch_triggered: false,
          authority_added: false,
          workspace_id: req.headers['x-workspace-id'],
        }));
      }

      if (req.url.startsWith('/director/')) {
        unexpected.push({ path: req.url, method: req.method, headers: req.headers, body });
        res.writeHead(500, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: { code: 'UNEXPECTED_DIRECTOR_FORWARD' } }));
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
  forwarded = [];
  unexpected = [];
  config.python.baseUrl = mockBaseUrl;
});

test.after(() => {
  if (mockBackend) mockBackend.close();
});

test('unauthenticated POST session-renewal-nonce is forwarded with body and DPoP proof', async () => {
  const { server, port } = await listen(createApp());
  try {
    const body = {
      workspace_id: 'workspace-1',
      agent_id: 'director-workspace-1',
      public_jwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) },
    };
    const response = await request(port, {
      method: 'POST',
      path: NONCE_PATH,
      headers: { DPoP: 'nonce-dpop-proof' },
      body,
    });

    assert.equal(response.status, 200);
    assert.equal(response.body.nonce, 'nonce-1');
    assert.equal(forwarded.length, 1);
    assert.equal(forwarded[0].path, NONCE_PATH);
    assert.deepEqual(forwarded[0].body, body);
    assert.equal(forwarded[0].dpop, 'nonce-dpop-proof');
    assert.equal(forwarded[0].authorization, `Bearer ${process.env.PYTHON_SERVICE_TOKEN}`, 'the trusted service hop authenticates the gateway, not a human');
    assert.equal(forwarded[0].workspaceHeader, undefined, 'gateway must not invent workspace context');
    assert.equal(forwarded[0].userIdHeader, undefined);
    assert.equal(forwarded[0].userRoleHeader, undefined);
    assert.equal(forwarded[0].contextActor, undefined);
    assert.equal(forwarded[0].contextSignature, undefined);
    assert.equal(unexpected.length, 0);
  } finally {
    server.close();
  }
});

test('unauthenticated POST session-renewal is forwarded with body and DPoP proof', async () => {
  const { server, port } = await listen(createApp());
  try {
    const body = {
      workspace_id: 'workspace-1',
      agent_id: 'director-workspace-1',
      session_id: 'session-1',
      nonce: 'nonce-1',
    };
    const response = await request(port, {
      method: 'POST',
      path: RENEW_PATH,
      headers: { DPoP: 'renewal-dpop-proof' },
      body,
    });

    assert.equal(response.status, 200);
    assert.equal(response.body.status, 'active');
    assert.equal(response.body.authority_added, false);
    assert.equal(forwarded.length, 1);
    assert.equal(forwarded[0].path, RENEW_PATH);
    assert.deepEqual(forwarded[0].body, body);
    assert.equal(forwarded[0].dpop, 'renewal-dpop-proof');
    assert.equal(forwarded[0].authorization, `Bearer ${process.env.PYTHON_SERVICE_TOKEN}`, 'the trusted service hop authenticates the gateway, not a human');
    assert.equal(forwarded[0].workspaceHeader, undefined);
    assert.equal(forwarded[0].userIdHeader, undefined);
    assert.equal(forwarded[0].contextActor, undefined);
    assert.equal(unexpected.length, 0);
  } finally {
    server.close();
  }
});

test('every other unauthenticated Director route still fails closed before forwarding', async () => {
  const { server, port } = await listen(createApp());
  try {
    const cases = [
      ['POST', '/director/workload/sessions/renew'],
      ['POST', PROBE_PATH],
      ['POST', '/director/workload/nonce'],
      ['POST', '/director/workload/keys'],
      ['POST', '/director/workload/identities/director'],
      ['POST', '/director/workload/runtime-key/enroll-and-verify'],
      ['GET', RENEW_PATH],
      ['GET', NONCE_PATH],
      ['DELETE', RENEW_PATH],
      ['POST', `${RENEW_PATH}/`],
      ['POST', `${NONCE_PATH}/`],
      ['POST', `${RENEW_PATH}/extra`],
      ['POST', `${NONCE_PATH}-extra`],
      ['POST', '/director/workload%2fsession-renewal'],
      ['POST', '/director/workload%5csession-renewal'],
      ['POST', '/director/workload/SESSION-RENEWAL'],
      ['GET', '/director/missions'],
      ['POST', '/director/missions'],
    ];

    for (const [method, path] of cases) {
      const response = await request(port, {
        method,
        path,
        body: ['POST', 'PUT', 'PATCH'].includes(method) ? {} : undefined,
      });
      assert.equal(response.status, 401, `${method} ${path} must require human auth`);
    }

    assert.equal(forwarded.length, 0);
    assert.equal(unexpected.length, 0);
  } finally {
    server.close();
  }
});

test('caller-supplied identity headers and foreign workspace cannot bypass backend checks', async () => {
  const { server, port } = await listen(createApp());
  try {
    const spoofedHeaders = {
      Authorization: 'Bearer attacker-supplied-token',
      DPoP: 'renewal-dpop-proof',
      'X-Workspace-ID': 'attacker-workspace',
      'X-User-Id': 'attacker-user',
      'X-User-Role': 'owner',
      'X-KCPG-Context-Actor-Id': 'attacker-user',
      'X-KCPG-Context-Actor-Role': 'owner',
      'X-KCPG-Context-Workspace-ID': 'attacker-workspace',
      'X-KCPG-Context-Signature': 'deadbeef',
    };

    const nonceBody = { workspace_id: 'foreign-workspace', agent_id: 'director-workspace-1' };
    const nonce = await request(port, {
      method: 'POST',
      path: NONCE_PATH,
      headers: spoofedHeaders,
      body: nonceBody,
    });
    assert.equal(nonce.status, 200);
    assert.deepEqual(forwarded[0].body, nonceBody, 'body must reach the backend unchanged');
    assert.equal(forwarded[0].authorization, `Bearer ${process.env.PYTHON_SERVICE_TOKEN}`, 'caller credentials must not reach the backend');
    assert.equal(forwarded[0].workspaceHeader, undefined);
    assert.equal(forwarded[0].userIdHeader, undefined);
    assert.equal(forwarded[0].userRoleHeader, undefined);
    assert.equal(forwarded[0].contextActor, undefined);
    assert.equal(forwarded[0].contextSignature, undefined);

    const renewalBody = { workspace_id: 'foreign-workspace', session_id: 'session-1', nonce: 'nonce-1' };
    const renewal = await request(port, {
      method: 'POST',
      path: RENEW_PATH,
      headers: spoofedHeaders,
      body: renewalBody,
    });
    assert.equal(renewal.status, 403);
    assert.equal(renewal.body.error.code, 'WORKLOAD_WORKSPACE_MISMATCH');
    assert.deepEqual(forwarded[1].body, renewalBody);
    assert.equal(forwarded[1].authorization, `Bearer ${process.env.PYTHON_SERVICE_TOKEN}`);
    assert.equal(forwarded[1].workspaceHeader, undefined);
    assert.equal(forwarded[1].contextActor, undefined);
    assert.equal(unexpected.length, 0);
  } finally {
    server.close();
  }
});

test('a rejected DPoP proof is preserved verbatim and the backend error is not masked', async () => {
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: RENEW_PATH,
      headers: { DPoP: 'malformed-proof' },
      body: { workspace_id: 'workspace-1', session_id: 'session-1', nonce: 'nonce-1' },
    });

    assert.equal(response.status, 401);
    assert.equal(response.body.error.code, 'INVALID_DPOP_PROOF');
    assert.equal(forwarded.length, 1);
    assert.equal(forwarded[0].dpop, 'malformed-proof');
    assert.equal(forwarded[0].authorization, `Bearer ${process.env.PYTHON_SERVICE_TOKEN}`);
  } finally {
    server.close();
  }
});

test('a human-authenticated renewal handshake gains no signed actor envelope or caller workspace', async () => {
  const { server, port } = await listen(createApp());
  try {
    const cookie = await login(port, 'admin@example.test');
    const response = await request(port, {
      method: 'POST',
      path: RENEW_PATH,
      headers: { cookie, 'X-Workspace-ID': 'workspace-1', DPoP: 'renewal-dpop-proof' },
      body: { workspace_id: 'workspace-1', session_id: 'session-1', nonce: 'nonce-1' },
    });

    assert.equal(response.status, 200);
    assert.equal(forwarded.length, 1);
    assert.equal(forwarded[0].authorization, `Bearer ${process.env.PYTHON_SERVICE_TOKEN}`);
    assert.equal(forwarded[0].workspaceHeader, undefined);
    assert.equal(forwarded[0].contextActor, undefined);
    assert.equal(forwarded[0].contextSignature, undefined);
  } finally {
    server.close();
  }
});

test('the renewal handshake fails closed when the service credential is missing', async () => {
  const originalToken = config.python.serviceToken;
  const { server, port } = await listen(createApp());
  try {
    config.python.serviceToken = '';
    const response = await request(port, {
      method: 'POST',
      path: RENEW_PATH,
      headers: { DPoP: 'renewal-dpop-proof' },
      body: { workspace_id: 'workspace-1', session_id: 'session-1', nonce: 'nonce-1' },
    });

    assert.equal(response.status, 500);
    assert.equal(response.body.error.code, 'DIRECTOR_PROXY_NOT_CONFIGURED');
    assert.equal(forwarded.length, 0);
  } finally {
    config.python.serviceToken = originalToken;
    server.close();
  }
});

test('the operator-facing renewal probe still requires an owner/admin signed human envelope', async () => {
  const { server, port } = await listen(createApp());
  try {
    const anonymous = await request(port, {
      method: 'POST',
      path: PROBE_PATH,
      headers: { 'X-Workspace-ID': 'workspace-1' },
    });
    assert.equal(anonymous.status, 401);

    const operatorCookie = await login(port, 'operator@example.test');
    const denied = await request(port, {
      method: 'POST',
      path: PROBE_PATH,
      headers: { cookie: operatorCookie, 'X-Workspace-ID': 'workspace-1' },
    });
    assert.equal(denied.status, 403);
    assert.equal(forwarded.length, 0);

    for (const [email, actorId, role] of [
      ['owner@example.test', 'owner-user', 'owner'],
      ['admin@example.test', 'admin-user', 'admin'],
    ]) {
      forwarded = [];
      const cookie = await login(port, email);
      const response = await request(port, {
        method: 'POST',
        path: PROBE_PATH,
        headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      });
      assert.equal(response.status, 200);
      assert.equal(forwarded.length, 1);
      const headers = forwarded[0].headers;
      assert.equal(headers['x-kcpg-context-actor-id'], actorId);
      assert.equal(headers['x-kcpg-context-actor-role'], role);
      assert.equal(headers['x-kcpg-context-workspace-id'], 'workspace-1');
      assert.equal(headers['x-workspace-id'], 'workspace-1');
      assert.equal(headers['x-kcpg-context-signature'], signedContext(headers));
      assert.equal(headers.authorization, `Bearer ${process.env.PYTHON_SERVICE_TOKEN}`);
    }
  } finally {
    server.close();
  }
});
