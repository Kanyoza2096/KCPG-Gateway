'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const jwt = require('jsonwebtoken');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.CORS_ORIGINS = 'http://localhost:5173';
const PYTHON_TEST_PORT = 20000 + (process.pid % 20000);
process.env.PYTHON_CORE_BASE_URL = 'http://127.0.0.1:' + PYTHON_TEST_PORT;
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

function token({ role = 'owner', principalType = 'human', platformRole = 'super_admin' } = {}) {
  return jwt.sign({
    sub: '11111111-1111-4111-8111-111111111111',
    email: 'owner@example.test',
    role,
    workspace_id: 'workspace-1',
    principal_type: principalType,
    platform_role: platformRole,
  }, config.auth.jwtSecret, { algorithm: 'HS256', audience: config.auth.audience });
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
      const response = req.url.endsWith('/oauth/start')
        ? { authorization_url: 'https://accounts.google.com/o/oauth2/v2/auth?state=one-time' }
        : new URL(req.url, 'http://localhost').pathname.endsWith('/manual-empty-inbox')
          ? { ok: true, stats: { scanned: 100, trashed: 100 }, next_page_token: null }
        : req.url.endsWith('/accounts')
          ? { accounts: [] }
          : req.url.includes('/triage')
            ? { ok: true, mode: 'read_only_manual', stats: { scanned: 2, classified: 2 } }
            : { entries: [] };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(response));
    });
  }, PYTHON_TEST_PORT);
  gateway = await listen(createApp());
});

test.after(async () => {
  if (gateway?.server) await new Promise((resolve) => gateway.server.close(resolve));
  if (upstream?.server) await new Promise((resolve) => upstream.server.close(resolve));
});

test('account listing forwards signed human super-admin context to Python', async () => {
  const response = await request(gateway.port, {
    path: '/api/v1/email-triage/accounts',
    headers: { authorization: 'Bearer ' + token() },
  });
  assert.equal(response.status, 200);
  assert.deepEqual(response.body, { accounts: [] });
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.url, '/api/v1/email-triage/accounts');
  assert.equal(forwarded.headers['x-kcpg-context-actor-id'], '11111111-1111-4111-8111-111111111111');
  assert.equal(forwarded.headers['x-kcpg-context-platform-role'], 'super_admin');
  assert.match(forwarded.headers['x-kcpg-context-signature'], /^[a-f0-9]{64}$/);
  assert.equal(forwarded.headers['x-api-key'], 'Bearer test-internal-service-token');
});

test('OAuth start is an explicit owner write and forwards no browser-supplied identity', async () => {
  const response = await request(gateway.port, {
    method: 'POST',
    path: '/api/v1/email-triage/oauth/start',
    headers: { authorization: 'Bearer ' + token() },
    body: { owner_id: 'attacker', workspace_id: 'attacker-workspace' },
  });
  assert.equal(response.status, 200);
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.url, '/api/v1/email-triage/oauth/start');
  assert.deepEqual(forwarded.body, {});
  assert.equal(forwarded.headers['x-kcpg-context-actor-id'], '11111111-1111-4111-8111-111111111111');
  assert.equal(forwarded.headers['x-kcpg-context-platform-role'], 'super_admin');
});


test('manual empty inbox requires a valid account UUID and forwards only server-derived owner context', async () => {
  const accountId = '11111111-1111-4111-8111-111111111112';
  const before = upstreamRequests.length;
  const invalid = await request(gateway.port, {
    method: 'POST',
    path: '/api/v1/email-triage/accounts/not-a-uuid/manual-empty-inbox',
    headers: { authorization: 'Bearer ' + token() },
  });
  assert.equal(invalid.status, 400);
  assert.equal(upstreamRequests.length, before);

  const accepted = await request(gateway.port, {
    method: 'POST',
    path: '/api/v1/email-triage/accounts/' + accountId + '/manual-empty-inbox?page_token=cursor-1',
    headers: { authorization: 'Bearer ' + token() },
    body: { owner_id: 'attacker', workspace_id: 'attacker-workspace', page_token: 'browser-controlled' },
  });
  assert.equal(accepted.status, 200);
  assert.deepEqual(accepted.body, { ok: true, stats: { scanned: 100, trashed: 100 }, next_page_token: null });
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.method, 'POST');
  assert.equal(forwarded.url, '/api/v1/email-triage/accounts/' + accountId + '/manual-empty-inbox?page_token=cursor-1');
  assert.deepEqual(forwarded.body, {});
  assert.equal(forwarded.headers['x-kcpg-context-actor-id'], '11111111-1111-4111-8111-111111111111');
  assert.equal(forwarded.headers['x-kcpg-context-platform-role'], 'super_admin');
  assert.match(forwarded.headers['x-kcpg-context-signature'], /^[a-f0-9]{64}$/);
  assert.equal(forwarded.headers['x-api-key'], 'Bearer test-internal-service-token');
});


test('manual empty inbox rejects oversized page cursors before forwarding', async () => {
  const before = upstreamRequests.length;
  const oversized = 'x'.repeat(4097);
  const response = await request(gateway.port, {
    method: 'POST',
    path: '/api/v1/email-triage/accounts/11111111-1111-4111-8111-111111111112/manual-empty-inbox?page_token=' + oversized,
    headers: { authorization: 'Bearer ' + token() },
  });
  assert.equal(response.status, 400);
  assert.equal(upstreamRequests.length, before);
});

test('manual empty inbox is denied to non-super-admin principals and never reaches Python', async () => {
  const before = upstreamRequests.length;
  const response = await request(gateway.port, {
    method: 'POST',
    path: '/api/v1/email-triage/accounts/11111111-1111-4111-8111-111111111112/manual-empty-inbox',
    headers: { authorization: 'Bearer ' + token({ platformRole: 'operator' }) },
  });
  assert.equal(response.status, 403);
  assert.equal(upstreamRequests.length, before);
});

test('manual triage accepts only a UUID account id and forwards a read-only request', async () => {
  const denied = await request(gateway.port, {
    method: 'POST',
    path: '/api/v1/email-triage/accounts/not-a-uuid/triage',
    headers: { authorization: 'Bearer ' + token() },
  });
  assert.equal(denied.status, 400);
  const accepted = await request(gateway.port, {
    method: 'POST',
    path: '/api/v1/email-triage/accounts/11111111-1111-4111-8111-111111111112/triage',
    headers: { authorization: 'Bearer ' + token() },
  });
  assert.equal(accepted.status, 200);
  assert.equal(accepted.body.mode, 'read_only_manual');
  assert.equal(upstreamRequests.at(-1).url, '/api/v1/email-triage/accounts/11111111-1111-4111-8111-111111111112/triage');
  assert.deepEqual(upstreamRequests.at(-1).body, {});
});


test('cleanup policy accepts only explicit boolean state and forwards owner context', async () => {
  const denied = await request(gateway.port, {
    method: 'POST',
    path: '/api/v1/email-triage/accounts/11111111-1111-4111-8111-111111111112/cleanup-policy?enabled=yes',
    headers: { authorization: 'Bearer ' + token() },
  });
  assert.equal(denied.status, 400);

  const accepted = await request(gateway.port, {
    method: 'POST',
    path: '/api/v1/email-triage/accounts/11111111-1111-4111-8111-111111111112/cleanup-policy?enabled=true',
    headers: { authorization: 'Bearer ' + token() },
  });
  assert.equal(accepted.status, 200);
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.url, '/api/v1/email-triage/accounts/11111111-1111-4111-8111-111111111112/cleanup-policy?enabled=true');
  assert.deepEqual(forwarded.body, {});
  assert.equal(forwarded.headers['x-kcpg-context-actor-id'], '11111111-1111-4111-8111-111111111111');
});

test('cleanup history is read-only and owner-scoped', async () => {
  const response = await request(gateway.port, {
    path: '/api/v1/email-triage/cleanup-history?account_id=11111111-1111-4111-8111-111111111112&limit=10',
    headers: { authorization: 'Bearer ' + token() },
  });
  assert.equal(response.status, 200);
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.url, '/api/v1/email-triage/cleanup-history?account_id=11111111-1111-4111-8111-111111111112&limit=10');
  assert.equal(forwarded.method, 'GET');
  assert.equal(forwarded.headers['x-kcpg-context-platform-role'], 'super_admin');
});

test('restore route validates account and Gmail message identity before forwarding', async () => {
  const denied = await request(gateway.port, {
    method: 'POST',
    path: '/api/v1/email-triage/accounts/not-a-uuid/cleanup/message-1/restore',
    headers: { authorization: 'Bearer ' + token() },
  });
  assert.equal(denied.status, 400);

  const accepted = await request(gateway.port, {
    method: 'POST',
    path: '/api/v1/email-triage/accounts/11111111-1111-4111-8111-111111111112/cleanup/message-123/restore',
    headers: { authorization: 'Bearer ' + token() },
  });
  assert.equal(accepted.status, 200);
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.url, '/api/v1/email-triage/accounts/11111111-1111-4111-8111-111111111112/cleanup/message-123/restore');
  assert.deepEqual(forwarded.body, {});
});

test('ordinary human workspace owner is not allowed to access personal Gmail accounts', async () => {
  const before = upstreamRequests.length;
  const response = await request(gateway.port, {
    path: '/api/v1/email-triage/accounts',
    headers: { authorization: 'Bearer ' + token({ role: 'owner', platformRole: '' }) },
  });
  assert.equal(response.status, 403);
  assert.equal(upstreamRequests.length, before);
});

test('machine principal cannot impersonate platform super-admin for personal Gmail', async () => {
  const before = upstreamRequests.length;
  const response = await request(gateway.port, {
    path: '/api/v1/email-triage/accounts',
    headers: { authorization: 'Bearer ' + token({ principalType: 'machine', platformRole: 'super_admin' }) },
  });
  assert.equal(response.status, 403);
  assert.equal(upstreamRequests.length, before);
});


test('review message detail route is read-only and validates entry UUID before forwarding', async () => {
  const denied = await request(gateway.port, {
    path: '/api/v1/email-triage/entries/not-a-uuid/message',
    headers: { authorization: 'Bearer ' + token() },
  });
  assert.equal(denied.status, 400);

  const entryId = '33333333-3333-4333-8333-333333333333';
  const accepted = await request(gateway.port, {
    path: '/api/v1/email-triage/entries/' + entryId + '/message',
    headers: { authorization: 'Bearer ' + token() },
  });
  assert.equal(accepted.status, 200);
  const forwarded = upstreamRequests.at(-1);
  assert.equal(forwarded.method, 'GET');
  assert.equal(forwarded.url, '/api/v1/email-triage/entries/' + entryId + '/message');
  assert.equal(forwarded.headers['x-kcpg-context-actor-id'], '11111111-1111-4111-8111-111111111111');
  assert.equal(forwarded.headers['x-kcpg-context-platform-role'], 'super_admin');
  assert.equal(forwarded.body, undefined);
});
