'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

const MCP_TOKEN = 'test-kdo-mcp-smoke-token-which-is-long-enough';
const MCP_SECRET = 'test-kdo-mcp-smoke-signing-secret-long-enough';

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.CORS_ORIGINS = 'http://localhost:5173';
process.env.PYTHON_SERVICE_TOKEN = 'test-internal-service-token';
process.env.KCPG_CONTEXT_SIGNING_SECRET = 'test-context-signing-secret-long-enough';
process.env.RATE_LIMIT_MAX = '1000';
process.env.KDO_SYSTEM_TESTING_MCP_ENABLED = 'true';
process.env.KDO_SYSTEM_TESTING_MCP_TOKEN = MCP_TOKEN;
process.env.KDO_SYSTEM_TESTING_MCP_SIGNING_SECRET = MCP_SECRET;
process.env.KDO_SYSTEM_TESTING_MCP_TENANT_MAP = JSON.stringify({
  'ws-a': 'tenant-a',
  'ws-401': 'tenant-401',
  'ws-timeout': 'tenant-timeout',
  'ws-json-error': 'tenant-json-error',
  'ws-badjson': 'tenant-badjson',
  'ws-unsafe': 'tenant-unsafe',
  'ws-no-version': 'tenant-no-version',
  'ws-bad-version': 'tenant-bad-version',
  'ws-empty-health': 'tenant-empty-health',
  'ws-no-health-tool': 'tenant-no-health-tool',
  'ws-weird-health': 'tenant-weird-health',
  'ws-health-healthy': 'tenant-health-healthy',
  'ws-health-degraded': 'tenant-health-degraded',
  'ws-health-warning': 'tenant-health-warning',
  'ws-health-unknown': 'tenant-health-unknown',
  'ws-health-error': 'tenant-health-error',
  'ws-health-down': 'tenant-health-down',
  'ws-health-critical': 'tenant-health-critical',
});
process.env.KDO_SYSTEM_TESTING_MCP_UPSTREAM_TIMEOUT_MS = '300';
process.env.KDO_SYSTEM_TESTING_MCP_MAX_REQUEST_BYTES = '4096';
process.env.KDO_SYSTEM_TESTING_MCP_MAX_RESPONSE_BYTES = '65536';
process.env.KDO_SYSTEM_TESTING_MCP_RATE_LIMIT_MAX = '100';
process.env.KDO_SYSTEM_TESTING_MCP_RATE_LIMIT_WINDOW_MS = '60000';

const READ_ONLY_TOOLS = [
  'kdo_testing_catalog',
  'kdo_testing_diagnostics',
  'kdo_testing_health',
  'kdo_testing_run_status',
  'kdo_testing_list_runs',
  'kdo_testing_evidence',
  'kdo_testing_registry',
  'kdo_testing_verify_run',
  'kdo_testing_certification_gate',
  'kdo_testing_director_advisory',
  'kdo_testing_worker_state',
  'kdo_testing_schedules',
];
const EXCLUDED_TOOLS = [
  'kdo_testing_enqueue_run',
  'kdo_testing_execute_run',
  'kdo_testing_recover',
  'kdo_testing_certify',
  'kdo_testing_integration_probes',
];

const SMOKE_PATH = '/api/v1/system-testing/mcp-smoke';

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function request(port, { method = 'POST', path = SMOKE_PATH, headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, headers }, (res) => {
      let raw = '';
      res.on('data', (chunk) => { raw += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = raw ? JSON.parse(raw) : null; } catch { /* keep raw */ }
        resolve({ status: res.statusCode, headers: res.headers, body: json, raw });
      });
    });
    req.once('error', reject);
    if (body !== undefined) req.end(body); else req.end();
  });
}

function writeJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
  });
  res.end(body);
}

let gatewayPort;
let createApp;
let upstreamServer;
let upstreamRequests;
let kdoMcpRateLimit;
let config;
let gatewayServer;

test.before(async () => {
  upstreamRequests = [];
  upstreamServer = http.createServer((req, res) => {
    res.on('error', () => {});
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      let payload = null;
      try { payload = JSON.parse(raw || '{}'); } catch { /* leave null */ }
      const headers = req.headers;
      const canonical = [
        headers['x-kdo-mcp-tenant-id'],
        headers['x-kdo-mcp-workspace-id'],
        headers['x-kdo-mcp-actor-id'],
        headers['x-kdo-mcp-role'],
        headers['x-kdo-mcp-scopes'],
        headers['x-kdo-mcp-timestamp'],
        headers['x-kdo-mcp-nonce'],
      ].join('|');
      const expectedSignature = crypto.createHmac('sha256', MCP_SECRET).update(canonical).digest('hex');
      const timestampFresh = Number.isFinite(Number(headers['x-kdo-mcp-timestamp']))
        && Math.abs(Date.now() - Number(headers['x-kdo-mcp-timestamp'])) < 300_000;

      upstreamRequests.push({
        method: req.method,
        url: req.url,
        headers,
        payload,
        canonical,
        expectedSignature,
        timestampFresh,
      });

      const workspaceId = headers['x-kdo-mcp-workspace-id'];

      if (workspaceId === 'ws-401') {
        return writeJson(res, 401, { detail: 'rejected by backend' });
      }
      if (workspaceId === 'ws-timeout') {
        setTimeout(() => {
          if (!res.writableEnded && !res.destroyed) {
            writeJson(res, 200, { jsonrpc: '2.0', id: payload?.id ?? null, result: {} });
          }
        }, 1_000);
        return;
      }
      if (workspaceId === 'ws-badjson') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        return res.end('not json');
      }

      if (headers.authorization !== `Bearer ${MCP_TOKEN}` || expectedSignature !== headers['x-kdo-mcp-signature'] || !timestampFresh) {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload?.id ?? null,
          error: { code: -32001, message: 'invalid_identity_signature' },
        });
      }

      if (workspaceId === 'ws-json-error') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload?.id ?? null,
          error: { code: -32002, message: 'scope_exceeds_role_authority' },
        });
      }

      if (workspaceId === 'ws-unsafe' && payload?.method === 'tools/call') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload.id ?? null,
          result: {
            content: [{ type: 'text', text: 'postgres://user:pass@host/db' }],
            structuredContent: { status: 'ok', reason: 'postgres://user:pass@host/db leaked-secret' },
            isError: false,
          },
        });
      }

      if (workspaceId === 'ws-no-version' && payload?.method === 'initialize') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload.id ?? null,
          result: { capabilities: {}, serverInfo: { name: 'kdo-system-testing' } },
        });
      }

      if (workspaceId === 'ws-bad-version' && payload?.method === 'initialize') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload.id ?? null,
          result: { protocolVersion: '1999-01-01', capabilities: {} },
        });
      }

      if (workspaceId === 'ws-empty-health' && payload?.method === 'tools/call') {
        return writeJson(res, 200, { jsonrpc: '2.0', id: payload.id ?? null, result: {} });
      }

      if (workspaceId === 'ws-weird-health' && payload?.method === 'tools/call') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload.id ?? null,
          result: { structuredContent: { status: 'screaming' }, isError: false },
        });
      }

      if (typeof workspaceId === 'string'
        && workspaceId.startsWith('ws-health-')
        && payload?.method === 'tools/call') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload.id ?? null,
          result: {
            structuredContent: { status: workspaceId.slice('ws-health-'.length) },
            isError: false,
          },
        });
      }

      if (workspaceId === 'ws-no-health-tool' && payload?.method === 'tools/list') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload.id ?? null,
          result: {
            tools: READ_ONLY_TOOLS
              .filter((name) => name !== 'kdo_testing_health')
              .map((name) => ({ name, inputSchema: { type: 'object' } })),
          },
        });
      }

      if (payload?.method === 'initialize') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload.id ?? null,
          result: {
            protocolVersion: '2025-06-18',
            capabilities: { tools: {} },
            serverInfo: { name: 'kdo-system-testing', version: 'test' },
          },
        });
      }
      if (payload?.method === 'tools/list') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload.id ?? null,
          result: {
            tools: [...READ_ONLY_TOOLS, ...EXCLUDED_TOOLS].map((name) => ({
              name,
              description: `Tool ${name}`,
              inputSchema: { type: 'object', properties: {}, additionalProperties: false },
            })),
          },
        });
      }
      if (payload?.method === 'tools/call') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload.id ?? null,
          result: {
            content: [{ type: 'text', text: 'healthy' }],
            structuredContent: { status: 'ok', reason: 'healthy' },
            isError: false,
          },
        });
      }
      return writeJson(res, 200, { jsonrpc: '2.0', id: payload?.id ?? null, result: {} });
    });
  });
  const upstreamPort = await listen(upstreamServer);

  process.env.PYTHON_CORE_BASE_URL = `http://127.0.0.1:${upstreamPort}`;
  ({ createApp } = require('../../src/app'));
  config = require('../../src/config');
  kdoMcpRateLimit = require('../../src/services/kdoMcpRateLimit');
  gatewayServer = http.createServer(createApp());
  gatewayPort = await listen(gatewayServer);
});

test.after(async () => {
  kdoMcpRateLimit.__resetStoreForTests();
  if (gatewayServer) {
    gatewayServer.closeAllConnections?.();
    await new Promise((resolve) => gatewayServer.close(resolve));
  }
  if (upstreamServer) {
    upstreamServer.closeAllConnections?.();
    await new Promise((resolve) => upstreamServer.close(resolve));
  }
});

let rateHits = 1;
let rateStoreReady = true;
test.beforeEach(() => {
  upstreamRequests.length = 0;
  rateHits = 1;
  rateStoreReady = true;
  kdoMcpRateLimit.__setStoreForTests({
    isReady: () => rateStoreReady,
    increment: async () => ({
      totalHits: rateHits,
      resetTime: new Date(Date.now() + 60_000),
    }),
  });
});

function token({
  role = 'operator',
  workspaceId = 'ws-a',
  sub = 'actor-a',
  principalType = 'human',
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

function post({ auth = true, tokenOptions, headers = {}, body, path = SMOKE_PATH } = {}) {
  return request(gatewayPort, {
    method: 'POST',
    path,
    headers: {
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      ...(auth ? { authorization: `Bearer ${token(tokenOptions)}` } : {}),
      ...headers,
    },
    body,
  });
}

// Sends a real chunked request (no Content-Length) so the parser path for
// non-JSON content types and streaming bodies is exercised.
function chunkedPost({ tokenOptions, contentType = 'text/plain', chunks = [], auth = true } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: gatewayPort,
      method: 'POST',
      path: SMOKE_PATH,
      headers: {
        'content-type': contentType,
        'transfer-encoding': 'chunked',
        ...(auth ? { authorization: `Bearer ${token(tokenOptions)}` } : {}),
      },
    }, (res) => {
      let raw = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { raw += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = raw ? JSON.parse(raw) : null; } catch { json = null; }
        resolve({ status: res.statusCode, headers: res.headers, body: json, raw });
      });
    });
    req.once('error', reject);
    for (const chunk of chunks) req.write(chunk);
    req.end();
  });
}

test('successful handshake exercises initialize, tools/list and the read-only health tool over the signed path', async () => {
  const res = await post();

  assert.equal(res.status, 200);
  assert.equal(res.body.ok, true);
  assert.equal(res.body.readOnly, true);
  assert.equal(res.body.workspaceId, 'ws-a');
  assert.equal(res.body.protocolVersion, '2025-06-18');
  assert.equal(res.body.expectedProtocolVersion, '2025-06-18');
  assert.deepEqual(res.body.tools, READ_ONLY_TOOLS);
  assert.equal(res.body.toolCount, READ_ONLY_TOOLS.length);
  assert.deepEqual(res.body.health, {
    status: 'ok',
    state: 'healthy',
    healthy: true,
    reason: 'healthy',
  });
  assert.equal(res.body.transportOk, true);
  assert.equal(res.body.steps.initialize.ok, true);
  assert.equal(res.body.steps.toolsList.ok, true);
  assert.equal(res.body.steps.health.ok, true);

  // Exactly three bounded read-only calls over the same forwarding path.
  assert.equal(upstreamRequests.length, 3);
  assert.deepEqual(upstreamRequests.map((r) => r.payload.method), ['initialize', 'tools/list', 'tools/call']);
  assert.equal(upstreamRequests[2].payload.params.name, 'kdo_testing_health');
  assert.deepEqual(upstreamRequests[2].payload.params.arguments, {});

  for (const forwarded of upstreamRequests) {
    assert.equal(forwarded.url, '/api/v1/kdo/system-testing/mcp');
    assert.equal(forwarded.headers.authorization, `Bearer ${MCP_TOKEN}`);
    assert.equal(forwarded.headers['x-kdo-mcp-tenant-id'], 'tenant-a');
    assert.equal(forwarded.headers['x-kdo-mcp-workspace-id'], 'ws-a');
    assert.equal(forwarded.headers['x-kdo-mcp-actor-id'], 'actor-a');
    assert.equal(forwarded.headers['x-kdo-mcp-role'], 'viewer');
    assert.equal(forwarded.headers['x-kdo-mcp-scopes'], 'kdo.testing.read');
    assert.equal(forwarded.headers['x-kdo-mcp-signature'], forwarded.expectedSignature);
    assert.equal(forwarded.timestampFresh, true);
  }

  // Excluded/open-world tools are filtered out before the caller can see them.
  assert.equal(res.body.steps.toolsList.excludedFiltered, EXCLUDED_TOOLS.length);
  for (const excluded of EXCLUDED_TOOLS) {
    assert.equal(res.body.tools.includes(excluded), false);
  }

  // Sanitized output only: no credentials, signatures, nonces or upstream host.
  const secrets = [
    MCP_TOKEN,
    MCP_SECRET,
    '127.0.0.1',
    upstreamRequests[0].headers['x-kdo-mcp-signature'],
    upstreamRequests[0].headers['x-kdo-mcp-nonce'],
  ];
  for (const secret of secrets) {
    assert.equal(res.raw.includes(secret), false, `response leaked ${secret}`);
  }
});

test('each smoke call uses a fresh nonce and signature', async () => {
  await post();
  assert.equal(upstreamRequests.length, 3);
  const nonces = new Set(upstreamRequests.map((r) => r.headers['x-kdo-mcp-nonce']));
  const signatures = new Set(upstreamRequests.map((r) => r.headers['x-kdo-mcp-signature']));
  assert.equal(nonces.size, 3);
  assert.equal(signatures.size, 3);
  for (const nonce of nonces) assert.match(nonce, /^[0-9a-f]{64}$/);
});

test('the smoke test requires an operator or admin role, not a read-only viewer', async () => {
  const viewer = await post({ tokenOptions: { role: 'viewer' } });
  assert.equal(viewer.status, 403);
  assert.equal(viewer.body.error.code, 'FORBIDDEN');
  assert.equal(upstreamRequests.length, 0);

  // Machine/species roles are not human workspace operators or admins.
  const machine = await post({ tokenOptions: { role: 'species' } });
  assert.equal(machine.status, 403);
  assert.equal(machine.body.error.code, 'FORBIDDEN');
  assert.equal(upstreamRequests.length, 0);

  const operator = await post({ tokenOptions: { role: 'operator' } });
  assert.equal(operator.status, 200);
  assert.equal(operator.body.ok, true);

  const admin = await post({ tokenOptions: { role: 'admin' } });
  assert.equal(admin.status, 200);
  assert.equal(admin.body.ok, true);

  // Owner is above admin in the canonical hierarchy and also passes.
  const owner = await post({ tokenOptions: { role: 'owner' } });
  assert.equal(owner.status, 200);
  assert.equal(owner.body.ok, true);
});

test('missing authentication is rejected before any upstream call', async () => {
  const res = await post({ auth: false });
  assert.equal(res.status, 401);
  assert.equal(res.body.error.code, 'UNAUTHORIZED');
  assert.equal(upstreamRequests.length, 0);
});

test('an invalid bearer token is rejected before any upstream call', async () => {
  const res = await post({ headers: { authorization: 'Bearer not-a-valid-jwt' } });
  assert.equal(res.status, 401);
  assert.equal(upstreamRequests.length, 0);
});

test('an active workspace is required', async () => {
  const res = await post({ tokenOptions: { omitWorkspace: true } });
  assert.equal(res.status, 403);
  assert.equal(res.body.error.code, 'FORBIDDEN');
  assert.equal(upstreamRequests.length, 0);
});

test('an unmapped workspace fails closed without a trusted tenant', async () => {
  const res = await post({ tokenOptions: { workspaceId: 'ws-unmapped' } });
  assert.equal(res.status, 503);
  assert.equal(res.body.error.code, 'KDO_MCP_TENANT_NOT_CONFIGURED');
  assert.equal(upstreamRequests.length, 0);
});

test('the platform workspace is never exposed to the smoke test', async () => {
  const res = await post({ tokenOptions: { workspaceId: 'platform' } });
  assert.equal(res.status, 403);
  assert.equal(upstreamRequests.length, 0);
});

test('caller-supplied identity headers, query parameters and bodies are rejected', async () => {
  for (const [name, value] of [
    ['x-kdo-mcp-actor-id', 'attacker'],
    ['x-kdo-mcp-tenant-id', 'attacker'],
    ['x-kdo-mcp-signature', 'attacker'],
    ['x-workspace-id', 'ws-401'],
    ['x-api-key', 'attacker'],
    ['x-user-id', 'attacker'],
  ]) {
    const res = await post({ headers: { [name]: value } });
    assert.equal(res.status, 403, `header ${name} was not rejected`);
    assert.equal(upstreamRequests.length, 0, `header ${name} reached upstream`);
  }

  const query = await post({ path: `${SMOKE_PATH}?workspace_id=ws-a` });
  assert.equal(query.status, 400);
  assert.equal(upstreamRequests.length, 0);

  const body = await post({ body: JSON.stringify({ role: 'owner' }) });
  assert.equal(body.status, 400);
  assert.equal(upstreamRequests.length, 0);
});

test('an upstream auth rejection is reported as a sanitized failure without leaking anything', async () => {
  const res = await post({ tokenOptions: { workspaceId: 'ws-401' } });

  assert.equal(res.status, 200);
  assert.equal(res.body.ok, false);
  assert.equal(res.body.steps.initialize.reason, 'upstream_auth_rejected');
  assert.equal(res.body.steps.toolsList.reason, 'upstream_auth_rejected');
  assert.equal(res.body.steps.health.reason, 'upstream_auth_rejected');
  assert.equal(res.body.tools.length, 0);
  assert.deepEqual(res.body.health, { status: null, state: null, healthy: false, reason: null });

  assert.equal(res.raw.includes(MCP_TOKEN), false);
  assert.equal(res.raw.includes(MCP_SECRET), false);
  assert.equal(res.raw.includes('rejected by backend'), false);
  assert.equal(res.raw.includes('127.0.0.1'), false);
});

test('a backend timeout fails closed with a sanitized timeout reason', async () => {
  const res = await post({ tokenOptions: { workspaceId: 'ws-timeout' } });

  assert.equal(res.status, 200);
  assert.equal(res.body.ok, false);
  assert.equal(res.body.steps.initialize.reason, 'KDO_MCP_UPSTREAM_TIMEOUT');
  assert.equal(res.body.steps.toolsList.reason, 'KDO_MCP_UPSTREAM_TIMEOUT');
  assert.equal(res.body.steps.health.reason, 'KDO_MCP_UPSTREAM_TIMEOUT');

  assert.equal(res.raw.includes(MCP_TOKEN), false);
  assert.equal(res.raw.includes(MCP_SECRET), false);
  assert.equal(res.raw.includes('127.0.0.1'), false);
});

test('an upstream JSON-RPC error and a non-JSON response are reported without echoing payloads', async () => {
  const jsonError = await post({ tokenOptions: { workspaceId: 'ws-json-error' } });
  assert.equal(jsonError.status, 200);
  assert.equal(jsonError.body.ok, false);
  assert.equal(jsonError.body.steps.initialize.reason, 'jsonrpc_error');
  assert.equal(jsonError.body.steps.initialize.errorCode, -32002);
  assert.equal(jsonError.raw.includes('scope_exceeds_role_authority'), false);

  const badJson = await post({ tokenOptions: { workspaceId: 'ws-badjson' } });
  assert.equal(badJson.status, 200);
  assert.equal(badJson.body.ok, false);
  assert.equal(badJson.body.steps.toolsList.reason, 'upstream_schema_invalid');
  assert.equal(badJson.raw.includes('not json'), false);
});

test('gateway rate limiting fails closed when exhausted or when the shared store is unavailable', async () => {
  rateHits = 101;
  const limited = await post();
  assert.equal(limited.status, 429);
  assert.equal(limited.body.error.code, 'KDO_MCP_RATE_LIMITED');
  assert.ok(Number(limited.headers['retry-after']) >= 1);
  assert.equal(upstreamRequests.length, 0);

  rateHits = 1;
  rateStoreReady = false;
  const unavailable = await post();
  assert.equal(unavailable.status, 503);
  assert.equal(unavailable.body.error.code, 'KDO_MCP_RATE_LIMITER_UNAVAILABLE');
  assert.equal(upstreamRequests.length, 0);
});

test('the smoke endpoint is POST-only', async () => {
  const res = await request(gatewayPort, {
    method: 'GET',
    path: SMOKE_PATH,
    headers: { authorization: `Bearer ${token()}` },
  });
  assert.equal(res.status, 405);
  assert.equal(res.body.error.code, 'KDO_MCP_SMOKE_METHOD_NOT_ALLOWED');
  assert.equal(upstreamRequests.length, 0);
});

test('the smoke endpoint never runs on a request body and mirrors the bridge marker', async () => {
  const res = await post();
  assert.equal(res.headers['x-kcpg-kdo-mcp-bridge'], 'read-only-v1');
  assert.equal(res.headers['cache-control'], 'no-store');
});

test('a free-form or connection-shaped health reason is dropped instead of echoed', async () => {
  const res = await post({ tokenOptions: { workspaceId: 'ws-unsafe' } });

  assert.equal(res.status, 200);
  assert.equal(res.body.ok, true);
  assert.deepEqual(res.body.health, { status: 'ok', state: 'healthy', healthy: true, reason: null });
  assert.equal(res.raw.includes('postgres://'), false);
  assert.equal(res.raw.includes('leaked-secret'), false);
});

test('an unmatched smoke subpath cannot fall through to the system-testing BFF', async () => {
  const res = await post({ path: `${SMOKE_PATH}/unexpected` });
  assert.equal(res.status, 404);
  assert.equal(res.body.error.code, 'KDO_MCP_SMOKE_ROUTE_NOT_FOUND');
  assert.equal(upstreamRequests.length, 0);
});

test('any supplied request body is rejected while a bodyless request is preserved', async () => {
  const cases = [
    { name: 'empty array', body: '[]', contentType: 'application/json' },
    { name: 'non-empty array', body: '[1]', contentType: 'application/json' },
    { name: 'empty object', body: '{}', contentType: 'application/json' },
    { name: 'non-empty object', body: '{"x":1}', contentType: 'application/json' },
    { name: 'json string primitive', body: '"hello"', contentType: 'application/json' },
    { name: 'json number primitive', body: '123', contentType: 'application/json' },
    { name: 'plain text body', body: 'hello', contentType: 'text/plain' },
  ];

  for (const item of cases) {
    const res = await post({ body: item.body, headers: { 'content-type': item.contentType } });
    assert.equal(res.status, 400, `${item.name} was not rejected`);
    assert.equal(upstreamRequests.length, 0, `${item.name} reached upstream`);
  }

  upstreamRequests.length = 0;
  const bodyless = await post();
  assert.equal(bodyless.status, 200);
  assert.equal(bodyless.body.ok, true);
  assert.equal(upstreamRequests.length, 3);
});

test('chunked requests without Content-Length are rejected', async () => {
  const text = await chunkedPost({ contentType: 'text/plain', chunks: ['hello'] });
  assert.equal(text.status, 400);
  assert.equal(text.body.error.code, 'KDO_MCP_SMOKE_BODY_NOT_ACCEPTED');
  assert.equal(upstreamRequests.length, 0);

  const json = await chunkedPost({ contentType: 'application/json', chunks: ['[1]'] });
  assert.equal(json.status, 400);
  assert.equal(json.body.error.code, 'KDO_MCP_SMOKE_BODY_NOT_ACCEPTED');
  assert.equal(upstreamRequests.length, 0);

  // Any Transfer-Encoding is rejected, including an empty chunked stream.
  const empty = await chunkedPost({ contentType: 'text/plain', chunks: [] });
  assert.equal(empty.status, 400);
  assert.equal(empty.body.error.code, 'KDO_MCP_SMOKE_BODY_NOT_ACCEPTED');
  assert.equal(upstreamRequests.length, 0);

  // A genuinely bodyless request (no Transfer-Encoding, no bytes) still works.
  const bodyless = await post();
  assert.equal(bodyless.status, 200);
  assert.equal(bodyless.body.ok, true);
  assert.equal(upstreamRequests.length, 3);
});

test('reported health state is explicit and drives the overall result', async () => {
  const healthy = await post({ tokenOptions: { workspaceId: 'ws-health-healthy' } });
  assert.equal(healthy.status, 200);
  assert.equal(healthy.body.ok, true);
  assert.equal(healthy.body.transportOk, true);
  assert.equal(healthy.body.steps.health.ok, true);
  assert.deepEqual(healthy.body.health, {
    status: 'healthy',
    state: 'healthy',
    healthy: true,
    reason: null,
  });

  const degraded = [
    ['ws-health-degraded', 'degraded'],
    ['ws-health-warning', 'warning'],
    ['ws-health-unknown', 'unknown'],
  ];
  for (const [workspaceId, status] of degraded) {
    const res = await post({ tokenOptions: { workspaceId } });
    assert.equal(res.status, 200);
    assert.equal(res.body.ok, false, `${status} must not report ok`);
    assert.equal(res.body.transportOk, true, `${status} still completes transport`);
    assert.equal(res.body.steps.health.ok, true, `${status} is a successful tool call`);
    assert.deepEqual(res.body.health, {
      status,
      state: 'degraded',
      healthy: false,
      reason: null,
    });
  }

  const unhealthy = [
    ['ws-health-error', 'error'],
    ['ws-health-down', 'down'],
    ['ws-health-critical', 'critical'],
  ];
  for (const [workspaceId, status] of unhealthy) {
    const res = await post({ tokenOptions: { workspaceId } });
    assert.equal(res.status, 200);
    assert.equal(res.body.ok, false, `${status} must not report ok`);
    assert.equal(res.body.transportOk, true, `${status} still completes transport`);
    assert.equal(res.body.steps.health.ok, true, `${status} is a successful tool call`);
    assert.deepEqual(res.body.health, {
      status,
      state: 'unhealthy',
      healthy: false,
      reason: null,
    });
  }
});

test('initialize requires the exact expected protocol version', async () => {
  const missing = await post({ tokenOptions: { workspaceId: 'ws-no-version' } });
  assert.equal(missing.status, 200);
  assert.equal(missing.body.ok, false);
  assert.equal(missing.body.steps.initialize.ok, false);
  assert.equal(missing.body.steps.initialize.reason, 'protocol_version_missing');
  assert.equal(missing.body.protocolVersion, null);
  // The other two steps still succeed; failure is isolated to initialize.
  assert.equal(missing.body.steps.toolsList.ok, true);
  assert.equal(missing.body.steps.health.ok, true);

  const mismatch = await post({ tokenOptions: { workspaceId: 'ws-bad-version' } });
  assert.equal(mismatch.status, 200);
  assert.equal(mismatch.body.ok, false);
  assert.equal(mismatch.body.steps.initialize.ok, false);
  assert.equal(mismatch.body.steps.initialize.reason, 'protocol_version_mismatch');
  assert.equal(mismatch.body.steps.initialize.protocolVersion, '1999-01-01');
  assert.equal(mismatch.body.expectedProtocolVersion, '2025-06-18');
  assert.equal(mismatch.body.protocolVersion, null);
});

test('the health call requires a recognized non-empty status to count as success', async () => {
  const empty = await post({ tokenOptions: { workspaceId: 'ws-empty-health' } });
  assert.equal(empty.status, 200);
  assert.equal(empty.body.ok, false);
  assert.equal(empty.body.steps.health.ok, false);
  assert.equal(empty.body.steps.health.reason, 'health_status_missing');
  assert.deepEqual(empty.body.health, { status: null, state: null, healthy: false, reason: null });
  assert.equal(empty.body.steps.initialize.ok, true);
  assert.equal(empty.body.steps.toolsList.ok, true);

  const unrecognized = await post({ tokenOptions: { workspaceId: 'ws-weird-health' } });
  assert.equal(unrecognized.status, 200);
  assert.equal(unrecognized.body.ok, false);
  assert.equal(unrecognized.body.steps.health.ok, false);
  assert.equal(unrecognized.body.steps.health.reason, 'health_status_unrecognized');
  assert.deepEqual(unrecognized.body.health, { status: 'screaming', state: null, healthy: false, reason: null });
});

test('tools/list must advertise the read-only health tool', async () => {
  const res = await post({ tokenOptions: { workspaceId: 'ws-no-health-tool' } });
  assert.equal(res.status, 200);
  assert.equal(res.body.ok, false);
  assert.equal(res.body.steps.toolsList.ok, false);
  assert.equal(res.body.steps.toolsList.reason, 'health_tool_not_advertised');
  assert.equal(res.body.tools.includes('kdo_testing_health'), false);
  assert.equal(res.body.steps.initialize.ok, true);
  assert.equal(res.body.steps.health.ok, true);
});
