'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

const MCP_TOKEN = 'test-kdo-mcp-bearer-token-which-is-long-enough';
const MCP_SECRET = 'test-kdo-mcp-signing-secret-which-is-long-enough';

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
  'ws-b': 'tenant-b',
  'ws-timeout': 'tenant-timeout',
  'ws-oversize': 'tenant-oversize',
  'ws-503': 'tenant-503',
  'ws-401': 'tenant-401',
  'ws-malformed': 'tenant-malformed',
  'ws-json-error': 'tenant-json-error',
});
process.env.KDO_SYSTEM_TESTING_MCP_UPSTREAM_TIMEOUT_MS = '400';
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

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function request(port, { method = 'POST', path = '/api/v1/system-testing/mcp', headers = {}, body } = {}) {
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
      const tenantId = headers['x-kdo-mcp-tenant-id'];
      const workspaceId = headers['x-kdo-mcp-workspace-id'];
      const actorId = headers['x-kdo-mcp-actor-id'];
      const role = headers['x-kdo-mcp-role'];
      const scopes = headers['x-kdo-mcp-scopes'];
      const timestamp = headers['x-kdo-mcp-timestamp'];
      const nonce = headers['x-kdo-mcp-nonce'];
      const signature = headers['x-kdo-mcp-signature'];
      const canonical = [tenantId, workspaceId, actorId, role, scopes, timestamp, nonce].join('|');
      const expectedSignature = crypto.createHmac('sha256', MCP_SECRET).update(canonical).digest('hex');
      const timestampFresh = Number.isFinite(Number(timestamp))
        && Math.abs(Date.now() - Number(timestamp)) < 300_000;

      upstreamRequests.push({
        method: req.method,
        url: req.url,
        headers,
        payload,
        raw,
        canonical,
        expectedSignature,
        timestampFresh,
      });

      if (headers.authorization !== `Bearer ${MCP_TOKEN}` || signature !== expectedSignature || !timestampFresh) {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload?.id ?? null,
          error: { code: -32001, message: 'invalid_identity_signature' },
        });
      }

      if (workspaceId === 'ws-timeout') {
        setTimeout(() => {
          if (!res.writableEnded && !res.destroyed) {
            writeJson(res, 200, { jsonrpc: '2.0', id: payload?.id ?? null, result: {} });
          }
        }, 1_000);
        return;
      }
      if (workspaceId === 'ws-oversize') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload?.id ?? null,
          result: { blob: 'x'.repeat(200_000) },
        });
      }
      if (workspaceId === 'ws-503') return writeJson(res, 503, { detail: 'unavailable' });
      if (workspaceId === 'ws-401') return writeJson(res, 401, { detail: 'rejected' });
      if (workspaceId === 'ws-malformed') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        return res.end('not json');
      }
      if (workspaceId === 'ws-json-error') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload?.id ?? null,
          error: { code: -32002, message: 'scope_exceeds_role_authority' },
        });
      }
      if (payload?.method === 'notifications/initialized') {
        res.writeHead(202);
        return res.end();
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
            content: [{ type: 'text', text: 'ok' }],
            structuredContent: {
              tool: payload.params?.name,
              tenant_id: tenantId,
              workspace_id: workspaceId,
              actor_id: actorId,
              role,
              scopes,
            },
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
  role = 'viewer',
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

function post(payload, {
  auth = true,
  tokenOptions,
  headers = {},
  rawBody,
  path = '/api/v1/system-testing/mcp',
} = {}) {
  const body = rawBody !== undefined ? rawBody : JSON.stringify(payload);
  return request(gatewayPort, {
    method: 'POST',
    path,
    headers: {
      'content-type': 'application/json',
      ...(auth ? { authorization: `Bearer ${token(tokenOptions)}` } : {}),
      ...headers,
    },
    body,
  });
}

function toolsCall(name, extra = {}) {
  return {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name, arguments: {}, ...extra },
  };
}

test('unauthenticated and invalid-token MCP requests are rejected before forwarding', async () => {
  const unauthenticated = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, { auth: false });
  assert.equal(unauthenticated.status, 401);
  assert.equal(unauthenticated.body.error.code, 'UNAUTHORIZED');
  assert.equal(upstreamRequests.length, 0);

  const invalid = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    headers: { authorization: 'Bearer not-a-valid-jwt' },
  });
  assert.equal(invalid.status, 401);
  assert.equal(upstreamRequests.length, 0);
});

test('an active workspace is required', async () => {
  const res = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { omitWorkspace: true },
  });
  assert.equal(res.status, 403);
  assert.equal(res.body.error.code, 'FORBIDDEN');
  assert.equal(upstreamRequests.length, 0);
});

test('caller-supplied workspace, MCP identity headers and body identity are rejected', async () => {
  const workspaceHeader = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    headers: { 'x-workspace-id': 'ws-b' },
  });
  assert.equal(workspaceHeader.status, 403);
  assert.equal(upstreamRequests.length, 0);

  for (const header of [
    'x-kdo-mcp-tenant-id',
    'x-kdo-mcp-workspace-id',
    'x-kdo-mcp-actor-id',
    'x-kdo-mcp-role',
    'x-kdo-mcp-scopes',
    'x-kdo-mcp-signature',
    'x-kcpg-context-signature',
    'x-user-id',
  ]) {
    const res = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
      headers: { [header]: 'attacker-value' },
    });
    assert.equal(res.status, 403, `header ${header} was not rejected`);
    assert.equal(upstreamRequests.length, 0, `header ${header} reached upstream`);
  }

  const bodyIdentity = await post({
    jsonrpc: '2.0',
    id: 1,
    method: 'ping',
    workspace_id: 'ws-b',
  });
  assert.equal(bodyIdentity.status, 400);
  assert.equal(upstreamRequests.length, 0);
});

test('an unmapped workspace fails closed without a trusted tenant', async () => {
  const res = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-unmapped' },
  });
  assert.equal(res.status, 503);
  assert.equal(res.body.error.code, 'KDO_MCP_TENANT_NOT_CONFIGURED');
  assert.equal(upstreamRequests.length, 0);
});

test('inherited object property names are never treated as tenant mappings', async () => {
  for (const workspaceId of ['toString', 'constructor', 'hasOwnProperty']) {
    const res = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
      tokenOptions: { workspaceId },
    });
    assert.equal(res.status, 503, `workspace ${workspaceId} was not rejected`);
    assert.equal(res.body.error.code, 'KDO_MCP_TENANT_NOT_CONFIGURED');
    assert.equal(upstreamRequests.length, 0);
  }
});

test('a valid request is signed with the exact backend canonical string and forwarded once', async () => {
  const payload = { jsonrpc: '2.0', id: 7, method: 'initialize' };
  const res = await post(payload);
  assert.equal(res.status, 200);
  assert.deepEqual(res.body, { jsonrpc: '2.0', id: 7, result: {} });
  assert.equal(upstreamRequests.length, 1);

  const forwarded = upstreamRequests[0];
  assert.equal(forwarded.method, 'POST');
  assert.equal(forwarded.url, '/api/v1/kdo/system-testing/mcp');
  assert.deepEqual(forwarded.payload, payload);
  assert.equal(forwarded.headers.authorization, `Bearer ${MCP_TOKEN}`);
  assert.equal(forwarded.headers['x-kdo-mcp-tenant-id'], 'tenant-a');
  assert.equal(forwarded.headers['x-kdo-mcp-workspace-id'], 'ws-a');
  assert.equal(forwarded.headers['x-kdo-mcp-actor-id'], 'actor-a');
  assert.equal(forwarded.headers['x-kdo-mcp-role'], 'viewer');
  assert.equal(forwarded.headers['x-kdo-mcp-scopes'], 'kdo.testing.read');
  assert.equal(forwarded.headers['x-kdo-mcp-signature'], forwarded.expectedSignature);
  assert.equal(forwarded.timestampFresh, true);
  assert.equal(forwarded.headers['x-api-key'], undefined);
  assert.equal(forwarded.headers['x-kcpg-context-signature'], undefined);
  assert.equal(forwarded.headers['x-user-id'], undefined);
});

test('role is forced to viewer and scopes to the backend read scope even for an owner session', async () => {
  const res = await post(toolsCall('kdo_testing_health'), {
    tokenOptions: { role: 'owner', sub: 'owner-actor', workspaceId: 'ws-b' },
  });
  assert.equal(res.status, 200);
  assert.equal(upstreamRequests.length, 1);
  const forwarded = upstreamRequests[0];
  assert.equal(forwarded.headers['x-kdo-mcp-role'], 'viewer');
  assert.equal(forwarded.headers['x-kdo-mcp-scopes'], 'kdo.testing.read');
  assert.equal(forwarded.headers['x-kdo-mcp-actor-id'], 'owner-actor');
  assert.equal(forwarded.headers['x-kdo-mcp-workspace-id'], 'ws-b');
  assert.equal(forwarded.headers['x-kdo-mcp-tenant-id'], 'tenant-b');
  assert.equal(forwarded.headers['x-kdo-mcp-signature'], forwarded.expectedSignature);
});

test('tools/list is filtered to the read-only allowlist so remote agents never see excluded tools', async () => {
  const res = await post({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.equal(res.status, 200);
  assert.equal(upstreamRequests.length, 1);
  assert.deepEqual(res.body.result.tools.map((tool) => tool.name), READ_ONLY_TOOLS);
  for (const excluded of EXCLUDED_TOOLS) {
    assert.equal(res.body.result.tools.some((tool) => tool.name === excluded), false);
  }
});

test('an allowed tools/call is forwarded and its JSON-RPC result is preserved', async () => {
  const res = await post(toolsCall('kdo_testing_health'));
  assert.equal(res.status, 200);
  assert.equal(upstreamRequests.length, 1);
  assert.equal(res.body.result.structuredContent.tool, 'kdo_testing_health');
  assert.equal(res.body.result.structuredContent.tenant_id, 'tenant-a');
  assert.equal(res.body.result.structuredContent.workspace_id, 'ws-a');
  assert.equal(res.body.result.structuredContent.actor_id, 'actor-a');
  assert.equal(res.body.result.structuredContent.role, 'viewer');
  assert.equal(res.body.result.structuredContent.scopes, 'kdo.testing.read');
});

test('every excluded mutation or open-world tool is rejected at the gateway before forwarding', async () => {
  for (const name of EXCLUDED_TOOLS) {
    const res = await post(toolsCall(name));
    assert.equal(res.status, 200, `tool ${name} should receive a JSON-RPC policy error`);
    assert.equal(res.body.error.code, -32601, `tool ${name} should be rejected`);
    assert.equal(res.body.error.message, 'tool_not_allowed');
    assert.equal(upstreamRequests.length, 0, `tool ${name} reached upstream`);
  }
});

test('an unknown tool is rejected at the gateway before forwarding', async () => {
  const res = await post(toolsCall('kdo_testing_unknown_tool'));
  assert.equal(res.status, 200);
  assert.equal(res.body.error.code, -32601);
  assert.equal(res.body.error.message, 'tool_not_allowed');
  assert.equal(upstreamRequests.length, 0);
});

test('unsupported MCP methods and batch requests are rejected before forwarding', async () => {
  for (const method of ['resources/list', 'prompts/list', 'logging/setLevel', 'completion/complete']) {
    const res = await post({ jsonrpc: '2.0', id: 1, method });
    assert.equal(res.status, 200);
    assert.equal(res.body.error.code, -32601);
    assert.equal(upstreamRequests.length, 0);
  }

  const batch = await post([
    { jsonrpc: '2.0', id: 1, method: 'ping' },
    { jsonrpc: '2.0', id: 2, method: 'ping' },
  ]);
  assert.equal(batch.status, 200);
  assert.equal(batch.body.error.code, -32600);
  assert.equal(upstreamRequests.length, 0);

  const wrongVersion = await post({ jsonrpc: '1.0', id: 1, method: 'ping' });
  assert.equal(wrongVersion.status, 200);
  assert.equal(wrongVersion.body.error.code, -32600);
  assert.equal(upstreamRequests.length, 0);
});

test('notifications are signed, forwarded once and returned as an empty 202', async () => {
  const res = await post({ jsonrpc: '2.0', method: 'notifications/initialized' });
  assert.equal(res.status, 202);
  assert.equal(res.raw, '');
  assert.equal(upstreamRequests.length, 1);
  assert.equal(upstreamRequests[0].payload.method, 'notifications/initialized');
  assert.equal(upstreamRequests[0].headers['x-kdo-mcp-signature'], upstreamRequests[0].expectedSignature);
});

test('oversized requests are rejected before forwarding', async () => {
  const res = await post(null, {
    rawBody: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'ping',
      padding: 'x'.repeat(8_000),
    }),
  });
  assert.equal(res.status, 413);
  assert.equal(res.body.error.code, -32600);
  assert.equal(upstreamRequests.length, 0);
});

test('malformed JSON is rejected with a JSON-RPC parse error and never forwarded', async () => {
  const res = await post(null, { rawBody: '{"jsonrpc":"2.0",' });
  assert.equal(res.status, 400);
  assert.equal(res.body.error.code, -32700);
  assert.equal(res.body.error.message, 'parse_error');
  assert.equal(upstreamRequests.length, 0);
});

test('upstream timeout is sanitized and never leaks credentials', async () => {
  const res = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-timeout' },
  });
  assert.equal(res.status, 504);
  assert.equal(res.body.error.code, 'KDO_MCP_UPSTREAM_TIMEOUT');
  assert.equal(res.raw.includes(MCP_TOKEN), false);
  assert.equal(res.raw.includes(MCP_SECRET), false);
  assert.equal(res.raw.includes('127.0.0.1'), false);
});

test('upstream 5xx, upstream auth rejection and non-JSON responses are sanitized', async () => {
  const unavailable = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-503' },
  });
  assert.equal(unavailable.status, 502);
  assert.equal(unavailable.body.error.code, 'KDO_MCP_UPSTREAM_ERROR');
  assert.equal(unavailable.raw.includes(MCP_TOKEN), false);
  assert.equal(unavailable.raw.includes(MCP_SECRET), false);

  const authRejected = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-401' },
  });
  assert.equal(authRejected.status, 502);
  assert.equal(authRejected.body.error.code, 'KDO_MCP_UPSTREAM_AUTH_FAILED');

  const malformed = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-malformed' },
  });
  assert.equal(malformed.status, 502);
  assert.equal(malformed.body.error.code, 'KDO_MCP_UPSTREAM_SCHEMA_INVALID');
});

test('an oversized upstream response is refused without echoing the body', async () => {
  const res = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-oversize' },
  });
  assert.equal(res.status, 502);
  assert.match(res.body.error.code, /^KDO_MCP_UPSTREAM_/);
  assert.equal(res.raw.includes('xxxxxxxxxx'), false);
});

test('backend JSON-RPC errors keep HTTP 200 and their exact code and message', async () => {
  const res = await post({ jsonrpc: '2.0', id: 9, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-json-error' },
  });
  assert.equal(res.status, 200);
  assert.equal(res.body.id, 9);
  assert.equal(res.body.error.code, -32002);
  assert.equal(res.body.error.message, 'scope_exceeds_role_authority');
});

test('gateway rate limiting fails closed on exhaustion and on an unavailable store', async () => {
  rateHits = 101;
  const limited = await post({ jsonrpc: '2.0', id: 1, method: 'ping' });
  assert.equal(limited.status, 429);
  assert.equal(limited.body.error.code, 'KDO_MCP_RATE_LIMITED');
  assert.ok(Number(limited.headers['retry-after']) >= 1);
  assert.equal(upstreamRequests.length, 0);

  rateStoreReady = false;
  const unavailable = await post({ jsonrpc: '2.0', id: 1, method: 'ping' });
  assert.equal(unavailable.status, 503);
  assert.equal(unavailable.body.error.code, 'KDO_MCP_RATE_LIMITER_UNAVAILABLE');
  assert.equal(upstreamRequests.length, 0);
});

test('each request uses a fresh nonce and a current timestamp', async () => {
  await post({ jsonrpc: '2.0', id: 1, method: 'ping' });
  await post({ jsonrpc: '2.0', id: 2, method: 'ping' });
  assert.equal(upstreamRequests.length, 2);
  const first = upstreamRequests[0].headers;
  const second = upstreamRequests[1].headers;
  assert.match(first['x-kdo-mcp-nonce'], /^[0-9a-f]{64}$/);
  assert.match(second['x-kdo-mcp-nonce'], /^[0-9a-f]{64}$/);
  assert.notEqual(first['x-kdo-mcp-nonce'], second['x-kdo-mcp-nonce']);
  assert.ok(Math.abs(Date.now() - Number(first['x-kdo-mcp-timestamp'])) < 5_000);
  assert.ok(Math.abs(Date.now() - Number(second['x-kdo-mcp-timestamp'])) < 5_000);
});
