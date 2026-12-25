'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

const DIRECTOR_TOKEN = 'test-director-mcp-bearer-token-long-enough';
const CONTEXT_SECRET = 'test-context-signing-secret-long-enough';

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.CORS_ORIGINS = 'http://localhost:5173';
process.env.PYTHON_SERVICE_TOKEN = 'test-internal-service-token';
process.env.KCPG_CONTEXT_SIGNING_SECRET = CONTEXT_SECRET;
process.env.RATE_LIMIT_MAX = '1000';
process.env.KDO_DIRECTOR_MCP_ENABLED = 'true';
process.env.KDO_DIRECTOR_MCP_TOKEN = DIRECTOR_TOKEN;
process.env.KDO_DIRECTOR_MCP_WORKSPACES = JSON.stringify({
  'ws-a': 'tenant-a',
  'ws-b': 'tenant-b',
  'ws-timeout': 'tenant-timeout',
  'ws-oversize': 'tenant-oversize',
  'ws-503': 'tenant-503',
  'ws-401': 'tenant-401',
  'ws-404': 'tenant-404',
  'ws-malformed': 'tenant-malformed',
  'ws-json-error': 'tenant-json-error',
  'ws-429': 'tenant-429',
  'ws-413': 'tenant-413',
});
process.env.KDO_DIRECTOR_MCP_UPSTREAM_TIMEOUT_MS = '400';
process.env.KDO_DIRECTOR_MCP_MAX_REQUEST_BYTES = '4096';
process.env.KDO_DIRECTOR_MCP_MAX_RESPONSE_BYTES = '65536';
process.env.KDO_DIRECTOR_MCP_RATE_LIMIT_MAX = '100';
process.env.KDO_DIRECTOR_MCP_RATE_LIMIT_WINDOW_MS = '60000';

const MCP_PATH = '/api/v1/director/mcp';
const READ_TOOLS = [
  'director_list_missions',
  'director_mission_health',
  'director_task_status',
  'director_task_evidence',
  'director_list_proposals',
];
const MUTATION_TOOLS = [
  'director_status',
  'director_platform_state',
  'director_dispatch_task',
  'director_execute_mission',
  'director_admit_mission',
  'director_approve_proposal',
  'director_reject_proposal',
  'director_publish_handoff',
  'director_certify',
  'director_deploy',
  'director_recover',
  'director_unknown_tool',
];

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function request(port, { method = 'POST', path = MCP_PATH, headers = {}, body } = {}) {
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
let config;
let createApp;
let gatewayServer;
let upstreamServer;
let upstreamRequests;
let directorMcpRateLimit;

test.before(async () => {
  upstreamRequests = [];
  // Stand-in for the backend POST /director/mcp transport. It verifies the
  // exact KCPG signed context envelope the backend adapter verifies.
  upstreamServer = http.createServer((req, res) => {
    res.on('error', () => {});
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      let payload = null;
      try { payload = JSON.parse(raw || '{}'); } catch { /* leave null */ }
      const h = req.headers;
      const timestamp = h['x-kcpg-context-timestamp'];
      const requestId = h['x-kcpg-context-request-id'];
      const workspaceId = h['x-kcpg-context-workspace-id'];
      const actorId = h['x-kcpg-context-actor-id'];
      const role = h['x-kcpg-context-actor-role'];
      const signature = h['x-kcpg-context-signature'];
      const canonical = [timestamp, requestId, workspaceId, actorId, role].join('|');
      const expectedSignature = crypto.createHmac('sha256', CONTEXT_SECRET).update(canonical).digest('hex');
      const timestampFresh = Number.isFinite(Number(timestamp))
        && Math.abs(Date.now() - Number(timestamp)) < 300_000;

      upstreamRequests.push({
        method: req.method,
        url: req.url,
        headers: h,
        payload,
        raw,
        canonical,
        expectedSignature,
        timestampFresh,
      });

      if (h.authorization !== `Bearer ${DIRECTOR_TOKEN}` || signature !== expectedSignature
        || !timestampFresh || role !== 'viewer') {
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
      if (workspaceId === 'ws-404') return writeJson(res, 404, { detail: 'Director MCP bridge is disabled' });
      if (workspaceId === 'ws-429') {
        res.setHeader('Retry-After', '42');
        return writeJson(res, 429, { detail: 'rate limited' });
      }
      if (workspaceId === 'ws-413') return writeJson(res, 413, { detail: 'too large' });
      if (workspaceId === 'ws-malformed') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        return res.end('not json');
      }
      if (workspaceId === 'ws-json-error') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload?.id ?? null,
          error: { code: -32002, message: 'workspace_not_authorized_for_mcp' },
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
            tools: [...READ_TOOLS, ...MUTATION_TOOLS].map((name) => ({
              name,
              description: `Tool ${name}`,
              inputSchema: { type: 'object', properties: {}, additionalProperties: false },
              annotations: { readOnlyHint: true, openWorldHint: false },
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
              workspace_id: workspaceId,
              actor_id: actorId,
              role,
              read_only: true,
              execution_authority_granted: false,
              publish_authority_granted: false,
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
  directorMcpRateLimit = require('../../src/services/directorMcpRateLimit');
  gatewayServer = http.createServer(createApp());
  gatewayPort = await listen(gatewayServer);
});

test.after(async () => {
  directorMcpRateLimit.__resetStoreForTests();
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
  directorMcpRateLimit.__setStoreForTests({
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
  path = MCP_PATH,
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

test('unauthenticated and invalid-token requests are rejected before forwarding', async () => {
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

test('an active workspace is required and the platform scope is refused', async () => {
  const missing = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { omitWorkspace: true },
  });
  assert.equal(missing.status, 403);
  assert.equal(missing.body.error.code, 'FORBIDDEN');
  assert.equal(upstreamRequests.length, 0);

  const platform = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'platform' },
  });
  assert.equal(platform.status, 403);
  assert.equal(upstreamRequests.length, 0);
});

test('a machine/species identity is not a workspace viewer', async () => {
  const res = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { role: 'species', principalType: 'machine' },
  });
  assert.equal(res.status, 403);
  assert.equal(upstreamRequests.length, 0);
});

test('a session without control.read is refused by the session guard', () => {
  const { requireDirectorMcpSession } = require('../../src/services/directorMcpGuards');
  const req = {
    user: { sub: 'actor-a', role: 'viewer', scopes: ['director.read'] },
    workspaceId: 'ws-a',
  };
  let captured = null;
  requireDirectorMcpSession(req, {}, (err) => { captured = err; });
  assert.ok(captured, 'guard should reject a session without control.read');
  assert.equal(captured.status, 403);
  assert.match(captured.message, /control\.read/);
});

test('caller-supplied authority headers are rejected before forwarding', async () => {
  for (const header of [
    'x-workspace-id',
    'x-kcpg-context-signature',
    'x-kcpg-context-workspace-id',
    'x-kcpg-context-actor-id',
    'x-kcpg-context-platform-role',
    'x-kcpg-context-workload-htu',
    'x-kdo-mcp-actor-id',
    'x-kdo-director-token',
    'x-director-tenant-id',
    'x-user-id',
    'x-tenant-id',
    'x-api-key',
  ]) {
    const res = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
      headers: { [header]: 'attacker-value' },
    });
    assert.equal(res.status, 403, `header ${header} was not rejected`);
    assert.equal(upstreamRequests.length, 0, `header ${header} reached upstream`);
  }
});

test('caller-supplied identity in the body, params or query is rejected', async () => {
  for (const key of ['workspace_id', 'tenant_id', 'actor_id', 'role', 'scopes']) {
    const topLevel = await post({ jsonrpc: '2.0', id: 1, method: 'ping', [key]: 'attacker' });
    assert.equal(topLevel.status, 400, `top-level ${key} was not rejected`);

    const nested = await post({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'director_list_missions', arguments: {}, [key]: 'attacker' },
    });
    assert.equal(nested.status, 400, `params.${key} was not rejected`);
    assert.equal(upstreamRequests.length, 0);
  }

  const query = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    path: `${MCP_PATH}?workspace_id=ws-b`,
  });
  assert.equal(query.status, 400);
  assert.equal(upstreamRequests.length, 0);
});

test('an unmapped workspace fails closed and inherited property names are not mappings', async () => {
  const unmapped = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-unmapped' },
  });
  assert.equal(unmapped.status, 503);
  assert.equal(unmapped.body.error.code, 'KDO_DIRECTOR_MCP_TENANT_NOT_CONFIGURED');
  assert.equal(upstreamRequests.length, 0);

  for (const workspaceId of ['toString', 'constructor', 'hasOwnProperty']) {
    const res = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
      tokenOptions: { workspaceId },
    });
    assert.equal(res.status, 503, `workspace ${workspaceId} was not rejected`);
    assert.equal(res.body.error.code, 'KDO_DIRECTOR_MCP_TENANT_NOT_CONFIGURED');
    assert.equal(upstreamRequests.length, 0);
  }
});

test('a valid request is signed with the exact backend envelope and forwarded once', async () => {
  const payload = { jsonrpc: '2.0', id: 7, method: 'initialize' };
  const res = await post(payload);
  assert.equal(res.status, 200);
  assert.deepEqual(res.body, { jsonrpc: '2.0', id: 7, result: {} });
  assert.equal(upstreamRequests.length, 1);

  const forwarded = upstreamRequests[0];
  assert.equal(forwarded.method, 'POST');
  assert.equal(forwarded.url, '/director/mcp');
  assert.deepEqual(forwarded.payload, payload);
  assert.equal(forwarded.headers.authorization, `Bearer ${DIRECTOR_TOKEN}`);
  assert.equal(forwarded.headers['x-kcpg-context-workspace-id'], 'ws-a');
  assert.equal(forwarded.headers['x-kcpg-context-actor-id'], 'actor-a');
  assert.equal(forwarded.headers['x-kcpg-context-actor-role'], 'viewer');
  assert.equal(forwarded.headers['x-kcpg-context-signature'], forwarded.expectedSignature);
  assert.equal(forwarded.canonical.split('|').length, 5);
  assert.equal(forwarded.timestampFresh, true);
  assert.equal(forwarded.headers['x-kcpg-context-platform-role'], undefined);
  assert.equal(forwarded.headers['x-kcpg-context-workload-htu'], undefined);
  assert.equal(forwarded.headers['x-kdo-mcp-actor-id'], undefined);
  assert.equal(forwarded.headers['x-kdo-mcp-signature'], undefined);
  assert.equal(forwarded.headers['x-api-key'], undefined);
  assert.equal(forwarded.headers['x-user-id'], undefined);
  assert.equal(forwarded.headers['x-workspace-id'], undefined);
  assert.equal(forwarded.headers.cookie, undefined);
});

test('role is forced to viewer even for an owner session, and identity is never caller-supplied', async () => {
  const res = await post(toolsCall('director_list_missions'), {
    tokenOptions: { role: 'owner', sub: 'owner-actor', workspaceId: 'ws-b' },
  });
  assert.equal(res.status, 200);
  assert.equal(upstreamRequests.length, 1);
  const forwarded = upstreamRequests[0];
  assert.equal(forwarded.headers['x-kcpg-context-actor-role'], 'viewer');
  assert.equal(forwarded.headers['x-kcpg-context-actor-id'], 'owner-actor');
  assert.equal(forwarded.headers['x-kcpg-context-workspace-id'], 'ws-b');
  assert.equal(forwarded.headers['x-kcpg-context-signature'], forwarded.expectedSignature);
});

test('each request carries a fresh envelope request id and timestamp', async () => {
  await post({ jsonrpc: '2.0', id: 1, method: 'ping' });
  await post({ jsonrpc: '2.0', id: 1, method: 'ping' });
  assert.equal(upstreamRequests.length, 2);
  const first = upstreamRequests[0].headers;
  const second = upstreamRequests[1].headers;
  assert.notEqual(
    first['x-kcpg-context-request-id'],
    second['x-kcpg-context-request-id'],
    'a client-visible id must never be reused for the signed envelope'
  );
  assert.match(first['x-kcpg-context-request-id'], /^[0-9a-f-]{36}$/);
  assert.ok(Math.abs(Date.now() - Number(first['x-kcpg-context-timestamp'])) < 5_000);
  assert.ok(Math.abs(Date.now() - Number(second['x-kcpg-context-timestamp'])) < 5_000);
});

test('tools/list is filtered to the five read-only Director projections', async () => {
  const res = await post({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.equal(res.status, 200);
  assert.equal(upstreamRequests.length, 1);
  assert.deepEqual(res.body.result.tools.map((tool) => tool.name), READ_TOOLS);
  for (const excluded of MUTATION_TOOLS) {
    assert.equal(res.body.result.tools.some((tool) => tool.name === excluded), false);
  }
});

test('each allowlisted tool is forwarded and its JSON-RPC result is preserved', async () => {
  for (const tool of READ_TOOLS) {
    upstreamRequests.length = 0;
    const res = await post(toolsCall(tool));
    assert.equal(res.status, 200, `tool ${tool} failed`);
    assert.equal(upstreamRequests.length, 1, `tool ${tool} was not forwarded`);
    assert.equal(res.body.result.structuredContent.tool, tool);
    assert.equal(res.body.result.structuredContent.workspace_id, 'ws-a');
    assert.equal(res.body.result.structuredContent.actor_id, 'actor-a');
    assert.equal(res.body.result.structuredContent.role, 'viewer');
    assert.equal(res.body.result.structuredContent.read_only, true);
    assert.equal(res.body.result.structuredContent.execution_authority_granted, false);
    assert.equal(res.body.result.structuredContent.publish_authority_granted, false);
  }
});

test('every mutating, administrative or unknown tool is rejected before forwarding', async () => {
  for (const name of MUTATION_TOOLS) {
    const res = await post(toolsCall(name));
    assert.equal(res.status, 200, `tool ${name} should receive a JSON-RPC policy error`);
    assert.equal(res.body.error.code, -32601, `tool ${name} should be rejected`);
    assert.equal(res.body.error.message, 'tool_not_allowed');
    assert.equal(upstreamRequests.length, 0, `tool ${name} reached upstream`);
  }

  // A System Testing tool name is not valid on the Director surface.
  const crossSurface = await post(toolsCall('kdo_testing_health'));
  assert.equal(crossSurface.body.error.code, -32601);
  assert.equal(upstreamRequests.length, 0);
});

test('unsupported methods, batch requests and wrong protocol versions are rejected', async () => {
  for (const method of ['resources/list', 'prompts/list', 'logging/setLevel', 'completion/complete', 'tools/execute']) {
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
  assert.equal(upstreamRequests[0].headers['x-kcpg-context-signature'], upstreamRequests[0].expectedSignature);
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

test('malformed JSON is a JSON-RPC parse error and is never forwarded', async () => {
  const res = await post(null, { rawBody: '{"jsonrpc":"2.0",' });
  assert.equal(res.status, 400);
  assert.equal(res.body.error.code, -32700);
  assert.equal(res.body.error.message, 'parse_error');
  assert.equal(upstreamRequests.length, 0);
});

test('only POST is exposed on the bridge namespace', async () => {
  for (const method of ['GET', 'PUT', 'PATCH', 'DELETE']) {
    const res = await request(gatewayPort, {
      method,
      path: MCP_PATH,
      headers: { authorization: `Bearer ${token()}` },
    });
    assert.equal(res.status, 405, `${method} was not rejected`);
    assert.equal(res.headers.allow, 'POST');
    assert.equal(res.body.error.code, 'KDO_DIRECTOR_MCP_METHOD_NOT_ALLOWED');
  }
  assert.equal(upstreamRequests.length, 0);

  const unknownPath = await request(gatewayPort, {
    method: 'POST',
    path: `${MCP_PATH}/anything`,
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token()}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
  });
  assert.equal(unknownPath.status, 404);
  assert.equal(unknownPath.body.error.code, 'KDO_DIRECTOR_MCP_ROUTE_NOT_FOUND');
});

test('upstream timeout is sanitized and never leaks credentials', async () => {
  const res = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-timeout' },
  });
  assert.equal(res.status, 504);
  assert.equal(res.body.error.code, 'KDO_DIRECTOR_MCP_UPSTREAM_TIMEOUT');
  assert.equal(res.raw.includes(DIRECTOR_TOKEN), false);
  assert.equal(res.raw.includes(CONTEXT_SECRET), false);
  assert.equal(res.raw.includes('127.0.0.1'), false);
});

test('upstream failures are mapped to sanitized codes', async () => {
  const unavailable = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-503' },
  });
  assert.equal(unavailable.status, 502);
  assert.equal(unavailable.body.error.code, 'KDO_DIRECTOR_MCP_UPSTREAM_ERROR');
  assert.equal(unavailable.raw.includes(DIRECTOR_TOKEN), false);
  assert.equal(unavailable.raw.includes(CONTEXT_SECRET), false);

  const authRejected = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-401' },
  });
  assert.equal(authRejected.status, 502);
  assert.equal(authRejected.body.error.code, 'KDO_DIRECTOR_MCP_UPSTREAM_AUTH_FAILED');

  const disabledBackend = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-404' },
  });
  assert.equal(disabledBackend.status, 503);
  assert.equal(disabledBackend.body.error.code, 'KDO_DIRECTOR_MCP_BACKEND_UNAVAILABLE');

  const malformed = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-malformed' },
  });
  assert.equal(malformed.status, 502);
  assert.equal(malformed.body.error.code, 'KDO_DIRECTOR_MCP_UPSTREAM_SCHEMA_INVALID');
});

test('upstream rate limiting and request-size rejections keep their status', async () => {
  const limited = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-429' },
  });
  assert.equal(limited.status, 429);
  assert.equal(limited.body.error.code, 'KDO_DIRECTOR_MCP_UPSTREAM_RATE_LIMITED');
  assert.equal(limited.headers['retry-after'], '42');

  const tooLarge = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-413' },
  });
  assert.equal(tooLarge.status, 413);
  assert.equal(tooLarge.body.error.code, -32600);
  assert.equal(tooLarge.body.error.message, 'request_too_large');
});

test('an oversized upstream response is refused without echoing the body', async () => {
  const res = await post({ jsonrpc: '2.0', id: 1, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-oversize' },
  });
  assert.equal(res.status, 502);
  assert.equal(res.body.error.code, 'KDO_DIRECTOR_MCP_UPSTREAM_TOO_LARGE');
  assert.equal(res.raw.includes('xxxxxxxxxx'), false);
});

test('backend JSON-RPC errors keep HTTP 200 and their exact code and message', async () => {
  const res = await post({ jsonrpc: '2.0', id: 9, method: 'ping' }, {
    tokenOptions: { workspaceId: 'ws-json-error' },
  });
  assert.equal(res.status, 200);
  assert.equal(res.body.id, 9);
  assert.equal(res.body.error.code, -32002);
  assert.equal(res.body.error.message, 'workspace_not_authorized_for_mcp');
});

test('the gateway rate limiter fails closed on exhaustion and on an unavailable store', async () => {
  rateHits = 101;
  const limited = await post({ jsonrpc: '2.0', id: 1, method: 'ping' });
  assert.equal(limited.status, 429);
  assert.equal(limited.body.error.code, 'KDO_DIRECTOR_MCP_RATE_LIMITED');
  assert.ok(Number(limited.headers['retry-after']) >= 1);
  assert.equal(upstreamRequests.length, 0);

  rateStoreReady = false;
  const unavailable = await post({ jsonrpc: '2.0', id: 1, method: 'ping' });
  assert.equal(unavailable.status, 503);
  assert.equal(unavailable.body.error.code, 'KDO_DIRECTOR_MCP_RATE_LIMITER_UNAVAILABLE');
  assert.equal(upstreamRequests.length, 0);
});

test('responses are non-cacheable and carry the bridge marker', async () => {
  const res = await post({ jsonrpc: '2.0', id: 1, method: 'ping' });
  assert.equal(res.status, 200);
  assert.equal(res.headers['cache-control'], 'no-store');
  assert.equal(res.headers['x-kcpg-director-mcp-bridge'], 'director-read-only-v1');
  assert.match(res.headers.vary, /Authorization/);
  assert.match(res.headers.vary, /Cookie/);
});
