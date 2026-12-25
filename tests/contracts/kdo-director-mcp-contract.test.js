'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.CORS_ORIGINS = 'http://localhost:5173';
process.env.PYTHON_SERVICE_TOKEN = 'test-internal-service-token';
process.env.KCPG_CONTEXT_SIGNING_SECRET = 'test-context-signing-secret-long-enough';
process.env.RATE_LIMIT_MAX = '1000';

const contract = require('../../src/contracts/kdoDirectorMcp');
const config = require('../../src/config');

const read = (relative) => fs.readFileSync(path.join(__dirname, '../..', relative), 'utf8');
const routeSource = read('src/routes/kdoDirectorMcp.js');
const guardsSource = read('src/services/directorMcpGuards.js');
const forwarderSource = read('src/services/directorMcpForwarder.js');
const rateLimitSource = read('src/services/directorMcpRateLimit.js');
const contractSource = read('src/contracts/kdoDirectorMcp.js');
const indexSource = read('src/routes/index.js');
const configSource = read('src/config/index.js');
const envExample = read('.env.example');

test('the Director read-only tool surface is exactly the five backend projections', () => {
  assert.deepEqual([...contract.DIRECTOR_READ_TOOLS], [
    'director_list_missions',
    'director_mission_health',
    'director_task_status',
    'director_task_evidence',
    'director_list_proposals',
  ]);

  for (const tool of contract.DIRECTOR_READ_TOOLS) {
    assert.match(tool, /^director_[a-z_]+$/);
    assert.equal(contract.DIRECTOR_READ_TOOL_SET.has(tool), true);
  }

  for (const excluded of contract.EXCLUDED_TOOLS) {
    assert.equal(
      contract.DIRECTOR_READ_TOOL_SET.has(excluded),
      false,
      `excluded tool leaked into the allowlist: ${excluded}`
    );
  }

  // No allowlisted name may carry mutation, dispatch or administrative intent.
  for (const tool of contract.DIRECTOR_READ_TOOLS) {
    assert.doesNotMatch(tool, /(dispatch|publish|approve|reject|execute|admit|certify|deploy|recover|mutate)/);
  }
});

test('JSON-RPC envelope validation allows only the bridge methods and the five tools', () => {
  const ok = (payload) => contract.validateRequestEnvelope(payload);
  const rejected = (payload, code, message) => {
    const result = ok(payload);
    assert.equal(result.ok, false);
    assert.equal(result.error.error.code, code);
    assert.equal(result.error.error.message, message);
    assert.equal(result.error.jsonrpc, '2.0');
  };

  for (const method of ['initialize', 'ping', 'tools/list']) {
    assert.equal(ok({ jsonrpc: '2.0', id: 1, method }).ok, true);
  }
  for (const tool of contract.DIRECTOR_READ_TOOLS) {
    assert.equal(ok({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: tool, arguments: {} },
    }).ok, true);
  }
  assert.equal(ok({ jsonrpc: '2.0', method: 'notifications/initialized' }).notification, true);

  for (const method of ['resources/list', 'prompts/list', 'logging/setLevel', 'completion/complete']) {
    rejected({ jsonrpc: '2.0', id: 3, method }, -32601, 'method_not_found');
  }
  rejected({ jsonrpc: '1.0', id: 4, method: 'ping' }, -32600, 'invalid_jsonrpc_version');
  rejected({ jsonrpc: '2.0', id: 5, method: '' }, -32600, 'invalid_method');
  rejected([{ jsonrpc: '2.0', id: 6, method: 'ping' }], -32600, 'invalid_request');
  rejected({ jsonrpc: '2.0', id: 7, method: 'tools/call' }, -32602, 'params_must_be_object');
  rejected({ jsonrpc: '2.0', id: 8, method: 'tools/call', params: {} }, -32602, 'tool_name_required');

  for (const tool of [...contract.EXCLUDED_TOOLS, 'director_unknown_tool', 'kdo_testing_health']) {
    rejected({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: tool } }, -32601, 'tool_not_allowed');
  }
});

test('tools/list filtering keeps only allowlisted tools and preserves other result fields', () => {
  const tools = [
    ...contract.DIRECTOR_READ_TOOLS.map((name) => ({ name, inputSchema: { type: 'object' } })),
    ...contract.EXCLUDED_TOOLS.map((name) => ({ name, inputSchema: { type: 'object' } })),
    { name: 'director_future_tool', inputSchema: { type: 'object' } },
  ];
  const filtered = contract.filterToolsListResult({
    jsonrpc: '2.0',
    id: 1,
    result: { tools, extra: 'preserved' },
  });

  assert.equal(filtered.filtered, true);
  assert.equal(filtered.payload.result.extra, 'preserved');
  assert.deepEqual(
    filtered.payload.result.tools.map((tool) => tool.name),
    [...contract.DIRECTOR_READ_TOOLS]
  );
});

test('the signed context canonical string matches the backend five-field form exactly', () => {
  const fields = {
    timestamp: '1700000000000',
    requestId: 'req-1',
    workspaceId: 'ws-1',
    actorId: 'actor-1',
    actorRole: 'viewer',
  };
  const canonical = contract.buildContextCanonicalString(fields);
  assert.equal(canonical, '1700000000000|req-1|ws-1|actor-1|viewer');
  assert.equal(canonical.split('|').length, 5);

  // A platform role is never signed by this bridge: the backend verifies the
  // five-field form when no platform-role header is present.
  assert.equal(
    contract.buildContextCanonicalString({ ...fields, platformRole: 'super_admin' }),
    canonical
  );

  const expected = crypto
    .createHmac('sha256', 'test-context-signing-secret-long-enough')
    .update(canonical)
    .digest('hex');
  assert.equal(contract.signContextString('test-context-signing-secret-long-enough', canonical), expected);
  assert.match(expected, /^[0-9a-f]{64}$/);
  assert.equal(contract.DIRECTOR_MCP_ROLE, 'viewer');
});

test('envelope request ids are fresh, server-generated and within the backend length bound', () => {
  const first = contract.generateRequestId();
  const second = contract.generateRequestId();
  assert.match(first, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  assert.notEqual(first, second);
  assert.ok(first.length <= 256);
});

test('the Director MCP bridge is disabled by default with no workspace mapping', () => {
  assert.equal(config.directorMcp.enabled, false);
  assert.equal(config.directorMcp.ready, false);
  assert.deepEqual({ ...config.directorMcp.workspaceTenants }, {});
  assert.equal(config.directorMcp.upstreamPath, '/director/mcp');
});

test('a disabled bridge returns a sanitized 503 and never touches the backend', async () => {
  const { createApp } = require('../../src/app');
  const server = http.createServer(createApp());
  const port = await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });

  try {
    const token = jwt.sign({
      sub: 'actor-a',
      role: 'viewer',
      principal_type: 'human',
      workspace_id: 'ws-a',
    }, config.auth.jwtSecret, { algorithm: 'HS256', audience: config.auth.audience });

    const res = await new Promise((resolve, reject) => {
      const req = http.request({
        host: '127.0.0.1',
        port,
        method: 'POST',
        path: '/api/v1/director/mcp',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      }, (response) => {
        let raw = '';
        response.on('data', (chunk) => { raw += chunk; });
        response.on('end', () => resolve({ status: response.statusCode, body: JSON.parse(raw) }));
      });
      req.once('error', reject);
      req.end(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }));
    });

    assert.equal(res.status, 503);
    assert.equal(res.body.error.code, 'KDO_DIRECTOR_MCP_NOT_ACTIVATED');
    assert.equal(JSON.stringify(res.body).includes('test-context-signing-secret'), false);
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('the route is a narrow POST-only namespace with the established guard chain', () => {
  assert.match(routeSource, /router\.post\('\/'/);
  assert.doesNotMatch(routeSource, /router\.all\s*\(/);
  assert.doesNotMatch(routeSource, /router\.(get|put|patch|delete)\s*\(/);
  assert.match(routeSource, /requireAuth/);
  assert.match(routeSource, /requireWorkspace/);
  assert.match(routeSource, /requireDirectorMcpSession/);
  assert.match(routeSource, /requireDirectorBridgeReady/);
  assert.match(routeSource, /enforceDirectorMcpRateLimit/);
  assert.match(routeSource, /resolveTrustedDirectorTenant/);
  assert.match(routeSource, /forwardSignedDirectorMcpRequest/);
  assert.match(routeSource, /validateRequestEnvelope/);
  assert.match(routeSource, /filterToolsListResult/);
  assert.doesNotMatch(routeSource, /pythonClient/);
  assert.doesNotMatch(routeSource, /X-API-Key/);

  // Only the five read tools and the four protocol methods are allowlisted.
  assert.match(contractSource, /director_list_missions/);
  assert.match(contractSource, /director_list_proposals/);
  assert.match(contractSource, /tool_not_allowed/);
  assert.match(contractSource, /notifications\//);

  // Fail-closed guards and sanitized error codes.
  assert.match(guardsSource, /consumeDirectorMcpCall/);
  assert.match(guardsSource, /KDO_DIRECTOR_MCP_NOT_ACTIVATED/);
  assert.match(guardsSource, /KDO_DIRECTOR_MCP_NOT_CONFIGURED/);
  assert.match(guardsSource, /KDO_DIRECTOR_MCP_TENANT_NOT_CONFIGURED/);
  assert.match(guardsSource, /KDO_DIRECTOR_MCP_RATE_LIMITER_UNAVAILABLE/);
  assert.match(guardsSource, /SAFE_WORKSPACE/);
  assert.match(guardsSource, /SAFE_ACTOR/);
  assert.match(guardsSource, /DIRECTOR_REQUIRED_SCOPE/);
  assert.match(rateLimitSource, /store_not_ready/);
  assert.match(rateLimitSource, /store_invalid_result/);

  // Signed forwarding: bounded transport, no redirects, no decompression.
  assert.match(forwarderSource, /maxRedirects: 0/);
  assert.match(forwarderSource, /validateStatus: \(\) => true/);
  assert.match(forwarderSource, /maxContentLength/);
  assert.match(forwarderSource, /maxBodyLength/);
  assert.match(forwarderSource, /X-KCPG-Context-Signature/);
  assert.match(forwarderSource, /X-KCPG-Context-Workspace-Id/);
  assert.match(forwarderSource, /X-KCPG-Context-Actor-Id/);
  assert.match(forwarderSource, /generateRequestId/);
  assert.match(forwarderSource, /buildContextCanonicalString/);
  // The bridge never forwards a platform role or a workload dispatch target.
  assert.doesNotMatch(forwarderSource, /Platform-Role/);
  assert.doesNotMatch(forwarderSource, /Workload-Htu/);
  // The System Testing surface is a different MCP protocol and must not leak in.
  assert.doesNotMatch(forwarderSource, /x-kdo-mcp-/i);
  assert.doesNotMatch(routeSource, /x-kdo-mcp-/i);
});

test('the Director MCP bridge is mounted before the BFF and before the Director proxy', () => {
  const directorMount = indexSource.indexOf("'/api/v1/director/mcp'");
  const bffMount = indexSource.indexOf("router.use('/api/v1', bff)");
  const directorProxyMount = indexSource.indexOf("router.use('/director', directorProxy)");
  assert.ok(directorMount >= 0, 'Director MCP bridge is not mounted');
  assert.ok(bffMount > directorMount, 'Director MCP bridge must be mounted before the generic BFF');
  assert.ok(directorProxyMount > directorMount, 'Director MCP bridge must be mounted before the Director proxy');
});

test('route, guard and forwarder sources never log credentials or request bodies', () => {
  for (const source of [routeSource, guardsSource, forwarderSource, rateLimitSource]) {
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*Authorization/i);
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*signingSecret/i);
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*contextSigningSecret/i);
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*\.token\b/i);
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*JSON\.stringify\(req\.body\)/i);
    assert.doesNotMatch(source, /console\.(log|error|warn)\(/);
  }
});

test('configuration names the Director bridge variables and adds no second signing secret', () => {
  for (const key of [
    'KDO_DIRECTOR_MCP_ENABLED',
    'KDO_DIRECTOR_MCP_TOKEN',
    'KDO_DIRECTOR_MCP_WORKSPACES',
    'KDO_DIRECTOR_MCP_UPSTREAM_TIMEOUT_MS',
    'KDO_DIRECTOR_MCP_MAX_REQUEST_BYTES',
    'KDO_DIRECTOR_MCP_MAX_RESPONSE_BYTES',
    'KDO_DIRECTOR_MCP_RATE_LIMIT_MAX',
    'KDO_DIRECTOR_MCP_RATE_LIMIT_WINDOW_MS',
  ]) {
    assert.ok(configSource.includes(key), `config is missing ${key}`);
    assert.ok(envExample.includes(key), `.env.example is missing ${key}`);
  }

  // The envelope is signed with the shared KCPG context secret the backend
  // already verifies; there is no KDO_DIRECTOR_MCP_SIGNING_SECRET.
  assert.doesNotMatch(configSource, /KDO_DIRECTOR_MCP_SIGNING_SECRET/);
  assert.doesNotMatch(envExample, /KDO_DIRECTOR_MCP_SIGNING_SECRET/);
});

test('the Director workspace map parser rejects missing, malformed and platform entries', () => {
  const parser = config.parseDirectorMcpWorkspaceMap;
  assert.deepEqual(parser(undefined), { map: {}, error: 'tenant_map_not_configured' });
  assert.deepEqual(parser(''), { map: {}, error: 'tenant_map_not_configured' });
  assert.deepEqual(parser('{'), { map: {}, error: 'tenant_map_invalid_json' });
  assert.deepEqual(parser('[]'), { map: {}, error: 'tenant_map_invalid' });
  assert.deepEqual(parser('{}'), { map: {}, error: 'tenant_map_not_configured' });
  assert.deepEqual(parser('{"platform":"tenant-a"}'), { map: {}, error: 'tenant_map_platform_not_allowed' });
  assert.deepEqual(parser('{"ws a":"tenant-a"}'), { map: {}, error: 'tenant_map_invalid_entry' });
  assert.deepEqual(parser('{"ws-a":"tenant|a"}'), { map: {}, error: 'tenant_map_invalid_entry' });
  assert.deepEqual(parser('{"ws-a":"tenant-a"}'), { map: { 'ws-a': 'tenant-a' }, error: null });
});
