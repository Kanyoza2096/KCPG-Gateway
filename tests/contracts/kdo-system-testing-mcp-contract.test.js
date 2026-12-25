'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.PYTHON_SERVICE_TOKEN = 'test-internal-service-token';
process.env.KCPG_CONTEXT_SIGNING_SECRET = 'test-context-signing-secret-long-enough';

const contract = require('../../src/contracts/kdoSystemTestingMcp');
const config = require('../../src/config');

const routeSource = fs.readFileSync(path.join(__dirname, '../../src/routes/kdoSystemTestingMcp.js'), 'utf8');
const guardsSource = fs.readFileSync(path.join(__dirname, '../../src/services/kdoMcpGuards.js'), 'utf8');
const forwarderSource = fs.readFileSync(path.join(__dirname, '../../src/services/kdoMcpForwarder.js'), 'utf8');
const contractSource = fs.readFileSync(path.join(__dirname, '../../src/contracts/kdoSystemTestingMcp.js'), 'utf8');
const indexSource = fs.readFileSync(path.join(__dirname, '../../src/routes/index.js'), 'utf8');
const configSource = fs.readFileSync(path.join(__dirname, '../../src/config/index.js'), 'utf8');
const envExample = fs.readFileSync(path.join(__dirname, '../../.env.example'), 'utf8');

test('read-only MCP allowlist is explicit and excludes every mutating or open-world tool', () => {
  assert.deepEqual([...contract.READ_ONLY_TOOLS], [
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
  ]);

  for (const excluded of [
    'kdo_testing_enqueue_run',
    'kdo_testing_execute_run',
    'kdo_testing_recover',
    'kdo_testing_certify',
    'kdo_testing_integration_probes',
  ]) {
    assert.ok(contract.EXCLUDED_TOOLS.includes(excluded), `missing exclusion: ${excluded}`);
    assert.equal(contract.READ_ONLY_TOOL_SET.has(excluded), false, `excluded tool leaked into allowlist: ${excluded}`);
  }

  for (const tool of contract.READ_ONLY_TOOLS) {
    assert.match(tool, /^kdo_testing_[a-z_]+$/);
  }
});

test('JSON-RPC envelope validation allows only the bridge methods and read-only tools', () => {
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
  assert.equal(ok({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'kdo_testing_health', arguments: {} },
  }).ok, true);
  assert.equal(ok({ jsonrpc: '2.0', method: 'notifications/initialized' }).notification, true);

  rejected({ jsonrpc: '2.0', id: 3, method: 'resources/list' }, -32601, 'method_not_found');
  rejected({ jsonrpc: '2.0', id: 4, method: 'prompts/list' }, -32601, 'method_not_found');
  rejected({ jsonrpc: '2.0', id: 5, method: 'logging/setLevel' }, -32601, 'method_not_found');
  rejected({ jsonrpc: '1.0', id: 6, method: 'ping' }, -32600, 'invalid_jsonrpc_version');
  rejected({ jsonrpc: '2.0', id: 7, method: '' }, -32600, 'invalid_method');
  rejected([{ jsonrpc: '2.0', id: 8, method: 'ping' }], -32600, 'invalid_request');
  rejected({ jsonrpc: '2.0', id: 9, method: 'tools/call' }, -32602, 'params_must_be_object');
  rejected({ jsonrpc: '2.0', id: 10, method: 'tools/call', params: {} }, -32602, 'tool_name_required');
  rejected({
    jsonrpc: '2.0',
    id: 11,
    method: 'tools/call',
    params: { name: 'kdo_testing_enqueue_run' },
  }, -32601, 'tool_not_allowed');
});

test('tools/list filtering removes excluded and unknown tools without rewriting allowed definitions', () => {
  const tools = [
    ...contract.READ_ONLY_TOOLS.map((name) => ({ name, inputSchema: { type: 'object' } })),
    ...contract.EXCLUDED_TOOLS.map((name) => ({ name, inputSchema: { type: 'object' } })),
    { name: 'kdo_testing_future_tool', inputSchema: { type: 'object' } },
  ];
  const filtered = contract.filterToolsListResult({
    jsonrpc: '2.0',
    id: 1,
    result: { tools, extra: 'preserved' },
  });

  assert.equal(filtered.filtered, true);
  assert.equal(filtered.payload.result.extra, 'preserved');
  assert.deepEqual(filtered.payload.result.tools.map((tool) => tool.name), [...contract.READ_ONLY_TOOLS]);
});

test('canonical string and HMAC match the backend contract exactly', () => {
  const fields = {
    tenantId: 'tenant-1',
    workspaceId: 'ws-1',
    actorId: 'actor-1',
    role: 'viewer',
    scopes: 'kdo.testing.read',
    timestamp: '1700000000000',
    nonce: 'abcdef0123456789',
  };
  const canonical = contract.buildCanonicalString(fields);
  assert.equal(
    canonical,
    'tenant-1|ws-1|actor-1|viewer|kdo.testing.read|1700000000000|abcdef0123456789'
  );

  const expected = crypto
    .createHmac('sha256', 'test-signing-secret-with-at-least-32-bytes')
    .update(canonical)
    .digest('hex');
  assert.equal(
    contract.signCanonicalString('test-signing-secret-with-at-least-32-bytes', canonical),
    expected
  );
  assert.match(expected, /^[0-9a-f]{64}$/);
});

test('nonce generation is cryptographically random and inside the backend length bound', () => {
  const first = contract.generateNonce();
  const second = contract.generateNonce();
  assert.match(first, /^[0-9a-f]{64}$/);
  assert.notEqual(first, second);
  assert.ok(first.length >= 16 && first.length <= 128);
});

test('trusted tenant map parser rejects missing, malformed and platform-scoped entries', () => {
  const parser = config.parseKdoMcpTenantMap;
  assert.deepEqual(parser(undefined), { map: {}, error: 'tenant_map_not_configured' });
  assert.deepEqual(parser(''), { map: {}, error: 'tenant_map_not_configured' });
  assert.deepEqual(parser('{'), { map: {}, error: 'tenant_map_invalid_json' });
  assert.deepEqual(parser('[]'), { map: {}, error: 'tenant_map_invalid' });
  assert.deepEqual(parser('{}'), { map: {}, error: 'tenant_map_not_configured' });
  assert.deepEqual(parser('{"platform":"tenant-a"}'), { map: {}, error: 'tenant_map_platform_not_allowed' });
  assert.deepEqual(parser('{"ws a":"tenant-a"}'), { map: {}, error: 'tenant_map_invalid_entry' });
  assert.deepEqual(parser('{"ws-a":"tenant|a"}'), { map: {}, error: 'tenant_map_invalid_entry' });
  assert.deepEqual(parser('{"ws-a":"tenant-a","ws-b":"tenant-b"}'), {
    map: { 'ws-a': 'tenant-a', 'ws-b': 'tenant-b' },
    error: null,
  });
});

test('MCP bridge route is POST-only, mounted before the system-testing BFF and uses a distinct signing secret', () => {
  assert.match(routeSource, /router\.post\('\/'/);
  assert.doesNotMatch(routeSource, /router\.all\s*\(/);
  assert.doesNotMatch(routeSource, /router\.(get|put|patch|delete)\s*\(/);
  assert.match(routeSource, /requireAuth/);
  assert.match(routeSource, /requireWorkspace/);
  assert.match(routeSource, /requireReadOnlyMcpSession/);
  assert.match(routeSource, /forwardSignedMcpRequest/);
  assert.match(routeSource, /validateRequestEnvelope/);

  // Shared guard chain. Actor/tenant/role/scope come from the verified session
  // and operator config only; rate limiting is fail-closed.
  assert.match(guardsSource, /consumeKdoMcpCall/);
  assert.match(guardsSource, /SAFE_WORKSPACE/);
  assert.match(guardsSource, /SAFE_ACTOR/);
  assert.match(guardsSource, /KDO_MCP_TENANT_NOT_CONFIGURED/);
  assert.match(guardsSource, /KDO_MCP_NOT_CONFIGURED/);
  assert.match(guardsSource, /KDO_MCP_RATE_LIMITER_UNAVAILABLE/);

  // Shared signing/forwarding path used by the production route and the
  // operator smoke test.
  assert.match(forwarderSource, /maxRedirects:\s*0/);
  assert.match(forwarderSource, /validateStatus:\s*\(\)\s*=>\s*true/);
  assert.match(forwarderSource, /maxContentLength/);
  assert.match(forwarderSource, /maxBodyLength/);
  assert.match(forwarderSource, /generateNonce/);
  assert.match(forwarderSource, /buildCanonicalString/);
  assert.match(forwarderSource, /signCanonicalString/);
  assert.match(forwarderSource, /X-KDO-MCP-Signature/);

  assert.match(contractSource, /tool_not_allowed/);
  assert.match(contractSource, /notifications\//);
  assert.doesNotMatch(forwarderSource, /KCPG_CONTEXT_SIGNING_SECRET/);
  assert.doesNotMatch(forwarderSource, /X-KCPG-Context-Signature/);
  assert.doesNotMatch(routeSource, /pythonClient/);
  assert.doesNotMatch(routeSource, /X-API-Key/);

  const mcpMount = indexSource.indexOf("'/api/v1/system-testing/mcp'");
  const bffMount = indexSource.indexOf("'/api/v1/system-testing'");
  assert.ok(mcpMount >= 0, 'MCP bridge is not mounted');
  assert.ok(bffMount > mcpMount, 'MCP bridge must be mounted before the system-testing BFF');
});

test('route source never logs credentials, authorization headers or request bodies', () => {
  for (const source of [routeSource, guardsSource, forwarderSource]) {
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*Authorization/i);
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*signingSecret/i);
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*\.token\b/i);
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*JSON\.stringify\(req\.body\)/i);
    assert.doesNotMatch(source, /console\.(log|error|warn)\(/);
  }
});

test('the MCP bridge is disabled by default and has no tenant mapping without explicit configuration', () => {
  assert.equal(config.kdoMcp.enabled, false);
  assert.equal(config.kdoMcp.ready, false);
  assert.deepEqual({ ...config.kdoMcp.tenantMap }, {});
});

test('configuration names the distinct MCP credentials and never reuses existing shared secrets', () => {
  for (const key of [
    'KDO_SYSTEM_TESTING_MCP_ENABLED',
    'KDO_SYSTEM_TESTING_MCP_TOKEN',
    'KDO_SYSTEM_TESTING_MCP_SIGNING_SECRET',
    'KDO_SYSTEM_TESTING_MCP_TENANT_MAP',
    'KDO_SYSTEM_TESTING_MCP_UPSTREAM_TIMEOUT_MS',
    'KDO_SYSTEM_TESTING_MCP_MAX_REQUEST_BYTES',
    'KDO_SYSTEM_TESTING_MCP_MAX_RESPONSE_BYTES',
    'KDO_SYSTEM_TESTING_MCP_RATE_LIMIT_MAX',
    'KDO_SYSTEM_TESTING_MCP_RATE_LIMIT_WINDOW_MS',
  ]) {
    assert.ok(configSource.includes(key), `config is missing ${key}`);
    assert.ok(envExample.includes(key), `.env.example is missing ${key}`);
  }

  assert.match(configSource, /KDO_SYSTEM_TESTING_MCP_SIGNING_SECRET/);
  assert.doesNotMatch(configSource, /kdoMcp[\s\S]{0,400}contextSigningSecret/);
});
