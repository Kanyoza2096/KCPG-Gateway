'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const jwt = require('jsonwebtoken');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.CORS_ORIGINS = 'http://localhost:5173';
process.env.PYTHON_SERVICE_TOKEN = 'test-internal-service-token';
process.env.KCPG_CONTEXT_SIGNING_SECRET = 'test-context-signing-secret-long-enough';
process.env.RATE_LIMIT_MAX = '1000';
process.env.KDO_SYSTEM_TESTING_MCP_ENABLED = 'true';

let createApp;
let config;
let gatewayServer;
let gatewayPort;

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function request(port, { headers = {}, body, path = '/api/v1/system-testing/mcp' } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method: 'POST',
      path,
      headers,
    }, (res) => {
      let raw = '';
      res.on('data', (chunk) => { raw += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = raw ? JSON.parse(raw) : null; } catch { /* keep raw */ }
        resolve({ status: res.statusCode, headers: res.headers, body: json, raw });
      });
    });
    req.once('error', reject);
    req.end(body);
  });
}

test.before(async () => {
  ({ createApp } = require('../../src/app'));
  config = require('../../src/config');
  gatewayServer = http.createServer(createApp());
  gatewayPort = await listen(gatewayServer);
});

test.after(async () => {
  if (gatewayServer) await new Promise((resolve) => gatewayServer.close(resolve));
});

function token(role = 'operator') {
  return jwt.sign({
    sub: 'actor-a',
    email: 'actor@example.test',
    role,
    principal_type: 'human',
    workspace_id: 'ws-a',
  }, config.auth.jwtSecret, { algorithm: 'HS256', audience: config.auth.audience });
}

test('an enabled but unconfigured bridge reports a sanitized 503 and names only missing variables', async () => {
  assert.equal(config.kdoMcp.enabled, true);
  assert.equal(config.kdoMcp.ready, false);
  assert.match(config.kdoMcp.configError, /KDO_SYSTEM_TESTING_MCP_TOKEN/);
  assert.match(config.kdoMcp.configError, /KDO_SYSTEM_TESTING_MCP_SIGNING_SECRET/);
  assert.match(config.kdoMcp.configError, /KDO_SYSTEM_TESTING_MCP_TENANT_MAP/);

  const res = await request(gatewayPort, {
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${token('viewer')}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
  });

  assert.equal(res.status, 503);
  assert.equal(res.body.error.code, 'KDO_MCP_NOT_CONFIGURED');
  assert.equal(res.raw.includes('test-internal-service-token'), false);
  assert.equal(res.raw.includes('test-context-signing-secret'), false);
});

test('the operator smoke test also fails closed when the bridge is enabled but unconfigured', async () => {
  const res = await request(gatewayPort, {
    path: '/api/v1/system-testing/mcp-smoke',
    headers: { authorization: `Bearer ${token()}` },
  });

  assert.equal(res.status, 503);
  assert.equal(res.body.error.code, 'KDO_MCP_NOT_CONFIGURED');
  assert.equal(res.raw.includes('test-internal-service-token'), false);
  assert.equal(res.raw.includes('test-context-signing-secret'), false);
});
