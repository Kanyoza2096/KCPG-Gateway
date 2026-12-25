'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const jwt = require('jsonwebtoken');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.CORS_ORIGINS = 'http://localhost:5173';
process.env.PYTHON_SERVICE_TOKEN = 'test-internal-service-token';
// Deliberately too short for the signed envelope.
process.env.KCPG_CONTEXT_SIGNING_SECRET = 'too-short';
process.env.RATE_LIMIT_MAX = '1000';
process.env.KDO_DIRECTOR_MCP_ENABLED = 'true';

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

function request(port, { headers = {}, body, path = '/api/v1/director/mcp' } = {}) {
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
  if (gatewayServer) {
    gatewayServer.closeAllConnections?.();
    await new Promise((resolve) => gatewayServer.close(resolve));
  }
});

function token(role = 'viewer') {
  return jwt.sign({
    sub: 'actor-a',
    email: 'actor@example.test',
    role,
    principal_type: 'human',
    workspace_id: 'ws-a',
  }, config.auth.jwtSecret, { algorithm: 'HS256', audience: config.auth.audience });
}

test('an enabled but unconfigured bridge reports a sanitized 503 naming only variables', async () => {
  assert.equal(config.directorMcp.enabled, true);
  assert.equal(config.directorMcp.ready, false);
  assert.match(config.directorMcp.configError, /KDO_DIRECTOR_MCP_TOKEN/);
  assert.match(config.directorMcp.configError, /KDO_DIRECTOR_MCP_WORKSPACES/);
  assert.match(config.directorMcp.configError, /KCPG_CONTEXT_SIGNING_SECRET/);
  assert.deepEqual({ ...config.directorMcp.workspaceTenants }, {});

  const res = await request(gatewayPort, {
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${token()}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
  });

  assert.equal(res.status, 503);
  assert.equal(res.body.error.code, 'KDO_DIRECTOR_MCP_NOT_CONFIGURED');
  assert.equal(res.raw.includes('test-internal-service-token'), false);
  assert.equal(res.raw.includes('too-short'), false);
});

test('the System Testing MCP surface stays independently disabled in the same process', async () => {
  assert.equal(config.kdoMcp.enabled, false);

  const res = await request(gatewayPort, {
    path: '/api/v1/system-testing/mcp',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${token()}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
  });

  assert.equal(res.status, 503);
  assert.equal(res.body.error.code, 'KDO_MCP_NOT_ACTIVATED');
});
