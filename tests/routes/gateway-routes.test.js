'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.CORS_ORIGINS = 'http://localhost:5173';
process.env.IDENTITY_EXCHANGE_ENABLED = 'true';
process.env.PYTHON_SERVICE_TOKEN = 'test-python-service-token-which-is-long-enough';
process.env.PYTHON_CORE_BASE_URL = 'http://127.0.0.1:10000';
process.env.KCPG_CONTEXT_SIGNING_SECRET = 'test-kcpg-context-secret-that-is-long-enough';
process.env.KCPG_PUBLIC_ORIGIN = 'https://gateway.example';

const { createApp } = require('../../src/app');
const config = require('../../src/config');
const { COMMANDS } = require('../../src/contracts/commands');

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

let mockBackend;
let directorRuntimeHeaders = null;
let workloadNonceHeaders = null;
let workloadIdentityProvisionHeaders = null;
let workloadIdentityProvisionBody = null;
let workloadKeyEnrollmentHeaders = null;
let workloadKeyEnrollmentBody = null;
let supervisorReconciliationHeaders = null;
let supervisorReconciliationBody = null;
let strategicPlanRevisionHeaders = null;
let strategicPlanRevisionBody = null;
let workspaceAdmissionPolicyHeaders = null;
let workspaceAdmissionPolicyBody = null;
let cognitionAuthorityReadHeaders = null;
let cognitionAuthorityModeHeaders = null;
let cognitionAuthorityModeBody = null;
let knowledgeReviewRuntimeHeaders = null;
let engineeringWorkerCredentialHeaders = null;
let engineeringWorkerCredentialBody = null;
test.before(() => {
  mockBackend = http.createServer((req, res) => {
    if (req.url === '/api/v1/auth/exchange' || req.url === '/api/v1/auth/workspace') {
      let body = '';
      req.on('data', chunk => body += chunk.toString());
      req.on('end', () => {
        const payload = JSON.parse(body || '{}');
        if (req.url === '/api/v1/auth/exchange' && payload.password !== 'valid-password') {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'invalid_credentials' }));
        } else {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          const readOnlyPrincipal = ['reader@example.test', 'no-read@example.test'].includes(payload.email);
          const adminPrincipal = ['admin@example.test', 'admin-writer@example.test'].includes(payload.email);
          const platformSuperAdmin = payload.email === 'superadmin@example.test';
          const scopes = platformSuperAdmin ? ['control.write', 'control.read', 'director.read', 'director.write'] : ['reader@example.test', 'admin@example.test'].includes(payload.email) ? ['control.read'] : payload.email === 'admin-writer@example.test' ? ['control.write', 'control.read'] : payload.email === 'no-read@example.test' ? [] : ['control.write', 'control.read', 'director.read', 'director.write'];
          res.end(JSON.stringify(req.url === '/api/v1/auth/workspace' ? {
            ok: true,
            principal_id: payload.principal_id,
            workspace_id: payload.workspace_id,
            role: 'operator',
            platformRole: null,
            platformPermissions: []
          } : {
            ok: true,
            sub: 'integration-user',
            role: platformSuperAdmin ? 'owner' : adminPrincipal ? 'admin' : readOnlyPrincipal ? 'viewer' : 'operator',
            workspaceId: payload.workspace_id || 'workspace-1',
            platformRole: platformSuperAdmin ? 'super_admin' : null,
            scopes
          }));
        }
      });
    } else if (req.url.startsWith('/director/strategic-plans/') && req.url.endsWith('/revise')) {
      strategicPlanRevisionHeaders = req.headers;
      let rawBody = '';
      req.on('data', chunk => rawBody += chunk.toString());
      req.on('end', () => {
        strategicPlanRevisionBody = JSON.parse(rawBody || '{}');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          plan_id: 'dplan-test',
          status: 'proposed',
          authority: 'none',
          advisory_only: true,
          execution_started: false,
          tasks_created: false
        }));
      });
    } else if (req.url === '/director/workspace/admission-policy' && req.method === 'PUT') {
      workspaceAdmissionPolicyHeaders = req.headers;
      let rawBody = '';
      req.on('data', chunk => rawBody += chunk.toString());
      req.on('end', () => {
        workspaceAdmissionPolicyBody = JSON.parse(rawBody || '{}');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ saved: true, revision: 1, workspace_id: req.headers['x-workspace-id'] }));
      });
    } else if (req.url === '/director/platform/cognition/authority' && req.method === 'GET') {
      cognitionAuthorityReadHeaders = req.headers;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        configured_mode: 'adaptive',
        mode_source: 'operator',
        execution_authority: false,
        calibration: { readiness: 'insufficient_data', sample_count: 0 },
        governor: { required_promotion_cycles: 3, promotion_streak: 0 }
      }));
    } else if (req.url === '/director/platform/cognition/authority/mode' && req.method === 'POST') {
      cognitionAuthorityModeHeaders = req.headers;
      let rawBody = '';
      req.on('data', chunk => rawBody += chunk.toString());
      req.on('end', () => {
        cognitionAuthorityModeBody = JSON.parse(rawBody || '{}');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          configured_mode: cognitionAuthorityModeBody.mode,
          mode_source: 'operator',
          execution_authority: false,
          calibration: { readiness: 'insufficient_data', sample_count: 0 },
          governor: { required_promotion_cycles: 3, promotion_streak: 0 },
          change: { previous_mode: 'shadow', mode: 'adaptive', execution_authority: false }
        }));
      });
    } else if (req.url.startsWith('/director/supervision/cycles/') && req.url.endsWith('/reconcile')) {
      supervisorReconciliationHeaders = req.headers;
      let rawBody = '';
      req.on('data', chunk => rawBody += chunk.toString());
      req.on('end', () => {
        supervisorReconciliationBody = JSON.parse(rawBody || '{}');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'failed', provider_replay_performed: false, grants_execution_authority: false }));
      });
    } else if (req.url === '/director/workload/identities/director' && req.method === 'POST') {
      workloadIdentityProvisionHeaders = req.headers;
      let rawBody = '';
      req.on('data', chunk => rawBody += chunk.toString());
      req.on('end', () => {
        workloadIdentityProvisionBody = JSON.parse(rawBody || '{}');
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ created: true, workspace_id: req.headers['x-workspace-id'], key_enrolled: false }));
      });
    } else if (req.url === '/director/workload/keys' && req.method === 'POST') {
      workloadKeyEnrollmentHeaders = req.headers;
      let rawBody = '';
      req.on('data', chunk => rawBody += chunk.toString());
      req.on('end', () => {
        workloadKeyEnrollmentBody = JSON.parse(rawBody || '{}');
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ enrolled: true, workspace_id: req.headers['x-workspace-id'] }));
      });
    } else if (req.url === '/director/workload/nonce' && req.method === 'POST') {
      workloadNonceHeaders = req.headers;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        nonce: 'nonce-test',
        purpose: 'issuance',
        expires_in: 60,
        token_endpoint_uri: 'https://api.example/workload/token',
        workspace_id: req.headers['x-workspace-id']
      }));
    } else if (req.url === '/director/missions' || req.url.startsWith('/director/missions?') || req.url.startsWith('/director/missions/')) {
      directorRuntimeHeaders = req.headers;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ mission_id: 'mission-a', workspace_id: req.headers['x-workspace-id'], events: [] }));
    } else if (req.url.startsWith('/api/v1/keys/engineering-worker') && req.method === 'POST') {
      engineeringWorkerCredentialHeaders = req.headers;
      let rawBody = '';
      req.on('data', chunk => rawBody += chunk.toString());
      req.on('end', () => {
        engineeringWorkerCredentialBody = JSON.parse(rawBody || '{}');
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, key_id: 'worker-key-test', credential_purpose: 'engineering_worker' }));
      });
    } else if (req.url.startsWith('/api/v1/admin/knowledge/lightweight-review')) {
      knowledgeReviewRuntimeHeaders = req.headers;
      res.writeHead(req.headers['x-kcpg-context-actor-role'] === 'admin' ? 200 : 403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(req.headers['x-kcpg-context-actor-role'] === 'admin' ? { ok: true, read_only: true } : { detail: 'Human workspace administrator authority required' }));
    } else if (req.url.startsWith('/api/v1/business-activation/knowledge/read')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'COVERED', answerable: true }));
    } else if (req.url.startsWith('/api/v1/business-activation/extractions')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, extraction_id: 'extraction-1' }));
    } else {
      res.writeHead(404);
      res.end();
    }
  });
  mockBackend.listen(10000);
});

test.after(() => {
  if (mockBackend) mockBackend.close();
});

test('canonical routes are mounted and health is public', async () => {
  const { server, port } = await listen(createApp());
  try {
    const health = await request(port, { path: '/health/live' });
    assert.equal(health.status, 200);
    assert.equal(health.body.service, 'kcpg');

    const protectedRoute = await request(port, { path: '/api/v1/control-plane/overview' });
    assert.equal(protectedRoute.status, 401);
  } finally {
    server.close();
  }
});

test('session exchange creates an HttpOnly cookie and cookie authenticates subsequent requests', async () => {
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    assert.equal(session.body.workspaceId, 'workspace-1');
    assert.equal(session.body.token, undefined, 'session JWT must not be exposed to browser JavaScript');
    assert.match(session.headers['set-cookie'][0], /HttpOnly/);
    assert.match(session.headers['set-cookie'][0], /SameSite=Lax/);

    const me = await request(port, {
      path: '/api/v1/auth/me',
      headers: { cookie: session.headers['set-cookie'][0].split(';')[0] },
    });
    assert.equal(me.status, 200);
    assert.equal(me.body.sub, 'integration-user');
    assert.equal(me.body.role, 'operator');
  } finally {
    server.close();
  }
});


test('login forwards a remembered workspace preference for backend authorization', async () => {
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password', workspace_id: 'workspace-2' },
    });
    assert.equal(session.status, 200);
    assert.equal(session.body.workspaceId, 'workspace-2');
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const refreshed = await request(port, {
      path: '/api/v1/auth/session',
      headers: { cookie },
    });
    assert.equal(refreshed.status, 200);
    assert.equal(refreshed.body.workspaceId, 'workspace-2');
  } finally {
    server.close();
  }
});

test('session authority comes from KDO, not browser-supplied role or scope fields', async () => {
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password', role: 'owner', scopes: ['*'] },
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.role, 'operator');
    assert.match(response.headers['set-cookie'][0], /HttpOnly/);

    const legacy = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { credential: 'browser-token-is-no-longer-accepted' },
    });
    assert.equal(legacy.status, 400);
    assert.equal(legacy.headers['set-cookie'], undefined);
  } finally {
    server.close();
  }
});

test('workspace switch uses the existing HttpOnly session, not a browser identity token', async () => {
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const switched = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session/workspace',
      headers: { origin: 'http://localhost:5173', cookie },
      body: { workspace_id: 'workspace-2' },
    });
    assert.equal(switched.status, 200);
    assert.equal(switched.body.workspaceId, 'workspace-2');
    assert.match(switched.headers['set-cookie'][0], /HttpOnly/);
  } finally {
    server.close();
  }
});

test('session creation fails closed when canonical identity exchange is disabled', async () => {
  const previous = config.python.identityExchangeEnabled;
  config.python.identityExchangeEnabled = false;
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(response.status, 503);
    assert.equal(response.body.error.code, 'IDENTITY_EXCHANGE_DISABLED');
    assert.equal(response.headers['set-cookie'], undefined);
  } finally {
    config.python.identityExchangeEnabled = previous;
    server.close();
  }
});

test('session creation fails closed when the service credential is missing', async () => {
  const previous = config.python.serviceToken;
  config.python.serviceToken = '';
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(response.status, 503);
    assert.equal(response.body.error.code, 'IDENTITY_EXCHANGE_SERVICE_CREDENTIAL_MISSING');
    assert.equal(response.headers['set-cookie'], undefined);
  } finally {
    config.python.serviceToken = previous;
    server.close();
  }
});

test('session creation fails closed when the identity exchange backend is unavailable', async () => {
  const previous = config.python.baseUrl;
  config.python.baseUrl = 'http://127.0.0.1:1';
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(response.status, 502);
    assert.equal(response.body.error.code, 'UPSTREAM_ERROR');
    assert.equal(response.headers['set-cookie'], undefined);
  } finally {
    config.python.baseUrl = previous;
    server.close();
  }
});

test('session exchange rejects invalid credentials', async () => {
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'wrong-password' },
    });
    assert.equal(response.status, 401);
    assert.equal(response.body.error.message, 'Invalid email or password');
  } finally {
    server.close();
  }
});

test('cross-origin state-changing requests are rejected', async () => {
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'https://evil.example' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(response.status, 403);
  } finally {
    server.close();
  }
});

test('command discovery exposes the registry authorization contract to Control Plane clients', async () => {
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];

    const response = await request(port, {
      path: '/api/v1/commands',
      headers: { cookie },
    });
    assert.equal(response.status, 200);
    const command = response.body.commands.find((entry) => entry.id === 'api_key.generate');
    assert.ok(command, 'API-key generation command must be discoverable');
    assert.deepEqual(command.scopes, ['control.write', 'security.write']);
    assert.equal(command.minRole, 'owner');
    assert.equal(command.workspaceRequired, true);

    const factConfirmation = response.body.commands.find((entry) => entry.id === 'business_activation.facts.confirm');
    assert.ok(factConfirmation, 'Business Activation fact confirmation must be discoverable');
    assert.deepEqual(factConfirmation.scopes, ['control.write', 'knowledge.write']);
    assert.equal(factConfirmation.minRole, 'operator');
  } finally {
    server.close();
  }
});


test('Business Activation read POSTs require control.read while extraction remains an operator write', async () => {
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'reader@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];

    const knowledge = await request(port, {
      method: 'POST',
      path: '/api/v1/business-activation/knowledge/read',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-1' },
      body: { workspace_id: 'workspace-1', fact_type: 'business_knowledge', limit: 1 },
    });
    assert.equal(knowledge.status, 200);
    assert.equal(knowledge.body.status, 'COVERED');

    const crossWorkspaceRead = await request(port, {
      method: 'POST',
      path: '/api/v1/business-activation/knowledge/read',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-2' },
      body: { workspace_id: 'workspace-2', fact_type: 'business_knowledge', limit: 1 },
    });
    assert.equal(crossWorkspaceRead.status, 403, 'read route cannot cross the authenticated workspace boundary');

    const extraction = await request(port, {
      method: 'POST',
      path: '/api/v1/business-activation/extractions',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-1' },
      body: { workspace_id: 'workspace-1', operator_text: 'A local retail business', fact_types_in_scope: ['business_knowledge'] },
    });
    assert.equal(extraction.status, 403, 'viewer with read scope cannot create extraction records');

    const operatorSession = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'operator@example.test', password: 'valid-password' },
    });
    assert.equal(operatorSession.status, 200);
    const operatorCookie = operatorSession.headers['set-cookie'][0].split(';')[0];
    const operatorExtraction = await request(port, {
      method: 'POST',
      path: '/api/v1/business-activation/extractions',
      headers: { origin: 'http://localhost:5173', cookie: operatorCookie, 'X-Workspace-ID': 'workspace-1' },
      body: { workspace_id: 'workspace-1', operator_text: 'A local retail business', fact_types_in_scope: ['business_knowledge'] },
    });
    assert.equal(operatorExtraction.status, 200, 'operator with control.write may create extraction records');

    const unauthenticatedRead = await request(port, {
      method: 'POST',
      path: '/api/v1/business-activation/knowledge/read',
      headers: { origin: 'http://localhost:5173', 'X-Workspace-ID': 'workspace-1' },
      body: { workspace_id: 'workspace-1', fact_type: 'business_knowledge', limit: 1 },
    });
    assert.equal(unauthenticatedRead.status, 401, 'knowledge read still requires an authenticated gateway session');
  } finally {
    server.close();
  }
});

test('API-key generation command forwards requested scopes and bounded expiry fields', () => {
  const command = COMMANDS['api_key.generate'];
  assert.ok(command);
  assert.deepEqual(command.bodyKeys, ['label', 'scopes', 'expires_in_days', 'workspace_id']);
});



test('Director mission runtime proxy forwards a signed human actor envelope', async () => {
  directorRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      path: '/director/missions/mission-a/orchestration/timeline?limit=25',
      headers: { cookie },
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.workspace_id, 'workspace-1');
    assert.ok(directorRuntimeHeaders);
    assert.equal(directorRuntimeHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(directorRuntimeHeaders['x-kcpg-context-actor-role'], 'operator');
    assert.equal(directorRuntimeHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.equal(directorRuntimeHeaders['x-kcpg-context-platform-role'], undefined, 'ordinary mission operators retain the legacy workspace-only signed context');
    const canonical = [
      directorRuntimeHeaders['x-kcpg-context-timestamp'],
      directorRuntimeHeaders['x-kcpg-context-request-id'],
      directorRuntimeHeaders['x-kcpg-context-workspace-id'],
      directorRuntimeHeaders['x-kcpg-context-actor-id'],
      directorRuntimeHeaders['x-kcpg-context-actor-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(directorRuntimeHeaders['x-kcpg-context-signature'], expectedSignature);
  } finally {
    server.close();
  }
});

test('Director workspace mission index forwards a signed human actor envelope', async () => {
  directorRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      path: '/director/missions?limit=25&offset=0',
      headers: { cookie },
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.workspace_id, 'workspace-1');
    assert.ok(directorRuntimeHeaders);
    assert.equal(directorRuntimeHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(directorRuntimeHeaders['x-kcpg-context-actor-role'], 'operator');
    assert.equal(directorRuntimeHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.match(directorRuntimeHeaders['x-kcpg-context-signature'], /^[a-f0-9]{64}$/);
  } finally {
    server.close();
  }
});

test('Director mission runtime proxy denies viewer task assignment', async () => {
  directorRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'reader@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/director/missions/mission-a/orchestration/tasks/task-a/assign',
      headers: { cookie },
      body: { engine_id: 'content_intelligence' },
    });
    assert.equal(response.status, 403);
    assert.equal(directorRuntimeHeaders, null);
  } finally {
    server.close();
  }
});


test('Director mission runtime mutations cannot bypass durable KCPG command transactions', async () => {
  directorRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/director/missions/mission-a/orchestration/tasks/task-a/assign',
      headers: { cookie },
      body: { engine_id: 'content_intelligence' },
    });
    assert.equal(response.status, 409);
    assert.equal(response.body.error.code, 'DIRECTOR_RUNTIME_COMMAND_GATEWAY_REQUIRED');
    assert.equal(directorRuntimeHeaders, null);
  } finally {
    server.close();
  }
});


test('Director task approval and rejection cannot bypass durable KCPG command transactions', async () => {
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    for (const decision of ['approve', 'reject']) {
      const response = await request(port, {
        method: 'POST',
        path: `/director/tasks/task-a/${decision}`,
        headers: { cookie },
        body: {},
      });
      assert.equal(response.status, 409);
      assert.equal(response.body.error.code, 'DIRECTOR_RUNTIME_COMMAND_GATEWAY_REQUIRED');
    }
  } finally {
    server.close();
  }
});


test('admin lightweight knowledge review is exposed as a read-only sensitive POST with signed human admin context', async () => {
  knowledgeReviewRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'admin@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];

    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/admin/knowledge/lightweight-review',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-1' },
      body: {},
    });
    assert.equal(response.status, 200);
    assert.deepEqual(response.body, { ok: true, read_only: true });
    assert.ok(knowledgeReviewRuntimeHeaders);
    assert.equal(knowledgeReviewRuntimeHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(knowledgeReviewRuntimeHeaders['x-kcpg-context-actor-role'], 'admin');
    assert.equal(knowledgeReviewRuntimeHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.match(knowledgeReviewRuntimeHeaders['x-kcpg-context-signature'], /^[a-f0-9]{64}$/);
  } finally {
    server.close();
  }
});

test('admin lightweight knowledge review leaves administrator enforcement to KDO and rejects operator role', async () => {
  knowledgeReviewRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'operator@example.test', password: 'valid-password' },
    });
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/admin/knowledge/lightweight-review',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-1' },
      body: {},
    });
    assert.equal(response.status, 403);
    assert.equal(knowledgeReviewRuntimeHeaders['x-kcpg-context-actor-role'], 'operator');
  } finally {
    server.close();
  }
});

test('admin lightweight knowledge review rejects cross-workspace context before forwarding', async () => {
  knowledgeReviewRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'admin@example.test', password: 'valid-password' },
    });
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/admin/knowledge/lightweight-review',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-2' },
      body: {},
    });
    assert.equal(response.status, 403);
    assert.equal(knowledgeReviewRuntimeHeaders, null);
  } finally {
    server.close();
  }
});

test('admin lightweight knowledge review requires an authenticated session', async () => {
  knowledgeReviewRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/admin/knowledge/lightweight-review',
      headers: { origin: 'http://localhost:5173', 'X-Workspace-ID': 'workspace-1' },
      body: {},
    });
    assert.equal(response.status, 401);
    assert.equal(knowledgeReviewRuntimeHeaders, null);
  } finally {
    server.close();
  }
});


test('admin lightweight knowledge review apply requires admin control.write and forwards signed human context', async () => {
  knowledgeReviewRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'admin-writer@example.test', password: 'valid-password' },
    });
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/admin/knowledge/lightweight-review/apply',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-1' },
      body: {},
    });
    assert.equal(response.status, 200);
    assert.equal(knowledgeReviewRuntimeHeaders['x-kcpg-context-actor-role'], 'admin');
  } finally {
    server.close();
  }
});


test('Persistent Director reconciliation requires platform Super Admin and forwards signed platform context', async () => {
  supervisorReconciliationHeaders = null;
  supervisorReconciliationBody = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'superadmin@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    assert.equal(session.body.platformRole, 'super_admin');
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = {
      expected_version: 2,
      idempotency_key: 'director-reconcile:cycle-test',
      evidence_refs: ['render-log:test', 'github-pr:test', 'supabase-migration:test'],
      reason_code: 'live_test_commit_digest_mismatch',
    };
    const response = await request(port, {
      method: 'POST',
      path: '/director/supervision/cycles/supervisor-cycle:test/reconcile',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.status, 'failed');
    assert.ok(supervisorReconciliationHeaders);
    assert.equal(supervisorReconciliationHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(supervisorReconciliationHeaders['x-kcpg-context-platform-role'], 'super_admin');
    assert.equal(supervisorReconciliationHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.deepEqual(supervisorReconciliationBody, body);
    const canonical = [
      supervisorReconciliationHeaders['x-kcpg-context-timestamp'],
      supervisorReconciliationHeaders['x-kcpg-context-request-id'],
      supervisorReconciliationHeaders['x-kcpg-context-workspace-id'],
      supervisorReconciliationHeaders['x-kcpg-context-actor-id'],
      supervisorReconciliationHeaders['x-kcpg-context-actor-role'],
      supervisorReconciliationHeaders['x-kcpg-context-platform-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(supervisorReconciliationHeaders['x-kcpg-context-signature'], expectedSignature);
  } finally {
    server.close();
  }
});

test('Persistent Director reconciliation is rejected for workspace operators', async () => {
  supervisorReconciliationHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/director/supervision/cycles/supervisor-cycle:test/reconcile',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body: {
        expected_version: 2,
        idempotency_key: 'director-reconcile:cycle-test',
        evidence_refs: ['render-log:test'],
        reason_code: 'live_test_commit_digest_mismatch',
      },
    });
    assert.equal(response.status, 403);
    assert.equal(supervisorReconciliationHeaders, null);
  } finally {
    server.close();
  }
});


test('Director strategic plan revision requires and forwards signed platform Super Admin context', async () => {
  strategicPlanRevisionHeaders = null;
  strategicPlanRevisionBody = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'superadmin@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = {
      success_criteria: ['The proposed task lifecycle can be verified.'],
      constraints: ['No task admission or execution occurs during revision.'],
      expected_source_context_fingerprint: 'a'.repeat(64),
      expected_revision: 0,
      idempotency_key: 'director-plan-revision-test-1',
      reason: 'Restore measurable proposal outcomes and boundaries.',
    };
    const response = await request(port, {
      method: 'PATCH',
      path: '/director/strategic-plans/dplan-test/revise',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.plan_id, 'dplan-test');
    assert.ok(strategicPlanRevisionHeaders);
    assert.equal(strategicPlanRevisionHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(strategicPlanRevisionHeaders['x-kcpg-context-platform-role'], 'super_admin');
    assert.equal(strategicPlanRevisionHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.deepEqual(strategicPlanRevisionBody, body);
    const canonical = [
      strategicPlanRevisionHeaders['x-kcpg-context-timestamp'],
      strategicPlanRevisionHeaders['x-kcpg-context-request-id'],
      strategicPlanRevisionHeaders['x-kcpg-context-workspace-id'],
      strategicPlanRevisionHeaders['x-kcpg-context-actor-id'],
      strategicPlanRevisionHeaders['x-kcpg-context-actor-role'],
      strategicPlanRevisionHeaders['x-kcpg-context-platform-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(strategicPlanRevisionHeaders['x-kcpg-context-signature'], expectedSignature);
  } finally {
    server.close();
  }
});

test('Director strategic plan revision rejects workspace operators before forwarding', async () => {
  strategicPlanRevisionHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'PATCH',
      path: '/director/strategic-plans/dplan-test/revise',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body: {
        success_criteria: ['A verifiable criterion.'],
        expected_source_context_fingerprint: 'a'.repeat(64),
        expected_revision: 0,
        idempotency_key: 'director-plan-revision-test-2',
        reason: 'A normal workspace operator must not change platform plans.',
      },
    });
    assert.equal(response.status, 403);
    assert.equal(strategicPlanRevisionHeaders, null);
  } finally {
    server.close();
  }
});


test('Director cognition authority read requires and forwards signed platform Super Admin context', async () => {
  cognitionAuthorityReadHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'superadmin@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      path: '/director/platform/cognition/authority',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.configured_mode, 'adaptive');
    assert.ok(cognitionAuthorityReadHeaders);
    assert.equal(cognitionAuthorityReadHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(cognitionAuthorityReadHeaders['x-kcpg-context-platform-role'], 'super_admin');
    assert.equal(cognitionAuthorityReadHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    const canonical = [
      cognitionAuthorityReadHeaders['x-kcpg-context-timestamp'],
      cognitionAuthorityReadHeaders['x-kcpg-context-request-id'],
      cognitionAuthorityReadHeaders['x-kcpg-context-workspace-id'],
      cognitionAuthorityReadHeaders['x-kcpg-context-actor-id'],
      cognitionAuthorityReadHeaders['x-kcpg-context-actor-role'],
      cognitionAuthorityReadHeaders['x-kcpg-context-platform-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(cognitionAuthorityReadHeaders['x-kcpg-context-signature'], expectedSignature);
  } finally {
    server.close();
  }
});

test('Director adaptive cognition mode change requires signed platform Super Admin context', async () => {
  cognitionAuthorityModeHeaders = null;
  cognitionAuthorityModeBody = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'superadmin@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = {
      mode: 'adaptive',
      reason: 'Enable adaptive cognition for development testing while retaining calibration and promotion gates.',
    };
    const response = await request(port, {
      method: 'POST',
      path: '/director/platform/cognition/authority/mode',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.configured_mode, 'adaptive');
    assert.equal(response.body.execution_authority, false);
    assert.deepEqual(cognitionAuthorityModeBody, body);
    assert.ok(cognitionAuthorityModeHeaders);
    assert.equal(cognitionAuthorityModeHeaders['x-kcpg-context-platform-role'], 'super_admin');
    const canonical = [
      cognitionAuthorityModeHeaders['x-kcpg-context-timestamp'],
      cognitionAuthorityModeHeaders['x-kcpg-context-request-id'],
      cognitionAuthorityModeHeaders['x-kcpg-context-workspace-id'],
      cognitionAuthorityModeHeaders['x-kcpg-context-actor-id'],
      cognitionAuthorityModeHeaders['x-kcpg-context-actor-role'],
      cognitionAuthorityModeHeaders['x-kcpg-context-platform-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(cognitionAuthorityModeHeaders['x-kcpg-context-signature'], expectedSignature);
  } finally {
    server.close();
  }
});

test('Director cognition authority mode rejects workspace operators before forwarding', async () => {
  cognitionAuthorityModeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/director/platform/cognition/authority/mode',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body: {
        mode: 'adaptive',
        reason: 'Workspace operators cannot change platform cognition authority.',
      },
    });
    assert.equal(response.status, 403);
    assert.equal(cognitionAuthorityModeHeaders, null);
  } finally {
    server.close();
  }
});


test('Engineering Worker credential issuance forwards signed human workspace authority and blocks lower roles', async () => {
  engineeringWorkerCredentialHeaders = null;
  engineeringWorkerCredentialBody = null;
  const { server, port } = await listen(createApp());
  try {
    const ownerSession = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'superadmin@example.test', password: 'valid-password' },
    });
    assert.equal(ownerSession.status, 200);
    const ownerCookie = ownerSession.headers['set-cookie'][0].split(';')[0];
    const payload = { tenant_id: 'workspace-1', expires_in_days: 90 };
    const issued = await request(port, {
      method: 'POST',
      path: '/api/v1/keys/engineering-worker',
      headers: { origin: 'http://localhost:5173', cookie: ownerCookie, 'X-Workspace-ID': 'workspace-1' },
      body: payload,
    });
    assert.equal(issued.status, 201);
    assert.ok(engineeringWorkerCredentialHeaders);
    assert.equal(engineeringWorkerCredentialHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(engineeringWorkerCredentialHeaders['x-kcpg-context-actor-role'], 'owner');
    assert.equal(engineeringWorkerCredentialHeaders['x-kcpg-context-platform-role'], 'super_admin');
    assert.equal(engineeringWorkerCredentialHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.deepEqual(engineeringWorkerCredentialBody, { ...payload, workspace_id: 'workspace-1' });
    const canonical = [
      engineeringWorkerCredentialHeaders['x-kcpg-context-timestamp'],
      engineeringWorkerCredentialHeaders['x-kcpg-context-request-id'],
      engineeringWorkerCredentialHeaders['x-kcpg-context-workspace-id'],
      engineeringWorkerCredentialHeaders['x-kcpg-context-actor-id'],
      engineeringWorkerCredentialHeaders['x-kcpg-context-actor-role'],
      engineeringWorkerCredentialHeaders['x-kcpg-context-platform-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(engineeringWorkerCredentialHeaders['x-kcpg-context-signature'], expectedSignature);

    engineeringWorkerCredentialHeaders = null;
    const operatorSession = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(operatorSession.status, 200);
    const operatorCookie = operatorSession.headers['set-cookie'][0].split(';')[0];
    const denied = await request(port, {
      method: 'POST',
      path: '/api/v1/keys/engineering-worker',
      headers: { origin: 'http://localhost:5173', cookie: operatorCookie, 'X-Workspace-ID': 'workspace-1' },
      body: payload,
    });
    assert.equal(denied.status, 403);
    assert.equal(engineeringWorkerCredentialHeaders, null, 'lower-privilege request must be rejected before backend forwarding');
  } finally {
    server.close();
  }
});



test('workspace admission policy write forwards signed owner/admin identity and revision contract', async () => {
  workspaceAdmissionPolicyHeaders = null;
  workspaceAdmissionPolicyBody = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'admin-writer@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = {
      policy: {
        schema_version: 'kdo.director.mission-admission-policy.v1',
        enabled: true,
        auto_admit_actions: ['scheduled_content_research'],
        approval_modes: { scheduled_content_research: 'none', content_publish: 'dual' },
        max_estimated_tokens: 12000,
        max_tasks: 5,
        allowed_specialists: [
          { engine_id: 'content_intelligence', capability: 'research.analyze' },
          { engine_id: 'content_drafting', capability: 'content.draft_text' },
        ],
      },
      expected_revision: 0,
      reason: 'Authorize bounded scheduled research and text drafting for this workspace.',
    };
    const response = await request(port, {
      method: 'PUT',
      path: '/director/workspace/admission-policy',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.saved, true);
    assert.ok(workspaceAdmissionPolicyHeaders);
    assert.equal(workspaceAdmissionPolicyHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(workspaceAdmissionPolicyHeaders['x-kcpg-context-actor-role'], 'admin');
    assert.equal(workspaceAdmissionPolicyHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.deepEqual(workspaceAdmissionPolicyBody, body);
    const canonical = [
      workspaceAdmissionPolicyHeaders['x-kcpg-context-timestamp'],
      workspaceAdmissionPolicyHeaders['x-kcpg-context-request-id'],
      workspaceAdmissionPolicyHeaders['x-kcpg-context-workspace-id'],
      workspaceAdmissionPolicyHeaders['x-kcpg-context-actor-id'],
      workspaceAdmissionPolicyHeaders['x-kcpg-context-actor-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(workspaceAdmissionPolicyHeaders['x-kcpg-context-signature'], expectedSignature);
  } finally {
    server.close();
  }
});

test('workspace admission policy write is rejected for an operator before forwarding', async () => {
  workspaceAdmissionPolicyHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'PUT',
      path: '/director/workspace/admission-policy',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body: { policy: {}, expected_revision: 0, reason: 'Not an admin.' },
    });
    assert.equal(response.status, 403);
    assert.equal(workspaceAdmissionPolicyHeaders, null);
  } finally {
    server.close();
  }
});



test('Director initial workload nonce forwards signed human workspace context without a token', async () => {
  workloadNonceHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = {
      workspace_id: 'workspace-1',
      agent_id: 'director-workspace-1',
      public_jwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) },
    };
    const response = await request(port, {
      method: 'POST',
      path: '/director/workload/nonce',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.purpose, 'issuance');
    assert.equal(response.body.token_endpoint_uri, 'https://api.example/workload/token');
    assert.equal(workloadNonceHeaders['x-director-workload-token'], undefined);
    assert.equal(workloadNonceHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(workloadNonceHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    const canonical = [
      workloadNonceHeaders['x-kcpg-context-timestamp'],
      workloadNonceHeaders['x-kcpg-context-request-id'],
      workloadNonceHeaders['x-kcpg-context-workspace-id'],
      workloadNonceHeaders['x-kcpg-context-actor-id'],
      workloadNonceHeaders['x-kcpg-context-actor-role'],
    ].join('|');
    const expected = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(workloadNonceHeaders['x-kcpg-context-signature'], expected);
  } finally {
    server.close();
  }
});


test('Director workload identity provisioning forwards signed workspace admin context', async () => {
  workloadIdentityProvisionHeaders = null;
  workloadIdentityProvisionBody = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'admin-writer@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = { reason: 'Provision the bounded Director workload identity.' };
    const response = await request(port, {
      method: 'POST',
      path: '/director/workload/identities/director',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 201);
    assert.equal(response.body.created, true);
    assert.ok(workloadIdentityProvisionHeaders);
    assert.equal(workloadIdentityProvisionHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(workloadIdentityProvisionHeaders['x-kcpg-context-actor-role'], 'admin');
    assert.equal(workloadIdentityProvisionHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.deepEqual(workloadIdentityProvisionBody, body);
    const canonical = [
      workloadIdentityProvisionHeaders['x-kcpg-context-timestamp'],
      workloadIdentityProvisionHeaders['x-kcpg-context-request-id'],
      workloadIdentityProvisionHeaders['x-kcpg-context-workspace-id'],
      workloadIdentityProvisionHeaders['x-kcpg-context-actor-id'],
      workloadIdentityProvisionHeaders['x-kcpg-context-actor-role'],
    ].join('|');
    const expected = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(workloadIdentityProvisionHeaders['x-kcpg-context-signature'], expected);
  } finally {
    server.close();
  }
});

test('Director workload identity provisioning rejects operators before forwarding', async () => {
  workloadIdentityProvisionHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/director/workload/identities/director',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body: { reason: 'Operator must not provision Director identity.' },
    });
    assert.equal(response.status, 403);
    assert.equal(workloadIdentityProvisionHeaders, null);
  } finally {
    server.close();
  }
});

test('Director workload key enrollment forwards signed workspace admin context', async () => {
  workloadKeyEnrollmentHeaders = null;
  workloadKeyEnrollmentBody = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'admin-writer@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = {
      agent_id: 'director-workspace-1',
      public_jwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) },
      environment: 'production',
      reason: 'Enroll the Director public workload key.',
    };
    const response = await request(port, {
      method: 'POST',
      path: '/director/workload/keys',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 201);
    assert.ok(workloadKeyEnrollmentHeaders);
    assert.equal(workloadKeyEnrollmentHeaders['x-kcpg-context-actor-role'], 'admin');
    assert.equal(workloadKeyEnrollmentHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.deepEqual(workloadKeyEnrollmentBody, body);
    const canonical = [
      workloadKeyEnrollmentHeaders['x-kcpg-context-timestamp'],
      workloadKeyEnrollmentHeaders['x-kcpg-context-request-id'],
      workloadKeyEnrollmentHeaders['x-kcpg-context-workspace-id'],
      workloadKeyEnrollmentHeaders['x-kcpg-context-actor-id'],
      workloadKeyEnrollmentHeaders['x-kcpg-context-actor-role'],
    ].join('|');
    const expected = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(workloadKeyEnrollmentHeaders['x-kcpg-context-signature'], expected);
  } finally {
    server.close();
  }
});

test('Director workload key enrollment rejects operators before forwarding', async () => {
  workloadKeyEnrollmentHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/director/workload/keys',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body: { reason: 'Operator must not enroll a Director key.' },
    });
    assert.equal(response.status, 403);
    assert.equal(workloadKeyEnrollmentHeaders, null);
  } finally {
    server.close();
  }
});

test('canonical routes are mounted and health is public', async () => {
  const { server, port } = await listen(createApp());
  try {
    const health = await request(port, { path: '/health/live' });
    assert.equal(health.status, 200);
    assert.equal(health.body.service, 'kcpg');

    const protectedRoute = await request(port, { path: '/api/v1/control-plane/overview' });
    assert.equal(protectedRoute.status, 401);
  } finally {
    server.close();
  }
});

test('session exchange creates an HttpOnly cookie and cookie authenticates subsequent requests', async () => {
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    assert.equal(session.body.workspaceId, 'workspace-1');
    assert.equal(session.body.token, undefined, 'session JWT must not be exposed to browser JavaScript');
    assert.match(session.headers['set-cookie'][0], /HttpOnly/);
    assert.match(session.headers['set-cookie'][0], /SameSite=Lax/);

    const me = await request(port, {
      path: '/api/v1/auth/me',
      headers: { cookie: session.headers['set-cookie'][0].split(';')[0] },
    });
    assert.equal(me.status, 200);
    assert.equal(me.body.sub, 'integration-user');
    assert.equal(me.body.role, 'operator');
  } finally {
    server.close();
  }
});


test('login forwards a remembered workspace preference for backend authorization', async () => {
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password', workspace_id: 'workspace-2' },
    });
    assert.equal(session.status, 200);
    assert.equal(session.body.workspaceId, 'workspace-2');
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const refreshed = await request(port, {
      path: '/api/v1/auth/session',
      headers: { cookie },
    });
    assert.equal(refreshed.status, 200);
    assert.equal(refreshed.body.workspaceId, 'workspace-2');
  } finally {
    server.close();
  }
});

test('session authority comes from KDO, not browser-supplied role or scope fields', async () => {
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password', role: 'owner', scopes: ['*'] },
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.role, 'operator');
    assert.match(response.headers['set-cookie'][0], /HttpOnly/);

    const legacy = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { credential: 'browser-token-is-no-longer-accepted' },
    });
    assert.equal(legacy.status, 400);
    assert.equal(legacy.headers['set-cookie'], undefined);
  } finally {
    server.close();
  }
});

test('workspace switch uses the existing HttpOnly session, not a browser identity token', async () => {
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const switched = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session/workspace',
      headers: { origin: 'http://localhost:5173', cookie },
      body: { workspace_id: 'workspace-2' },
    });
    assert.equal(switched.status, 200);
    assert.equal(switched.body.workspaceId, 'workspace-2');
    assert.match(switched.headers['set-cookie'][0], /HttpOnly/);
  } finally {
    server.close();
  }
});

test('session creation fails closed when canonical identity exchange is disabled', async () => {
  const previous = config.python.identityExchangeEnabled;
  config.python.identityExchangeEnabled = false;
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(response.status, 503);
    assert.equal(response.body.error.code, 'IDENTITY_EXCHANGE_DISABLED');
    assert.equal(response.headers['set-cookie'], undefined);
  } finally {
    config.python.identityExchangeEnabled = previous;
    server.close();
  }
});

test('session creation fails closed when the service credential is missing', async () => {
  const previous = config.python.serviceToken;
  config.python.serviceToken = '';
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(response.status, 503);
    assert.equal(response.body.error.code, 'IDENTITY_EXCHANGE_SERVICE_CREDENTIAL_MISSING');
    assert.equal(response.headers['set-cookie'], undefined);
  } finally {
    config.python.serviceToken = previous;
    server.close();
  }
});

test('session creation fails closed when the identity exchange backend is unavailable', async () => {
  const previous = config.python.baseUrl;
  config.python.baseUrl = 'http://127.0.0.1:1';
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(response.status, 502);
    assert.equal(response.body.error.code, 'UPSTREAM_ERROR');
    assert.equal(response.headers['set-cookie'], undefined);
  } finally {
    config.python.baseUrl = previous;
    server.close();
  }
});

test('session exchange rejects invalid credentials', async () => {
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'wrong-password' },
    });
    assert.equal(response.status, 401);
    assert.equal(response.body.error.message, 'Invalid email or password');
  } finally {
    server.close();
  }
});

test('cross-origin state-changing requests are rejected', async () => {
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'https://evil.example' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(response.status, 403);
  } finally {
    server.close();
  }
});

test('command discovery exposes the registry authorization contract to Control Plane clients', async () => {
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];

    const response = await request(port, {
      path: '/api/v1/commands',
      headers: { cookie },
    });
    assert.equal(response.status, 200);
    const command = response.body.commands.find((entry) => entry.id === 'api_key.generate');
    assert.ok(command, 'API-key generation command must be discoverable');
    assert.deepEqual(command.scopes, ['control.write', 'security.write']);
    assert.equal(command.minRole, 'owner');
    assert.equal(command.workspaceRequired, true);

    const factConfirmation = response.body.commands.find((entry) => entry.id === 'business_activation.facts.confirm');
    assert.ok(factConfirmation, 'Business Activation fact confirmation must be discoverable');
    assert.deepEqual(factConfirmation.scopes, ['control.write', 'knowledge.write']);
    assert.equal(factConfirmation.minRole, 'operator');
  } finally {
    server.close();
  }
});


test('Business Activation read POSTs require control.read while extraction remains an operator write', async () => {
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'reader@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];

    const knowledge = await request(port, {
      method: 'POST',
      path: '/api/v1/business-activation/knowledge/read',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-1' },
      body: { workspace_id: 'workspace-1', fact_type: 'business_knowledge', limit: 1 },
    });
    assert.equal(knowledge.status, 200);
    assert.equal(knowledge.body.status, 'COVERED');

    const crossWorkspaceRead = await request(port, {
      method: 'POST',
      path: '/api/v1/business-activation/knowledge/read',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-2' },
      body: { workspace_id: 'workspace-2', fact_type: 'business_knowledge', limit: 1 },
    });
    assert.equal(crossWorkspaceRead.status, 403, 'read route cannot cross the authenticated workspace boundary');

    const extraction = await request(port, {
      method: 'POST',
      path: '/api/v1/business-activation/extractions',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-1' },
      body: { workspace_id: 'workspace-1', operator_text: 'A local retail business', fact_types_in_scope: ['business_knowledge'] },
    });
    assert.equal(extraction.status, 403, 'viewer with read scope cannot create extraction records');

    const operatorSession = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'operator@example.test', password: 'valid-password' },
    });
    assert.equal(operatorSession.status, 200);
    const operatorCookie = operatorSession.headers['set-cookie'][0].split(';')[0];
    const operatorExtraction = await request(port, {
      method: 'POST',
      path: '/api/v1/business-activation/extractions',
      headers: { origin: 'http://localhost:5173', cookie: operatorCookie, 'X-Workspace-ID': 'workspace-1' },
      body: { workspace_id: 'workspace-1', operator_text: 'A local retail business', fact_types_in_scope: ['business_knowledge'] },
    });
    assert.equal(operatorExtraction.status, 200, 'operator with control.write may create extraction records');

    const unauthenticatedRead = await request(port, {
      method: 'POST',
      path: '/api/v1/business-activation/knowledge/read',
      headers: { origin: 'http://localhost:5173', 'X-Workspace-ID': 'workspace-1' },
      body: { workspace_id: 'workspace-1', fact_type: 'business_knowledge', limit: 1 },
    });
    assert.equal(unauthenticatedRead.status, 401, 'knowledge read still requires an authenticated gateway session');
  } finally {
    server.close();
  }
});

test('API-key generation command forwards requested scopes and bounded expiry fields', () => {
  const command = COMMANDS['api_key.generate'];
  assert.ok(command);
  assert.deepEqual(command.bodyKeys, ['label', 'scopes', 'expires_in_days', 'workspace_id']);
});



test('Director mission runtime proxy forwards a signed human actor envelope', async () => {
  directorRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      path: '/director/missions/mission-a/orchestration/timeline?limit=25',
      headers: { cookie },
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.workspace_id, 'workspace-1');
    assert.ok(directorRuntimeHeaders);
    assert.equal(directorRuntimeHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(directorRuntimeHeaders['x-kcpg-context-actor-role'], 'operator');
    assert.equal(directorRuntimeHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.equal(directorRuntimeHeaders['x-kcpg-context-platform-role'], undefined, 'ordinary mission operators retain the legacy workspace-only signed context');
    const canonical = [
      directorRuntimeHeaders['x-kcpg-context-timestamp'],
      directorRuntimeHeaders['x-kcpg-context-request-id'],
      directorRuntimeHeaders['x-kcpg-context-workspace-id'],
      directorRuntimeHeaders['x-kcpg-context-actor-id'],
      directorRuntimeHeaders['x-kcpg-context-actor-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(directorRuntimeHeaders['x-kcpg-context-signature'], expectedSignature);
  } finally {
    server.close();
  }
});

test('Director workspace mission index forwards a signed human actor envelope', async () => {
  directorRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      path: '/director/missions?limit=25&offset=0',
      headers: { cookie },
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.workspace_id, 'workspace-1');
    assert.ok(directorRuntimeHeaders);
    assert.equal(directorRuntimeHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(directorRuntimeHeaders['x-kcpg-context-actor-role'], 'operator');
    assert.equal(directorRuntimeHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.match(directorRuntimeHeaders['x-kcpg-context-signature'], /^[a-f0-9]{64}$/);
  } finally {
    server.close();
  }
});

test('Director mission runtime proxy denies viewer task assignment', async () => {
  directorRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'reader@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/director/missions/mission-a/orchestration/tasks/task-a/assign',
      headers: { cookie },
      body: { engine_id: 'content_intelligence' },
    });
    assert.equal(response.status, 403);
    assert.equal(directorRuntimeHeaders, null);
  } finally {
    server.close();
  }
});


test('Director mission runtime mutations cannot bypass durable KCPG command transactions', async () => {
  directorRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/director/missions/mission-a/orchestration/tasks/task-a/assign',
      headers: { cookie },
      body: { engine_id: 'content_intelligence' },
    });
    assert.equal(response.status, 409);
    assert.equal(response.body.error.code, 'DIRECTOR_RUNTIME_COMMAND_GATEWAY_REQUIRED');
    assert.equal(directorRuntimeHeaders, null);
  } finally {
    server.close();
  }
});


test('Director task approval and rejection cannot bypass durable KCPG command transactions', async () => {
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    for (const decision of ['approve', 'reject']) {
      const response = await request(port, {
        method: 'POST',
        path: `/director/tasks/task-a/${decision}`,
        headers: { cookie },
        body: {},
      });
      assert.equal(response.status, 409);
      assert.equal(response.body.error.code, 'DIRECTOR_RUNTIME_COMMAND_GATEWAY_REQUIRED');
    }
  } finally {
    server.close();
  }
});


test('admin lightweight knowledge review is exposed as a read-only sensitive POST with signed human admin context', async () => {
  knowledgeReviewRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'admin@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];

    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/admin/knowledge/lightweight-review',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-1' },
      body: {},
    });
    assert.equal(response.status, 200);
    assert.deepEqual(response.body, { ok: true, read_only: true });
    assert.ok(knowledgeReviewRuntimeHeaders);
    assert.equal(knowledgeReviewRuntimeHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(knowledgeReviewRuntimeHeaders['x-kcpg-context-actor-role'], 'admin');
    assert.equal(knowledgeReviewRuntimeHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.match(knowledgeReviewRuntimeHeaders['x-kcpg-context-signature'], /^[a-f0-9]{64}$/);
  } finally {
    server.close();
  }
});

test('admin lightweight knowledge review leaves administrator enforcement to KDO and rejects operator role', async () => {
  knowledgeReviewRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'operator@example.test', password: 'valid-password' },
    });
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/admin/knowledge/lightweight-review',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-1' },
      body: {},
    });
    assert.equal(response.status, 403);
    assert.equal(knowledgeReviewRuntimeHeaders['x-kcpg-context-actor-role'], 'operator');
  } finally {
    server.close();
  }
});

test('admin lightweight knowledge review rejects cross-workspace context before forwarding', async () => {
  knowledgeReviewRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'admin@example.test', password: 'valid-password' },
    });
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/admin/knowledge/lightweight-review',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-2' },
      body: {},
    });
    assert.equal(response.status, 403);
    assert.equal(knowledgeReviewRuntimeHeaders, null);
  } finally {
    server.close();
  }
});

test('admin lightweight knowledge review requires an authenticated session', async () => {
  knowledgeReviewRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/admin/knowledge/lightweight-review',
      headers: { origin: 'http://localhost:5173', 'X-Workspace-ID': 'workspace-1' },
      body: {},
    });
    assert.equal(response.status, 401);
    assert.equal(knowledgeReviewRuntimeHeaders, null);
  } finally {
    server.close();
  }
});


test('admin lightweight knowledge review apply requires admin control.write and forwards signed human context', async () => {
  knowledgeReviewRuntimeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'admin-writer@example.test', password: 'valid-password' },
    });
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/api/v1/admin/knowledge/lightweight-review/apply',
      headers: { origin: 'http://localhost:5173', cookie, 'X-Workspace-ID': 'workspace-1' },
      body: {},
    });
    assert.equal(response.status, 200);
    assert.equal(knowledgeReviewRuntimeHeaders['x-kcpg-context-actor-role'], 'admin');
  } finally {
    server.close();
  }
});


test('Persistent Director reconciliation requires platform Super Admin and forwards signed platform context', async () => {
  supervisorReconciliationHeaders = null;
  supervisorReconciliationBody = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'superadmin@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    assert.equal(session.body.platformRole, 'super_admin');
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = {
      expected_version: 2,
      idempotency_key: 'director-reconcile:cycle-test',
      evidence_refs: ['render-log:test', 'github-pr:test', 'supabase-migration:test'],
      reason_code: 'live_test_commit_digest_mismatch',
    };
    const response = await request(port, {
      method: 'POST',
      path: '/director/supervision/cycles/supervisor-cycle:test/reconcile',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.status, 'failed');
    assert.ok(supervisorReconciliationHeaders);
    assert.equal(supervisorReconciliationHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(supervisorReconciliationHeaders['x-kcpg-context-platform-role'], 'super_admin');
    assert.equal(supervisorReconciliationHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.deepEqual(supervisorReconciliationBody, body);
    const canonical = [
      supervisorReconciliationHeaders['x-kcpg-context-timestamp'],
      supervisorReconciliationHeaders['x-kcpg-context-request-id'],
      supervisorReconciliationHeaders['x-kcpg-context-workspace-id'],
      supervisorReconciliationHeaders['x-kcpg-context-actor-id'],
      supervisorReconciliationHeaders['x-kcpg-context-actor-role'],
      supervisorReconciliationHeaders['x-kcpg-context-platform-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(supervisorReconciliationHeaders['x-kcpg-context-signature'], expectedSignature);
  } finally {
    server.close();
  }
});

test('Persistent Director reconciliation is rejected for workspace operators', async () => {
  supervisorReconciliationHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/director/supervision/cycles/supervisor-cycle:test/reconcile',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body: {
        expected_version: 2,
        idempotency_key: 'director-reconcile:cycle-test',
        evidence_refs: ['render-log:test'],
        reason_code: 'live_test_commit_digest_mismatch',
      },
    });
    assert.equal(response.status, 403);
    assert.equal(supervisorReconciliationHeaders, null);
  } finally {
    server.close();
  }
});


test('Director strategic plan revision requires and forwards signed platform Super Admin context', async () => {
  strategicPlanRevisionHeaders = null;
  strategicPlanRevisionBody = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'superadmin@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = {
      success_criteria: ['The proposed task lifecycle can be verified.'],
      constraints: ['No task admission or execution occurs during revision.'],
      expected_source_context_fingerprint: 'a'.repeat(64),
      expected_revision: 0,
      idempotency_key: 'director-plan-revision-test-1',
      reason: 'Restore measurable proposal outcomes and boundaries.',
    };
    const response = await request(port, {
      method: 'PATCH',
      path: '/director/strategic-plans/dplan-test/revise',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.plan_id, 'dplan-test');
    assert.ok(strategicPlanRevisionHeaders);
    assert.equal(strategicPlanRevisionHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(strategicPlanRevisionHeaders['x-kcpg-context-platform-role'], 'super_admin');
    assert.equal(strategicPlanRevisionHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.deepEqual(strategicPlanRevisionBody, body);
    const canonical = [
      strategicPlanRevisionHeaders['x-kcpg-context-timestamp'],
      strategicPlanRevisionHeaders['x-kcpg-context-request-id'],
      strategicPlanRevisionHeaders['x-kcpg-context-workspace-id'],
      strategicPlanRevisionHeaders['x-kcpg-context-actor-id'],
      strategicPlanRevisionHeaders['x-kcpg-context-actor-role'],
      strategicPlanRevisionHeaders['x-kcpg-context-platform-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(strategicPlanRevisionHeaders['x-kcpg-context-signature'], expectedSignature);
  } finally {
    server.close();
  }
});

test('Director strategic plan revision rejects workspace operators before forwarding', async () => {
  strategicPlanRevisionHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'PATCH',
      path: '/director/strategic-plans/dplan-test/revise',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body: {
        success_criteria: ['A verifiable criterion.'],
        expected_source_context_fingerprint: 'a'.repeat(64),
        expected_revision: 0,
        idempotency_key: 'director-plan-revision-test-2',
        reason: 'A normal workspace operator must not change platform plans.',
      },
    });
    assert.equal(response.status, 403);
    assert.equal(strategicPlanRevisionHeaders, null);
  } finally {
    server.close();
  }
});


test('Director cognition authority read requires and forwards signed platform Super Admin context', async () => {
  cognitionAuthorityReadHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'superadmin@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      path: '/director/platform/cognition/authority',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.configured_mode, 'adaptive');
    assert.ok(cognitionAuthorityReadHeaders);
    assert.equal(cognitionAuthorityReadHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(cognitionAuthorityReadHeaders['x-kcpg-context-platform-role'], 'super_admin');
    assert.equal(cognitionAuthorityReadHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    const canonical = [
      cognitionAuthorityReadHeaders['x-kcpg-context-timestamp'],
      cognitionAuthorityReadHeaders['x-kcpg-context-request-id'],
      cognitionAuthorityReadHeaders['x-kcpg-context-workspace-id'],
      cognitionAuthorityReadHeaders['x-kcpg-context-actor-id'],
      cognitionAuthorityReadHeaders['x-kcpg-context-actor-role'],
      cognitionAuthorityReadHeaders['x-kcpg-context-platform-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(cognitionAuthorityReadHeaders['x-kcpg-context-signature'], expectedSignature);
  } finally {
    server.close();
  }
});

test('Director adaptive cognition mode change requires signed platform Super Admin context', async () => {
  cognitionAuthorityModeHeaders = null;
  cognitionAuthorityModeBody = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'superadmin@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = {
      mode: 'adaptive',
      reason: 'Enable adaptive cognition for development testing while retaining calibration and promotion gates.',
    };
    const response = await request(port, {
      method: 'POST',
      path: '/director/platform/cognition/authority/mode',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.configured_mode, 'adaptive');
    assert.equal(response.body.execution_authority, false);
    assert.deepEqual(cognitionAuthorityModeBody, body);
    assert.ok(cognitionAuthorityModeHeaders);
    assert.equal(cognitionAuthorityModeHeaders['x-kcpg-context-platform-role'], 'super_admin');
    const canonical = [
      cognitionAuthorityModeHeaders['x-kcpg-context-timestamp'],
      cognitionAuthorityModeHeaders['x-kcpg-context-request-id'],
      cognitionAuthorityModeHeaders['x-kcpg-context-workspace-id'],
      cognitionAuthorityModeHeaders['x-kcpg-context-actor-id'],
      cognitionAuthorityModeHeaders['x-kcpg-context-actor-role'],
      cognitionAuthorityModeHeaders['x-kcpg-context-platform-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(cognitionAuthorityModeHeaders['x-kcpg-context-signature'], expectedSignature);
  } finally {
    server.close();
  }
});

test('Director cognition authority mode rejects workspace operators before forwarding', async () => {
  cognitionAuthorityModeHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/director/platform/cognition/authority/mode',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body: {
        mode: 'adaptive',
        reason: 'Workspace operators cannot change platform cognition authority.',
      },
    });
    assert.equal(response.status, 403);
    assert.equal(cognitionAuthorityModeHeaders, null);
  } finally {
    server.close();
  }
});


test('Engineering Worker credential issuance forwards signed human workspace authority and blocks lower roles', async () => {
  engineeringWorkerCredentialHeaders = null;
  engineeringWorkerCredentialBody = null;
  const { server, port } = await listen(createApp());
  try {
    const ownerSession = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'superadmin@example.test', password: 'valid-password' },
    });
    assert.equal(ownerSession.status, 200);
    const ownerCookie = ownerSession.headers['set-cookie'][0].split(';')[0];
    const payload = { tenant_id: 'workspace-1', expires_in_days: 90 };
    const issued = await request(port, {
      method: 'POST',
      path: '/api/v1/keys/engineering-worker',
      headers: { origin: 'http://localhost:5173', cookie: ownerCookie, 'X-Workspace-ID': 'workspace-1' },
      body: payload,
    });
    assert.equal(issued.status, 201);
    assert.ok(engineeringWorkerCredentialHeaders);
    assert.equal(engineeringWorkerCredentialHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(engineeringWorkerCredentialHeaders['x-kcpg-context-actor-role'], 'owner');
    assert.equal(engineeringWorkerCredentialHeaders['x-kcpg-context-platform-role'], 'super_admin');
    assert.equal(engineeringWorkerCredentialHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.deepEqual(engineeringWorkerCredentialBody, { ...payload, workspace_id: 'workspace-1' });
    const canonical = [
      engineeringWorkerCredentialHeaders['x-kcpg-context-timestamp'],
      engineeringWorkerCredentialHeaders['x-kcpg-context-request-id'],
      engineeringWorkerCredentialHeaders['x-kcpg-context-workspace-id'],
      engineeringWorkerCredentialHeaders['x-kcpg-context-actor-id'],
      engineeringWorkerCredentialHeaders['x-kcpg-context-actor-role'],
      engineeringWorkerCredentialHeaders['x-kcpg-context-platform-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(engineeringWorkerCredentialHeaders['x-kcpg-context-signature'], expectedSignature);

    engineeringWorkerCredentialHeaders = null;
    const operatorSession = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(operatorSession.status, 200);
    const operatorCookie = operatorSession.headers['set-cookie'][0].split(';')[0];
    const denied = await request(port, {
      method: 'POST',
      path: '/api/v1/keys/engineering-worker',
      headers: { origin: 'http://localhost:5173', cookie: operatorCookie, 'X-Workspace-ID': 'workspace-1' },
      body: payload,
    });
    assert.equal(denied.status, 403);
    assert.equal(engineeringWorkerCredentialHeaders, null, 'lower-privilege request must be rejected before backend forwarding');
  } finally {
    server.close();
  }
});



test('workspace admission policy write forwards signed owner/admin identity and revision contract', async () => {
  workspaceAdmissionPolicyHeaders = null;
  workspaceAdmissionPolicyBody = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'admin-writer@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = {
      policy: {
        schema_version: 'kdo.director.mission-admission-policy.v1',
        enabled: true,
        auto_admit_actions: ['scheduled_content_research'],
        approval_modes: { scheduled_content_research: 'none', content_publish: 'dual' },
        max_estimated_tokens: 12000,
        max_tasks: 5,
        allowed_specialists: [
          { engine_id: 'content_intelligence', capability: 'research.analyze' },
          { engine_id: 'content_drafting', capability: 'content.draft_text' },
        ],
      },
      expected_revision: 0,
      reason: 'Authorize bounded scheduled research and text drafting for this workspace.',
    };
    const response = await request(port, {
      method: 'PUT',
      path: '/director/workspace/admission-policy',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.saved, true);
    assert.ok(workspaceAdmissionPolicyHeaders);
    assert.equal(workspaceAdmissionPolicyHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(workspaceAdmissionPolicyHeaders['x-kcpg-context-actor-role'], 'admin');
    assert.equal(workspaceAdmissionPolicyHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.deepEqual(workspaceAdmissionPolicyBody, body);
    const canonical = [
      workspaceAdmissionPolicyHeaders['x-kcpg-context-timestamp'],
      workspaceAdmissionPolicyHeaders['x-kcpg-context-request-id'],
      workspaceAdmissionPolicyHeaders['x-kcpg-context-workspace-id'],
      workspaceAdmissionPolicyHeaders['x-kcpg-context-actor-id'],
      workspaceAdmissionPolicyHeaders['x-kcpg-context-actor-role'],
    ].join('|');
    const expectedSignature = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(workspaceAdmissionPolicyHeaders['x-kcpg-context-signature'], expectedSignature);
  } finally {
    server.close();
  }
});

test('workspace admission policy write is rejected for an operator before forwarding', async () => {
  workspaceAdmissionPolicyHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'PUT',
      path: '/director/workspace/admission-policy',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body: { policy: {}, expected_revision: 0, reason: 'Not an admin.' },
    });
    assert.equal(response.status, 403);
    assert.equal(workspaceAdmissionPolicyHeaders, null);
  } finally {
    server.close();
  }
});



test('Director initial workload nonce forwards signed human workspace context without a token', async () => {
  workloadNonceHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = {
      workspace_id: 'workspace-1',
      agent_id: 'director-workspace-1',
      public_jwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) },
    };
    const response = await request(port, {
      method: 'POST',
      path: '/director/workload/nonce',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.purpose, 'issuance');
    assert.equal(response.body.token_endpoint_uri, 'https://api.example/workload/token');
    assert.equal(workloadNonceHeaders['x-director-workload-token'], undefined);
    assert.equal(workloadNonceHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(workloadNonceHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    const canonical = [
      workloadNonceHeaders['x-kcpg-context-timestamp'],
      workloadNonceHeaders['x-kcpg-context-request-id'],
      workloadNonceHeaders['x-kcpg-context-workspace-id'],
      workloadNonceHeaders['x-kcpg-context-actor-id'],
      workloadNonceHeaders['x-kcpg-context-actor-role'],
    ].join('|');
    const expected = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(workloadNonceHeaders['x-kcpg-context-signature'], expected);
  } finally {
    server.close();
  }
});


test('Director workload identity provisioning forwards signed workspace admin context', async () => {
  workloadIdentityProvisionHeaders = null;
  workloadIdentityProvisionBody = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'admin-writer@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = { reason: 'Provision the bounded Director workload identity.' };
    const response = await request(port, {
      method: 'POST',
      path: '/director/workload/identities/director',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 201);
    assert.equal(response.body.created, true);
    assert.ok(workloadIdentityProvisionHeaders);
    assert.equal(workloadIdentityProvisionHeaders['x-kcpg-context-actor-id'], 'integration-user');
    assert.equal(workloadIdentityProvisionHeaders['x-kcpg-context-actor-role'], 'admin');
    assert.equal(workloadIdentityProvisionHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.deepEqual(workloadIdentityProvisionBody, body);
    const canonical = [
      workloadIdentityProvisionHeaders['x-kcpg-context-timestamp'],
      workloadIdentityProvisionHeaders['x-kcpg-context-request-id'],
      workloadIdentityProvisionHeaders['x-kcpg-context-workspace-id'],
      workloadIdentityProvisionHeaders['x-kcpg-context-actor-id'],
      workloadIdentityProvisionHeaders['x-kcpg-context-actor-role'],
    ].join('|');
    const expected = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(workloadIdentityProvisionHeaders['x-kcpg-context-signature'], expected);
  } finally {
    server.close();
  }
});

test('Director workload identity provisioning rejects operators before forwarding', async () => {
  workloadIdentityProvisionHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/director/workload/identities/director',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body: { reason: 'Operator must not provision Director identity.' },
    });
    assert.equal(response.status, 403);
    assert.equal(workloadIdentityProvisionHeaders, null);
  } finally {
    server.close();
  }
});

test('Director workload key enrollment forwards signed workspace admin context', async () => {
  workloadKeyEnrollmentHeaders = null;
  workloadKeyEnrollmentBody = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'admin-writer@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const body = {
      agent_id: 'director-workspace-1',
      public_jwk: { kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43) },
      environment: 'production',
      reason: 'Enroll the Director public workload key.',
    };
    const response = await request(port, {
      method: 'POST',
      path: '/director/workload/keys',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body,
    });
    assert.equal(response.status, 201);
    assert.ok(workloadKeyEnrollmentHeaders);
    assert.equal(workloadKeyEnrollmentHeaders['x-kcpg-context-actor-role'], 'admin');
    assert.equal(workloadKeyEnrollmentHeaders['x-kcpg-context-workspace-id'], 'workspace-1');
    assert.deepEqual(workloadKeyEnrollmentBody, body);
    const canonical = [
      workloadKeyEnrollmentHeaders['x-kcpg-context-timestamp'],
      workloadKeyEnrollmentHeaders['x-kcpg-context-request-id'],
      workloadKeyEnrollmentHeaders['x-kcpg-context-workspace-id'],
      workloadKeyEnrollmentHeaders['x-kcpg-context-actor-id'],
      workloadKeyEnrollmentHeaders['x-kcpg-context-actor-role'],
    ].join('|');
    const expected = require('node:crypto')
      .createHmac('sha256', process.env.KCPG_CONTEXT_SIGNING_SECRET)
      .update(canonical).digest('hex');
    assert.equal(workloadKeyEnrollmentHeaders['x-kcpg-context-signature'], expected);
  } finally {
    server.close();
  }
});

test('Director workload key enrollment rejects operators before forwarding', async () => {
  workloadKeyEnrollmentHeaders = null;
  const { server, port } = await listen(createApp());
  try {
    const session = await request(port, {
      method: 'POST',
      path: '/api/v1/auth/session',
      headers: { origin: 'http://localhost:5173' },
      body: { email: 'integration@example.test', password: 'valid-password' },
    });
    assert.equal(session.status, 200);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    const response = await request(port, {
      method: 'POST',
      path: '/director/workload/keys',
      headers: { cookie, 'X-Workspace-ID': 'workspace-1' },
      body: { reason: 'Operator must not enroll a Director key.' },
    });
    assert.equal(response.status, 403);
    assert.equal(workloadKeyEnrollmentHeaders, null);
  } finally {
    server.close();
  }
});
