'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const source = fs.readFileSync(
  path.join(__dirname, '../../src/routes/systemTesting.js'),
  'utf8'
);

test('system testing BFF exposes read-only diagnostics plus a constrained operator whole-KDO enqueue', () => {
  for (const route of [
    "['GET /catalog', '/catalog']",
    "['GET /health', '/health']",
    "['POST /diagnostics', '/diagnostics']",
    "['POST /director/advisory', '/director/advisory']",
    "['GET /integrations', '/integrations']",
    "['POST /integrations/probe', '/integrations/probe']",
    "['GET /runs', '/runs']",
    "['GET /readiness', '/readiness']",
    "['GET /schedules', '/schedules']",
    "['GET /worker', '/worker']",
    "['POST /runs', '/runs']",
    "['GET /evidence', '/evidence']",
  ]) {
    assert.ok(source.includes(route), `missing allowlisted route: ${route}`);
  }

  for (const forbidden of [
    '/execute',
    '/recover',
    '/certify',
    '/cancel',
    'enqueue_run',
    '/execute',
  ]) {
    assert.ok(!source.includes(forbidden), `mutating route leaked into BFF: ${forbidden}`);
  }
});

test('system testing BFF enforces viewer scope and signs the authenticated workspace actor', () => {
  assert.match(source, /roleAtLeast\(req\.user\?\.role, 'viewer'\)/);
  assert.match(source, /hasScopes\(req\.user, \['control\.read'\]\)/);
  assert.match(source, /X-KCPG-Context-Workspace-ID/);
  assert.match(source, /X-KCPG-Context-Actor-ID/);
  assert.match(source, /createHmac\('sha256', secret\)/);
  assert.match(source, /\/api\/v1\/kdo\/system-testing/);
  assert.match(source, /validateStatus: \(\) => true/);
});


test('whole-KDO enqueue is operator/write scoped and hard-limited to read-only whole_kdo', () => {
  assert.match(source, /roleAtLeast\(req\.user\?\.role, 'operator'\)/);
  assert.match(source, /hasScopes\(req\.user, \['control\.write'\]\)/);
  assert.match(source, /body\.suite !== 'whole_kdo'/);
  assert.match(source, /body\.mode !== 'read_only'/);
  assert.match(source, /idempotency_key: `command-center:\$\{requestId\}`/);
});
