'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

test('Director proxy preserves upstream 401 status and structured workload errors', () => {
  const source = fs.readFileSync(
    path.join(__dirname, '../../src/routes/directorProxy.js'),
    'utf8'
  );

  assert.match(source, /if \(response\.status === 401\)/);
  assert.match(source, /logger\.warn\('director_upstream_unauthorized'/);
  assert.match(source, /upstreamErrorCode/);
  assert.match(source, /res\.status\(response\.status\)/);
  assert.doesNotMatch(source, /DIRECTOR_SERVICE_AUTH_FAILED/);
  assert.doesNotMatch(source, /director_service_auth_failed/);
});

test('audited worker-wave reconciliation passes only as a workspace-scoped operator mutation', () => {
  const source = fs.readFileSync(
    path.join(__dirname, '../../src/routes/directorProxy.js'),
    'utf8'
  );

  assert.ok(source.includes("const workerWaveReconciliation = req.method === 'POST'"), 'only POST reconciliation is allowlisted');
  assert.ok(source.includes('worker-waves') && source.includes('reconcile-stale'), 'only the canonical stale-wave route is allowlisted');
  assert.ok(source.includes('&& !workerWaveReconciliation;'), 'reconciliation is excluded from the generic mission runtime mutation gate');
  assert.ok(source.includes('|| advisoryWorkforceAssessment || workerWaveReconciliation;'), 'reconciliation remains workspace-scoped');
  assert.ok(source.includes('&& !route.workerWaveReconciliation'), 'reconciliation bypasses only the generic command-transaction rejection');
  // It remains a real mutation, so the shared authorization path requires
  // workspace role >= operator and both control.write + director.write.
  assert.ok(source.includes('const authorityMutation = route.mutating && !route.advisoryWorkforceAssessment;'), 'reconciliation remains classified as an authority mutation');
  assert.ok(source.includes("authorityMutation ? ['control.write', 'director.write']"), 'reconciliation requires both Director and control-plane write scopes');
});
