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
