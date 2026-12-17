'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.PYTHON_SERVICE_TOKEN = 'test-internal-service-token';
process.env.KCPG_CONTEXT_SIGNING_SECRET = 'test-context-signing-secret-long-enough';
process.env.INSPECTION_RATE_LIMIT_MAX = '60';
process.env.INSPECTION_RATE_LIMIT_WINDOW_MS = '60000';

const {
  COLLECTION_NAMES,
  InspectionContractError,
  validateCollectionPayload,
  validateSourcesPayload,
  sanitizeItem,
} = require('../../src/contracts/workspaceInspection');
const inspectionRateLimit = require('../../src/services/inspectionRateLimit');

const routeSource = fs.readFileSync('src/routes/inspection.js', 'utf8');
const indexSource = fs.readFileSync('src/routes/index.js', 'utf8');
const bffSource = fs.readFileSync('src/routes/bff.js', 'utf8');
const limiterSource = fs.readFileSync('src/services/inspectionRateLimit.js', 'utf8');

function authority() {
  return {
    read_only: true,
    action_authority_granted: false,
    mutation_allowed: false,
    execution_allowed: false,
  };
}

function collectionPayload(overrides = {}) {
  return {
    schema: 'KDO.WorkspaceInspection/v1',
    stage: 'stage1_read_only',
    collection: 'decisions',
    workspace_id: 'ws-a',
    observed_at: new Date().toISOString(),
    source: {
      kind: 'durable_table',
      table: 'decisions',
      adapter: 'services.intelligence_brain_read_model.SupabaseTableSource',
      tenant_scope: 'workspace_id',
      migration: 'migrations/022_phase2_distributed_authority.sql',
      read_only: true,
    },
    pagination: { limit: 25, offset: 0, returned: 1, total: null, next_offset: null },
    items: [{ decision_id: 'dec-1', approved: true, risk_level: 'low' }],
    coverage: { complete: false, note: 'bounded stage 1 projection' },
    authority: authority(),
    correlation_id: 'corr-1',
    request_id: 'corr-1',
    ...overrides,
  };
}

function sourcesPayload() {
  return {
    schema: 'KDO.WorkspaceInspectionSources/v1',
    stage: 'stage1_read_only',
    workspace_id: 'ws-a',
    observed_at: new Date().toISOString(),
    correlation_id: 'corr-1',
    collections: COLLECTION_NAMES.map((name) => ({
      name,
      table: `table_${name.replace(/-/g, '_')}`,
      description: `Bounded ${name} projection.`,
      migration: 'migrations/000_example.sql',
      path: `/api/v1/inspection/workspace/{workspace_id}/${name}`,
      durable: true,
      tenant_scoped: true,
      read_only: true,
    })),
    coverage: { complete: false, note: 'bounded stage 1 projection' },
    authority: authority(),
  };
}

function validate(payload, options = {}) {
  return validateCollectionPayload(payload, {
    collection: 'decisions',
    workspaceId: 'ws-a',
    limit: 25,
    offset: 0,
    ...options,
  });
}

test('inspection router exposes exactly the six explicit GET routes', () => {
  const expected = ['sources', ...COLLECTION_NAMES];
  for (const name of expected) {
    assert.match(routeSource, new RegExp(`router\\.get\\('/workspace/:workspaceId/${name.replace('-', '\\-')}'`), `missing GET route: ${name}`);
  }
  assert.doesNotMatch(routeSource, /router\.all\s*\(/);
  assert.doesNotMatch(routeSource, /router\.(post|put|patch|delete)\s*\(/);
});

test('inspection router has no workload, command or execution path', () => {
  assert.doesNotMatch(routeSource, /workloadAuth\s*:/);
  assert.doesNotMatch(routeSource, /X-Director-Workload-Token/i);
  assert.doesNotMatch(routeSource, /X-Director-Workload-Proof/i);
  assert.doesNotMatch(routeSource, /commandId\s*:/);
  assert.doesNotMatch(routeSource, /commandTransaction|commandGateway|actionIntent|ActionIntent/);
  assert.doesNotMatch(routeSource, /require\('\.\.\/services\/cache'\)/);
});

test('inspection router requires a human session, active workspace and activation gate', () => {
  assert.match(routeSource, /requireAuth/);
  assert.match(routeSource, /principalType !== 'human'/);
  assert.match(routeSource, /activeWorkspace/);
  assert.match(routeSource, /config\.inspection\.enabled/);
  assert.match(routeSource, /INSPECTION_NOT_ACTIVATED/);
  assert.match(routeSource, /INSPECTION_RATE_LIMITER_UNAVAILABLE/);
});

test('inspection router is mounted before the generic BFF', () => {
  const inspectionMount = indexSource.indexOf("router.use('/api/v1/inspection'");
  const bffMount = indexSource.indexOf("router.use('/api/v1', bff)");
  assert.ok(inspectionMount >= 0, 'inspection mount missing');
  assert.ok(bffMount >= 0, 'bff mount missing');
  assert.ok(inspectionMount < bffMount, 'inspection must mount before the generic BFF');
});

test('the generic BFF does not expose inspection paths', () => {
  const readPrefixes = bffSource.match(/const READ_PREFIXES = \[([\s\S]*?)\];/)?.[1] || '';
  assert.doesNotMatch(readPrefixes, /'\/inspection'/);
});

test('rate limiter has no process-local fallback', () => {
  assert.doesNotMatch(limiterSource, /express-rate-limit/);
  assert.doesNotMatch(limiterSource, /new Map\(/);
  assert.match(limiterSource, /isReady/);
  assert.match(limiterSource, /InspectionRateLimitUnavailable/);
  assert.match(limiterSource, /inspectionStore/);
});

test('valid collection payload is rebuilt and sanitized', () => {
  const sanitized = validate(collectionPayload());
  assert.equal(sanitized.collection, 'decisions');
  assert.equal(sanitized.workspace_id, 'ws-a');
  assert.equal(sanitized.items[0].decision_id, 'dec-1');
  assert.equal(sanitized.authority.execution_allowed, false);
});

test('gateway redacts bearer tokens and emails in item strings', () => {
  const item = sanitizeItem({ decision_id: 'dec-1', action_name: 'Bearer abc.def-123 owner@example.test' });
  assert.equal(item.action_name, '[redacted:bearer] [redacted:email]');
});

test('contract rejects schema, workspace and unexpected-field drift', () => {
  assert.throws(() => validate(collectionPayload({ schema: 'Other/v1' })), InspectionContractError);
  assert.throws(() => validate(collectionPayload({ workspace_id: 'ws-b' })), InspectionContractError);
  assert.throws(() => validate(collectionPayload({ unexpected: true })), InspectionContractError);
});

test('contract rejects nested, sensitive, oversized and private-key item values', () => {
  assert.throws(() => validate(collectionPayload({ items: [{ nested: { a: 1 } }] })), InspectionContractError);
  assert.throws(() => validate(collectionPayload({ items: [{ secret_token: 'x' }] })), InspectionContractError);
  assert.throws(() => validate(collectionPayload({ items: [{ note: 'x'.repeat(2101) }] })), InspectionContractError);
  assert.throws(() => validate(collectionPayload({ items: [{ note: '-----BEGIN RSA PRIVATE KEY-----' }] })), InspectionContractError);
});

test('contract rejects authority escalation and pagination inconsistency', () => {
  assert.throws(() => validate(collectionPayload({
    authority: { ...authority(), mutation_allowed: true },
  })), InspectionContractError);
  assert.throws(() => validate(collectionPayload({
    pagination: { limit: 25, offset: 0, returned: 2, total: null, next_offset: null },
  })), InspectionContractError);
  assert.throws(() => validate(collectionPayload({
    pagination: { limit: 25, offset: 0, returned: 1, total: null, next_offset: 5 },
  })), InspectionContractError);
});

test('contract accepts the real backend decisions projection columns', () => {
  const sanitized = validate(collectionPayload({
    items: [{
      decision_id: 'dec-1',
      source: 'director',
      action_name: 'publish.dry_run',
      approved: true,
      correlation_id: 'corr-1',
      risk_level: 'low',
      outcome_at: '2026-12-17T16:00:00+00:00',
      outcome_score: 0.9,
      outcome_source: 'policy',
      created_at: '2026-12-17T16:00:00+00:00',
    }],
    coverage: {
      complete: false,
      note: 'Stage 1 exposes one bounded durable workspace-scoped table. It is not a complete system view and excludes process-local event/outbox state and unscoped sources.',
    },
  }));
  assert.equal(sanitized.items[0].decision_id, 'dec-1');
  assert.equal(sanitized.items[0].outcome_score, 0.9);
});

test('contract accepts a backend-truncated string within the marker allowance', () => {
  const truncated = `${'x'.repeat(2_000)}…[truncated 500 chars]`;
  const sanitized = validate(collectionPayload({ items: [{ note: truncated }] }));
  assert.equal(sanitized.items[0].note, truncated);
});

test('valid sources payload is accepted', () => {
  const sanitized = validateSourcesPayload(sourcesPayload(), { workspaceId: 'ws-a' });
  assert.deepEqual(sanitized.collections.map((c) => c.name), COLLECTION_NAMES);
  assert.equal(sanitized.authority.read_only, true);
});

test('sources contract rejects unknown, missing and mismatched descriptors', () => {
  const unknown = sourcesPayload();
  unknown.collections[0].name = 'audit-logs';
  assert.throws(() => validateSourcesPayload(unknown, { workspaceId: 'ws-a' }), InspectionContractError);

  const missing = sourcesPayload();
  missing.collections.pop();
  assert.throws(() => validateSourcesPayload(missing, { workspaceId: 'ws-a' }), InspectionContractError);

  const mismatched = sourcesPayload();
  mismatched.collections[0].path = '/api/v1/inspection/workspace/{workspace_id}/other';
  assert.throws(() => validateSourcesPayload(mismatched, { workspaceId: 'ws-a' }), InspectionContractError);
});

test('rate limiter fails closed without a ready shared store', async () => {
  inspectionRateLimit.__setStoreForTests(null);
  await assert.rejects(
    () => inspectionRateLimit.consumeInspectionRead({ principalId: 'actor-1', workspaceId: 'ws-a' }),
    (err) => err instanceof inspectionRateLimit.InspectionRateLimitUnavailable,
  );
});

test('rate limiter allows reads at or below the configured limit', async () => {
  inspectionRateLimit.__setStoreForTests({
    isReady: () => true,
    increment: async () => ({ totalHits: 60, resetTime: new Date(Date.now() + 30_000) }),
  });
  const result = await inspectionRateLimit.consumeInspectionRead({ principalId: 'actor-1', workspaceId: 'ws-a' });
  assert.equal(result.allowed, true);
  assert.ok(result.retryAfter >= 1);
});

test('rate limiter denies reads above the configured limit', async () => {
  inspectionRateLimit.__setStoreForTests({
    isReady: () => true,
    increment: async () => ({ totalHits: 61, resetTime: new Date(Date.now() + 30_000) }),
  });
  const result = await inspectionRateLimit.consumeInspectionRead({ principalId: 'actor-1', workspaceId: 'ws-a' });
  assert.equal(result.allowed, false);
});

test('rate limiter fails closed on transport errors and invalid counters', async () => {
  inspectionRateLimit.__setStoreForTests({
    isReady: () => true,
    increment: async () => { throw new Error('redis unavailable'); },
  });
  await assert.rejects(
    () => inspectionRateLimit.consumeInspectionRead({ principalId: 'actor-1', workspaceId: 'ws-a' }),
    (err) => err instanceof inspectionRateLimit.InspectionRateLimitUnavailable,
  );

  inspectionRateLimit.__setStoreForTests({
    isReady: () => true,
    increment: async () => ({ totalHits: 'not-a-number' }),
  });
  await assert.rejects(
    () => inspectionRateLimit.consumeInspectionRead({ principalId: 'actor-1', workspaceId: 'ws-a' }),
    (err) => err instanceof inspectionRateLimit.InspectionRateLimitUnavailable,
  );
  inspectionRateLimit.__resetStoreForTests();
});
