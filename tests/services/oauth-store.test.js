'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.KDO_DIRECTOR_MCP_OAUTH_ENABLED = 'false';

const store = require('../../src/services/oauthStore');

function freshBackend() {
  const backend = new store.MemoryBackend();
  store.__setBackendForTests(backend);
  return backend;
}

test.after(() => {
  store.__resetBackendForTests();
});

test('the store is unavailable until a backend is ready and fails closed', async () => {
  store.__resetBackendForTests();
  assert.equal(store.isReady(), false);
  await assert.rejects(() => store.getConsent('handle'), (err) => {
    assert.ok(err instanceof store.OAuthStoreUnavailable);
    assert.equal(err.code, 'DIRECTOR_MCP_OAUTH_STORE_UNAVAILABLE');
    return true;
  });

  const backend = freshBackend();
  backend.setReady(false);
  await assert.rejects(() => store.saveConsent('h', { a: 1 }, 60), /OAuth storage is unavailable/);
  backend.setReady(true);
  await store.saveConsent('h', { a: 1 }, 60);
  assert.deepEqual(await store.getConsent('h'), { a: 1 });
});

test('authorization codes are single use and consumed atomically', async () => {
  freshBackend();
  await store.saveAuthorizationCode('hash-1', { sub: 'actor-a' }, 60);
  assert.deepEqual(await store.takeAuthorizationCode('hash-1'), { sub: 'actor-a' });
  assert.equal(await store.takeAuthorizationCode('hash-1'), null);
  assert.equal(await store.getAuthorizationCode('hash-1'), null);
});

test('refresh tokens rotate once and expose reuse of a redeemed token', async () => {
  freshBackend();
  await store.saveRefreshToken('rt-hash', { family_id: 'fam-1', used: false }, 60);

  const first = await store.markRefreshTokenUsed('rt-hash');
  assert.equal(first.status, 'ok');
  assert.equal(first.record.family_id, 'fam-1');

  const replay = await store.markRefreshTokenUsed('rt-hash');
  assert.equal(replay.status, 'reuse');
  assert.equal(replay.record.family_id, 'fam-1');

  assert.deepEqual(await store.markRefreshTokenUsed('missing'), { status: 'missing', record: null });
});

test('a revoked family is observable until its refresh window ends', async () => {
  const backend = freshBackend();
  await store.createFamily('fam-1', 60);
  assert.deepEqual(await store.getFamily('fam-1'), { revoked: false });
  await store.revokeFamily('fam-1', 60);
  assert.equal((await store.getFamily('fam-1')).revoked, true);

  backend.clock = () => Date.now() + 120_000;
  assert.equal(await store.getFamily('fam-1'), null);
});

test('client assertion replay keys are single use with a TTL', async () => {
  const backend = freshBackend();
  assert.equal(await store.rememberClientAssertion('jti-hash', 60), true);
  assert.equal(await store.rememberClientAssertion('jti-hash', 60), false);
  backend.clock = () => Date.now() + 61_000;
  assert.equal(await store.rememberClientAssertion('jti-hash', 60), true);
});

test('client metadata and JWKS caches round-trip', async () => {
  freshBackend();
  await store.cacheClientDocument('doc-hash', { client_id: 'https://client.example/client.json' }, 60);
  assert.equal((await store.getCachedClientDocument('doc-hash')).client_id, 'https://client.example/client.json');
  await store.cacheJwks('jwks-hash', { keys: [{ kty: 'EC', kid: 'k1' }] }, 60);
  assert.equal((await store.getCachedJwks('jwks-hash')).keys[0].kid, 'k1');
});

test('the Redis backend is the production default and never process-local', () => {
  const backend = new store.RedisBackend({ url: 'redis://127.0.0.1:6379' });
  assert.equal(backend.isReady(), false);
  assert.throws(() => backend.assertReady(), /OAuth storage is unavailable/);
  assert.match(store.KEYS.consent('x'), /^kcpg:director:oauth:consent:x$/);
  assert.match(store.KEYS.refreshToken('h'), /^kcpg:director:oauth:rt:h$/);
  assert.match(store.KEYS.family('f'), /^kcpg:director:oauth:fam:f$/);
});
