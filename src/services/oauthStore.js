'use strict';

const Redis = require('ioredis');
const config = require('../config');

// Durable, shared state for the Director MCP OAuth authorization layer.
//
// Everything that must survive a process restart or be visible to every
// gateway instance lives here: pending consents, authorization codes, access
// tokens, refresh-token families, revocation markers, client assertion replay
// keys and CIMD documents. Tokens and codes are keyed by their SHA-256 hash;
// the raw credential is never stored or logged.
//
// The store fails closed. When the shared backend is not ready every operation
// throws OAuthStoreUnavailable and the OAuth endpoints answer 503
// temporarily_unavailable instead of falling back to process memory.

const PREFIX = 'kcpg:director:oauth:';

const KEYS = Object.freeze({
  consent: (handle) => `${PREFIX}consent:${handle}`,
  code: (hash) => `${PREFIX}code:${hash}`,
  accessToken: (hash) => `${PREFIX}at:${hash}`,
  refreshToken: (hash) => `${PREFIX}rt:${hash}`,
  family: (familyId) => `${PREFIX}fam:${familyId}`,
  clientAssertion: (hash) => `${PREFIX}jti:${hash}`,
  clientDocument: (hash) => `${PREFIX}cimd:${hash}`,
  jwks: (hash) => `${PREFIX}jwks:${hash}`,
});

class OAuthStoreUnavailable extends Error {
  constructor(reason) {
    super('OAuth storage is unavailable');
    this.name = 'OAuthStoreUnavailable';
    this.code = 'DIRECTOR_MCP_OAUTH_STORE_UNAVAILABLE';
    this.reason = String(reason || 'unavailable');
  }
}

// Atomic single-use marker for refresh tokens. Returns the pre-update record so
// the caller can rotate it, 'reuse' when the token was already redeemed (which
// must revoke the whole family), or nil when the token does not exist.
const MARK_USED_SCRIPT = `
local raw = redis.call('GET', KEYS[1])
if not raw then
  return {'missing'}
end
local ok, record = pcall(cjson.decode, raw)
if not ok then
  return {'invalid'}
end
if record.used then
  return {'reuse', raw}
end
record.used = 1
redis.call('SET', KEYS[1], cjson.encode(record), 'KEEPTTL')
return {'ok', raw}
`;

class RedisBackend {
  constructor({ url } = {}) {
    this.url = url;
    this.client = null;
  }

  isReady() {
    return Boolean(this.client && this.client.status === 'ready');
  }

  async start() {
    if (this.client) return;
    const client = new Redis(this.url, {
      maxRetriesPerRequest: 1,
      enableReadyCheck: true,
      lazyConnect: true,
    });
    await client.connect();
    if (client.status !== 'ready') {
      await client.quit().catch(() => {});
      throw new Error('OAuth storage backend not ready');
    }
    this.client = client;
  }

  assertReady() {
    if (!this.isReady()) throw new OAuthStoreUnavailable('store_not_ready');
  }

  async get(key) {
    this.assertReady();
    return this.client.get(key);
  }

  async set(key, value, ttlSeconds) {
    this.assertReady();
    await this.client.set(key, value, 'EX', Math.max(1, Math.floor(ttlSeconds)));
  }

  async setIfAbsent(key, value, ttlSeconds) {
    this.assertReady();
    const result = await this.client.set(key, value, 'EX', Math.max(1, Math.floor(ttlSeconds)), 'NX');
    return result === 'OK';
  }

  async del(key) {
    this.assertReady();
    await this.client.del(key);
  }

  async take(key) {
    this.assertReady();
    return this.client.getdel(key);
  }

  async markUsed(key) {
    this.assertReady();
    const result = await this.client.eval(MARK_USED_SCRIPT, 1, key);
    if (!Array.isArray(result) || !result.length) return { status: 'invalid' };
    const status = String(result[0]);
    if (status === 'ok' || status === 'reuse') return { status, value: result[1] };
    return { status };
  }

  async shutdown() {
    if (!this.client) return;
    await this.client.quit().catch(() => {});
    this.client = null;
  }
}

/** Test-only in-memory backend implementing the same atomic semantics. */
class MemoryBackend {
  constructor() {
    this.records = new Map();
    this.ready = true;
    this.clock = () => Date.now();
  }

  isReady() {
    return this.ready === true;
  }

  setReady(ready) {
    this.ready = ready === true;
  }

  assertReady() {
    if (!this.isReady()) throw new OAuthStoreUnavailable('store_not_ready');
  }

  prune(key) {
    const entry = this.records.get(key);
    if (!entry) return null;
    if (entry.expiresAt <= this.clock()) {
      this.records.delete(key);
      return null;
    }
    return entry;
  }

  async get(key) {
    this.assertReady();
    const entry = this.prune(key);
    return entry ? entry.value : null;
  }

  async set(key, value, ttlSeconds) {
    this.assertReady();
    this.records.set(key, { value, expiresAt: this.clock() + Math.max(1, ttlSeconds) * 1000 });
  }

  async setIfAbsent(key, value, ttlSeconds) {
    this.assertReady();
    if (this.prune(key)) return false;
    await this.set(key, value, ttlSeconds);
    return true;
  }

  async del(key) {
    this.assertReady();
    this.records.delete(key);
  }

  async take(key) {
    this.assertReady();
    const entry = this.prune(key);
    if (!entry) return null;
    this.records.delete(key);
    return entry.value;
  }

  async markUsed(key) {
    this.assertReady();
    const entry = this.prune(key);
    if (!entry) return { status: 'missing' };
    let record;
    try {
      record = JSON.parse(entry.value);
    } catch {
      return { status: 'invalid' };
    }
    if (record.used) return { status: 'reuse', value: entry.value };
    record.used = 1;
    entry.value = JSON.stringify(record);
    return { status: 'ok', value: entry.value };
  }

  async shutdown() {
    this.records.clear();
  }
}

let backend = new RedisBackend({ url: config.redis.url });

function requireBackend() {
  if (!backend || typeof backend.isReady !== 'function' || !backend.isReady()) {
    throw new OAuthStoreUnavailable('store_not_ready');
  }
  return backend;
}

function encode(record) {
  return JSON.stringify(record);
}

function decode(raw) {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

async function saveConsent(handle, record, ttlSeconds) {
  await requireBackend().set(KEYS.consent(handle), encode(record), ttlSeconds);
}

async function getConsent(handle) {
  return decode(await requireBackend().get(KEYS.consent(handle)));
}

async function deleteConsent(handle) {
  await requireBackend().del(KEYS.consent(handle));
}

async function saveAuthorizationCode(hash, record, ttlSeconds) {
  await requireBackend().set(KEYS.code(hash), encode(record), ttlSeconds);
}

async function getAuthorizationCode(hash) {
  return decode(await requireBackend().get(KEYS.code(hash)));
}

async function takeAuthorizationCode(hash) {
  return decode(await requireBackend().take(KEYS.code(hash)));
}

async function saveAccessToken(hash, record, ttlSeconds) {
  await requireBackend().set(KEYS.accessToken(hash), encode(record), ttlSeconds);
}

async function getAccessToken(hash) {
  return decode(await requireBackend().get(KEYS.accessToken(hash)));
}

async function saveRefreshToken(hash, record, ttlSeconds) {
  await requireBackend().set(KEYS.refreshToken(hash), encode(record), ttlSeconds);
}

async function getRefreshToken(hash) {
  return decode(await requireBackend().get(KEYS.refreshToken(hash)));
}

async function markRefreshTokenUsed(hash) {
  const result = await requireBackend().markUsed(KEYS.refreshToken(hash));
  if (result.status === 'ok' || result.status === 'reuse') {
    return { status: result.status, record: decode(result.value) };
  }
  return { status: result.status, record: null };
}

async function deleteRefreshToken(hash) {
  await requireBackend().del(KEYS.refreshToken(hash));
}

async function createFamily(familyId, ttlSeconds) {
  await requireBackend().set(KEYS.family(familyId), encode({ revoked: false }), ttlSeconds);
}

async function touchFamily(familyId, ttlSeconds) {
  await requireBackend().set(KEYS.family(familyId), encode({ revoked: false }), ttlSeconds);
}

async function revokeFamily(familyId, ttlSeconds) {
  await requireBackend().set(
    KEYS.family(familyId),
    encode({ revoked: true, revoked_at: Date.now() }),
    ttlSeconds
  );
}

/** Returns null when the family record is absent so callers can fail closed. */
async function getFamily(familyId) {
  return decode(await requireBackend().get(KEYS.family(familyId)));
}

async function rememberClientAssertion(hash, ttlSeconds) {
  return requireBackend().setIfAbsent(KEYS.clientAssertion(hash), '1', ttlSeconds);
}

async function cacheClientDocument(hash, document, ttlSeconds) {
  await requireBackend().set(KEYS.clientDocument(hash), encode(document), ttlSeconds);
}

async function getCachedClientDocument(hash) {
  return decode(await requireBackend().get(KEYS.clientDocument(hash)));
}

async function cacheJwks(hash, jwks, ttlSeconds) {
  await requireBackend().set(KEYS.jwks(hash), encode(jwks), ttlSeconds);
}

async function getCachedJwks(hash) {
  return decode(await requireBackend().get(KEYS.jwks(hash)));
}

function isReady() {
  return Boolean(backend && typeof backend.isReady === 'function' && backend.isReady());
}

async function start() {
  if (!backend || typeof backend.start !== 'function') return;
  await backend.start();
}

async function shutdown() {
  if (!backend || typeof backend.shutdown !== 'function') return;
  await backend.shutdown();
}

/** Test-only backend injection. Never reachable from a request path. */
function __setBackendForTests(next) {
  if (process.env.NODE_ENV !== 'test') throw new Error('OAuth store injection is test-only');
  backend = next;
}

function __resetBackendForTests() {
  if (process.env.NODE_ENV !== 'test') throw new Error('OAuth store injection is test-only');
  backend = new RedisBackend({ url: config.redis.url });
}

module.exports = {
  OAuthStoreUnavailable,
  RedisBackend,
  MemoryBackend,
  KEYS,
  PREFIX,
  isReady,
  start,
  shutdown,
  saveConsent,
  getConsent,
  deleteConsent,
  saveAuthorizationCode,
  getAuthorizationCode,
  takeAuthorizationCode,
  saveAccessToken,
  getAccessToken,
  saveRefreshToken,
  getRefreshToken,
  markRefreshTokenUsed,
  deleteRefreshToken,
  createFamily,
  touchFamily,
  revokeFamily,
  getFamily,
  rememberClientAssertion,
  cacheClientDocument,
  getCachedClientDocument,
  cacheJwks,
  getCachedJwks,
  __setBackendForTests,
  __resetBackendForTests,
};
