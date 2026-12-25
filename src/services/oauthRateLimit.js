'use strict';

const config = require('../config');
const { directorOAuthRateStore } = require('./redisRateLimitStore');

/**
 * Fail-closed shared limiter for the Director MCP OAuth endpoints.
 *
 * Only a ready shared Redis counter is accepted. A missing store, an unready
 * connection, a transport error or an invalid counter result disables the
 * endpoint (503) instead of falling back to a process-local window.
 */
class OAuthRateLimitUnavailable extends Error {
  constructor(reason) {
    super('OAuth rate limiter unavailable');
    this.name = 'OAuthRateLimitUnavailable';
    this.code = 'DIRECTOR_MCP_OAUTH_RATE_LIMITER_UNAVAILABLE';
    this.reason = String(reason || 'unavailable');
  }
}

let activeStore = directorOAuthRateStore;

function applyWindow(store) {
  if (store && typeof store.init === 'function') {
    store.init({ windowMs: config.directorOAuth.rateLimitWindowMs });
  }
}

applyWindow(activeStore);

function storeIsReady(store) {
  if (!store || typeof store.increment !== 'function') return false;
  if (typeof store.isReady === 'function') return store.isReady() === true;
  return false;
}

async function consumeOAuthCall({ bucket, identity }) {
  const store = activeStore;
  if (!storeIsReady(store)) throw new OAuthRateLimitUnavailable('store_not_ready');

  const key = `${encodeURIComponent(String(bucket || 'default'))}:${encodeURIComponent(String(identity || 'anonymous'))}`;
  let result;
  try {
    result = await store.increment(key);
  } catch {
    throw new OAuthRateLimitUnavailable('store_error');
  }

  const totalHits = Number(result?.totalHits);
  if (!Number.isFinite(totalHits) || totalHits < 0) {
    throw new OAuthRateLimitUnavailable('store_invalid_result');
  }

  const resetMs = result?.resetTime instanceof Date ? result.resetTime.getTime() : Number(result?.resetTime);
  const retryAfter = Number.isFinite(resetMs)
    ? Math.max(1, Math.ceil((resetMs - Date.now()) / 1000))
    : Math.max(1, Math.ceil(config.directorOAuth.rateLimitWindowMs / 1000));

  return { allowed: totalHits <= config.directorOAuth.rateLimitMax, retryAfter };
}

/** Test-only injection point. Never used by production request paths. */
function __setStoreForTests(store) {
  if (process.env.NODE_ENV !== 'test') throw new Error('OAuth rate-limit store injection is test-only');
  activeStore = store;
}

function __resetStoreForTests() {
  if (process.env.NODE_ENV !== 'test') throw new Error('OAuth rate-limit store injection is test-only');
  activeStore = directorOAuthRateStore;
  applyWindow(activeStore);
}

module.exports = {
  OAuthRateLimitUnavailable,
  consumeOAuthCall,
  __setStoreForTests,
  __resetStoreForTests,
};
