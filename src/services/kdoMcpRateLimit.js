'use strict';

const config = require('../config');
const { kdoMcpStore } = require('./redisRateLimitStore');

/**
 * Fail-closed shared rate limiter for the read-only KDO MCP bridge.
 *
 * Only a ready shared Redis counter is accepted. A missing store, an unready
 * connection, a transport error or an invalid counter result disables the
 * endpoint (503) instead of falling back to a process-local window.
 */
class KdoMcpRateLimitUnavailable extends Error {
  constructor(reason) {
    super('KDO MCP rate limiter unavailable');
    this.name = 'KdoMcpRateLimitUnavailable';
    this.code = 'KDO_MCP_RATE_LIMITER_UNAVAILABLE';
    this.reason = String(reason || 'unavailable');
  }
}

let activeStore = kdoMcpStore;

function applyWindow(store) {
  if (store && typeof store.init === 'function') {
    store.init({ windowMs: config.kdoMcp.rateLimitWindowMs });
  }
}

applyWindow(activeStore);

function storeIsReady(store) {
  if (!store || typeof store.increment !== 'function') return false;
  if (typeof store.isReady === 'function') return store.isReady() === true;
  return false;
}

async function consumeKdoMcpCall({ principalId, workspaceId }) {
  const store = activeStore;
  if (!storeIsReady(store)) throw new KdoMcpRateLimitUnavailable('store_not_ready');

  const key = `${encodeURIComponent(String(principalId || ''))}:${encodeURIComponent(String(workspaceId || ''))}`;
  let result;
  try {
    result = await store.increment(key);
  } catch {
    throw new KdoMcpRateLimitUnavailable('store_error');
  }

  const totalHits = Number(result?.totalHits);
  if (!Number.isFinite(totalHits) || totalHits < 0) {
    throw new KdoMcpRateLimitUnavailable('store_invalid_result');
  }

  const resetMs = result?.resetTime instanceof Date ? result.resetTime.getTime() : Number(result?.resetTime);
  const retryAfter = Number.isFinite(resetMs)
    ? Math.max(1, Math.ceil((resetMs - Date.now()) / 1000))
    : Math.max(1, Math.ceil(config.kdoMcp.rateLimitWindowMs / 1000));

  return { allowed: totalHits <= config.kdoMcp.rateLimitMax, retryAfter };
}

/** Test-only injection point. Never used by production request paths. */
function __setStoreForTests(store) {
  if (process.env.NODE_ENV !== 'test') throw new Error('KDO MCP rate-limit store injection is test-only');
  activeStore = store;
}

/** Test-only restore of the canonical Redis-backed store. */
function __resetStoreForTests() {
  if (process.env.NODE_ENV !== 'test') throw new Error('KDO MCP rate-limit store injection is test-only');
  activeStore = kdoMcpStore;
  applyWindow(activeStore);
}

module.exports = {
  KdoMcpRateLimitUnavailable,
  consumeKdoMcpCall,
  __setStoreForTests,
  __resetStoreForTests,
};
