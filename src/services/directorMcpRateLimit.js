'use strict';

const config = require('../config');
const { directorMcpStore } = require('./redisRateLimitStore');

/**
 * Fail-closed shared rate limiter for the read-only Director MCP bridge.
 *
 * Only a ready shared Redis counter is accepted. A missing store, an unready
 * connection, a transport error or an invalid counter result disables the
 * endpoint (503) instead of falling back to a process-local window. The window
 * is keyed by authenticated principal and workspace, so one workspace cannot
 * consume another workspace's budget.
 */
class DirectorMcpRateLimitUnavailable extends Error {
  constructor(reason) {
    super('Director MCP rate limiter unavailable');
    this.name = 'DirectorMcpRateLimitUnavailable';
    this.code = 'KDO_DIRECTOR_MCP_RATE_LIMITER_UNAVAILABLE';
    this.reason = String(reason || 'unavailable');
  }
}

let activeStore = directorMcpStore;

function applyWindow(store) {
  if (store && typeof store.init === 'function') {
    store.init({ windowMs: config.directorMcp.rateLimitWindowMs });
  }
}

applyWindow(activeStore);

function storeIsReady(store) {
  if (!store || typeof store.increment !== 'function') return false;
  if (typeof store.isReady === 'function') return store.isReady() === true;
  return false;
}

async function consumeDirectorMcpCall({ principalId, workspaceId }) {
  const store = activeStore;
  if (!storeIsReady(store)) throw new DirectorMcpRateLimitUnavailable('store_not_ready');

  const key = `${encodeURIComponent(String(principalId || ''))}:${encodeURIComponent(String(workspaceId || ''))}`;
  let result;
  try {
    result = await store.increment(key);
  } catch {
    throw new DirectorMcpRateLimitUnavailable('store_error');
  }

  const totalHits = Number(result?.totalHits);
  if (!Number.isFinite(totalHits) || totalHits < 0) {
    throw new DirectorMcpRateLimitUnavailable('store_invalid_result');
  }

  const resetMs = result?.resetTime instanceof Date ? result.resetTime.getTime() : Number(result?.resetTime);
  const retryAfter = Number.isFinite(resetMs)
    ? Math.max(1, Math.ceil((resetMs - Date.now()) / 1000))
    : Math.max(1, Math.ceil(config.directorMcp.rateLimitWindowMs / 1000));

  return { allowed: totalHits <= config.directorMcp.rateLimitMax, retryAfter };
}

/** Test-only injection point. Never used by production request paths. */
function __setStoreForTests(store) {
  if (process.env.NODE_ENV !== 'test') throw new Error('Director MCP rate-limit store injection is test-only');
  activeStore = store;
}

/** Test-only restore of the canonical Redis-backed store. */
function __resetStoreForTests() {
  if (process.env.NODE_ENV !== 'test') throw new Error('Director MCP rate-limit store injection is test-only');
  activeStore = directorMcpStore;
  applyWindow(activeStore);
}

module.exports = {
  DirectorMcpRateLimitUnavailable,
  consumeDirectorMcpCall,
  __setStoreForTests,
  __resetStoreForTests,
};
