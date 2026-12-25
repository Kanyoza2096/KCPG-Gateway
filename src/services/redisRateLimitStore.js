'use strict';

const Redis = require('ioredis');
const config = require('../config');

/** Fixed-window Redis store for express-rate-limit v7+. */
class RedisRateLimitStore {
  constructor(prefix) {
    this.prefix = prefix;
    this.client = null;
    this.windowMs = 60_000;
  }

  init(options) {
    this.windowMs = options.windowMs;
  }

  /** True only when the shared Redis connection is ready to serve counters. */
  isReady() {
    return Boolean(this.client && this.client.status === 'ready');
  }

  async start() {
    if (this.client) return;
    this.client = new Redis(config.redis.url, {
      maxRetriesPerRequest: 1,
      enableReadyCheck: true,
      lazyConnect: true,
    });
    await this.client.connect();
    if (this.client.status !== 'ready') throw new Error('Redis rate-limit store not ready');
  }

  async increment(key) {
    if (!this.client || this.client.status !== 'ready') {
      throw new Error('Redis rate-limit store unavailable');
    }
    const redisKey = `${this.prefix}:${key}`;
    const count = await this.client.incr(redisKey);
    if (count === 1) await this.client.pexpire(redisKey, this.windowMs);
    const ttl = await this.client.pttl(redisKey);
    return { totalHits: Number(count), resetTime: new Date(Date.now() + Math.max(0, Number(ttl))) };
  }

  async decrement(key) {
    if (!this.client || this.client.status !== 'ready') return;
    await this.client.decr(`${this.prefix}:${key}`);
  }

  async resetKey(key) {
    if (!this.client || this.client.status !== 'ready') return;
    await this.client.del(`${this.prefix}:${key}`);
  }

  async shutdown() {
    if (!this.client) return;
    await this.client.quit();
    this.client = null;
  }
}

const globalStore = new RedisRateLimitStore('kcpg:rl:global');
const commandStore = new RedisRateLimitStore('kcpg:rl:command');
const authStore = new RedisRateLimitStore('kcpg:rl:auth');
// Read-only inspection reads use a dedicated shared window. The inspection
// adapter never accepts a process-local fallback for this store.
const inspectionStore = new RedisRateLimitStore('kcpg:rl:inspection:read');
// Read-only KDO MCP bridge calls use a dedicated shared window keyed by the
// authenticated principal and workspace. The bridge never accepts a
// process-local fallback for this store.
const kdoMcpStore = new RedisRateLimitStore('kcpg:rl:kdo:mcp');
// Read-only Director MCP bridge calls use their own shared window, keyed by the
// authenticated principal and workspace. The bridge never accepts a
// process-local fallback for this store.
const directorMcpStore = new RedisRateLimitStore('kcpg:rl:director:mcp');
// Director MCP OAuth endpoints (authorize, consent decision, token, revoke and
// client-metadata fetching) use a separate shared window. Fail closed: a
// process-local fallback is never accepted.
const directorOAuthRateStore = new RedisRateLimitStore('kcpg:rl:director:oauth');

async function startRateLimitStores() {
  if (!config.isProd) return true;
  await globalStore.start();
  await commandStore.start();
  await authStore.start();
  await inspectionStore.start();
  await kdoMcpStore.start();
  // Dormant by default: no dedicated connection unless the bridge is enabled.
  // When enabled, a failure to become ready still fails startup (fail-closed).
  if (config.directorMcp.enabled) await directorMcpStore.start();
  if (config.directorOAuth.enabled) await directorOAuthRateStore.start();
  return true;
}

async function stopRateLimitStores() {
  await Promise.allSettled([
    globalStore.shutdown(),
    commandStore.shutdown(),
    authStore.shutdown(),
    inspectionStore.shutdown(),
    kdoMcpStore.shutdown(),
    directorMcpStore.shutdown(),
    directorOAuthRateStore.shutdown(),
  ]);
}

module.exports = {
  globalStore,
  commandStore,
  authStore,
  inspectionStore,
  kdoMcpStore,
  directorMcpStore,
  directorOAuthRateStore,
  startRateLimitStores,
  stopRateLimitStores,
};
