'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

process.env.NODE_ENV = 'test';

const CONFIG_PATH = require.resolve('../../src/config');
const STORE_PATH = require.resolve('../../src/services/redisRateLimitStore');

const OTHER_STORES = ['globalStore', 'commandStore', 'authStore', 'inspectionStore', 'kdoMcpStore'];

/**
 * Fresh config + store modules so the production gate and the Director MCP flag
 * can be driven per test. Every store's `start` is replaced by a recorder, so no
 * Redis socket is ever opened.
 */
function loadHarness() {
  delete require.cache[CONFIG_PATH];
  delete require.cache[STORE_PATH];
  const stores = require(STORE_PATH);
  const config = require(CONFIG_PATH);
  const started = [];
  for (const [name, store] of Object.entries(stores)) {
    if (store && typeof store.start === 'function') {
      store.start = async () => { started.push(name); };
    }
  }
  return { stores, config, started };
}

test('the Director MCP store is not started while the feature flag is off', async () => {
  const { stores, config, started } = loadHarness();
  config.isProd = true;
  config.directorMcp.enabled = false;

  assert.equal(await stores.startRateLimitStores(), true);
  assert.deepEqual(started, OTHER_STORES);
  assert.equal(stores.directorMcpStore.isReady(), false);
});

test('the Director MCP store is started once the feature flag is on', async () => {
  const { stores, config, started } = loadHarness();
  config.isProd = true;
  config.directorMcp.enabled = true;

  assert.equal(await stores.startRateLimitStores(), true);
  assert.deepEqual(started, [...OTHER_STORES, 'directorMcpStore']);
});

test('an enabled bridge still fails startup when its store cannot become ready', async () => {
  const { stores, config } = loadHarness();
  config.isProd = true;
  config.directorMcp.enabled = true;
  stores.directorMcpStore.start = async () => {
    throw new Error('Redis rate-limit store not ready');
  };

  await assert.rejects(stores.startRateLimitStores(), /Redis rate-limit store not ready/);
});

test('shutting down an unstarted Director MCP store is harmless', async () => {
  const { stores } = loadHarness();

  await stores.stopRateLimitStores();

  assert.equal(stores.directorMcpStore.client, null);
  assert.equal(stores.directorMcpStore.isReady(), false);
});
