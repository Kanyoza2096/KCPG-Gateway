'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

// ChatGPT desktop app / Codex MCP compatibility: a native client registers its
// loopback redirect without a port and selects an ephemeral port per
// authorization request (RFC 8252 §7.3). This exercises the whole authorization
// code flow through the real router, including the binding of the code to the
// port that was actually used.

const ISSUER = 'http://127.0.0.1:45998';
const ISSUER_ORIGIN = 'http://127.0.0.1:45998';
const RESOURCE = `${ISSUER}/api/v1/director/mcp`;
const SERVICE_TOKEN = 'test-internal-service-token-long-enough';
const CONTEXT_SECRET = 'test-context-signing-secret-long-enough';

const DESKTOP_CLIENT_ID = 'https://desktop.example.test/client.json';
const DESKTOP_REGISTERED = 'http://127.0.0.1/callback/abc123';
const DESKTOP_ACTUAL = 'http://127.0.0.1:53421/callback/abc123';

const LOCALHOST_CLIENT_ID = 'https://localhost-client.example.test/client.json';
const LOCALHOST_REGISTERED = 'http://localhost/callback/abc123';

const V6_CLIENT_ID = 'https://desktop6.example.test/client.json';
const V6_REGISTERED = 'http://[::1]/callback/abc123';

const WEB_CLIENT_ID = 'https://client-b.example.test/client.json';
const WEB_REGISTERED = 'https://client-b.example.test/callback';

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.CORS_ORIGINS = `http://localhost:5173,${ISSUER_ORIGIN}`;
process.env.PYTHON_SERVICE_TOKEN = SERVICE_TOKEN;
process.env.KCPG_CONTEXT_SIGNING_SECRET = CONTEXT_SECRET;
process.env.RATE_LIMIT_MAX = '5000';
process.env.KDO_DIRECTOR_MCP_WORKSPACES = JSON.stringify({ 'ws-a': 'tenant-a' });
process.env.KDO_DIRECTOR_MCP_OAUTH_ENABLED = 'true';
process.env.KDO_DIRECTOR_MCP_OAUTH_ISSUER = ISSUER;
process.env.KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_ALLOWED_HOSTS = [
  'desktop.example.test',
  'localhost-client.example.test',
  'desktop6.example.test',
  'client-b.example.test',
].join(',');

const AUTHORIZE_PATH = '/api/v1/director/mcp/oauth/authorize';
const DECISION_PATH = '/api/v1/director/mcp/oauth/authorize/decision';
const TOKEN_PATH = '/api/v1/director/mcp/oauth/token';

let gatewayPort;
let gatewayServer;
let createApp;
let config;
let store;
let contract;
let oauthRateLimit;
let clientMetadata;

const CLIENT_DOCUMENTS = {
  [DESKTOP_CLIENT_ID]: {
    client_id: DESKTOP_CLIENT_ID,
    client_name: 'ChatGPT Desktop',
    redirect_uris: [DESKTOP_REGISTERED],
    token_endpoint_auth_methods_supported: ['none'],
    token_endpoint_auth_method: 'none',
  },
  [LOCALHOST_CLIENT_ID]: {
    client_id: LOCALHOST_CLIENT_ID,
    client_name: 'Localhost Client',
    redirect_uris: [LOCALHOST_REGISTERED],
    token_endpoint_auth_methods_supported: ['none'],
  },
  [V6_CLIENT_ID]: {
    client_id: V6_CLIENT_ID,
    client_name: 'IPv6 Loopback Client',
    redirect_uris: [V6_REGISTERED],
    token_endpoint_auth_methods_supported: ['none'],
  },
  [WEB_CLIENT_ID]: {
    client_id: WEB_CLIENT_ID,
    client_name: 'Web Client',
    redirect_uris: [WEB_REGISTERED],
    token_endpoint_auth_methods_supported: ['none'],
  },
};

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function request(port, { method = 'GET', path, headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, headers }, (res) => {
      let raw = '';
      res.on('data', (chunk) => { raw += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = raw ? JSON.parse(raw) : null; } catch { /* keep raw */ }
        resolve({ status: res.statusCode, headers: res.headers, body: json, raw });
      });
    });
    req.once('error', reject);
    if (body !== undefined) req.end(body); else req.end();
  });
}

function formParams(values) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && value !== null) params.set(key, String(value));
  }
  return params.toString();
}

function pkcePair() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

test.before(async () => {
  ({ createApp } = require('../../src/app'));
  config = require('../../src/config');
  contract = require('../../src/contracts/directorOAuth');
  store = require('../../src/services/oauthStore');
  oauthRateLimit = require('../../src/services/oauthRateLimit');
  clientMetadata = require('../../src/services/oauthClientMetadata');

  clientMetadata.__setDepsForTests({
    resolveHost: async () => [{ address: '93.184.216.34', family: 4 }],
    transportRequest: async ({ url }) => {
      const document = CLIENT_DOCUMENTS[`https://${url.hostname}${url.pathname}`];
      if (!document) return { statusCode: 404, contentType: 'application/json', body: '{}' };
      return { statusCode: 200, contentType: 'application/json', body: JSON.stringify(document) };
    },
  });

  gatewayServer = http.createServer(createApp());
  gatewayPort = await listen(gatewayServer);
});

test.after(async () => {
  clientMetadata.__resetDepsForTests();
  oauthRateLimit.__resetStoreForTests();
  store.__resetBackendForTests();
  if (gatewayServer) {
    gatewayServer.closeAllConnections?.();
    await new Promise((resolve) => gatewayServer.close(resolve));
  }
});

test.beforeEach(() => {
  store.__setBackendForTests(new store.MemoryBackend());
  oauthRateLimit.__setStoreForTests({
    isReady: () => true,
    increment: async () => ({ totalHits: 1, resetTime: new Date(Date.now() + 60_000) }),
  });
});

function sessionJwt({ sub = 'actor-a', workspaceId = 'ws-a', role = 'viewer', principalType = 'human' } = {}) {
  return jwt.sign({
    sub,
    email: 'actor@example.test',
    role,
    principal_type: principalType,
    workspace_id: workspaceId,
  }, config.auth.jwtSecret, { algorithm: 'HS256', audience: config.auth.audience });
}

function authorizePath({
  clientId = DESKTOP_CLIENT_ID,
  redirectUri = DESKTOP_ACTUAL,
  challenge,
  state = 'state-1',
  scope = 'control.read',
} = {}) {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    code_challenge: challenge || pkcePair().challenge,
    code_challenge_method: 'S256',
    state,
    resource: RESOURCE,
    scope,
  });
  return `${AUTHORIZE_PATH}?${params.toString()}`;
}

function startConsent(options = {}) {
  return request(gatewayPort, {
    method: 'GET',
    path: authorizePath(options),
    headers: { authorization: `Bearer ${sessionJwt()}` },
  });
}

function consentFields(html) {
  const handle = /name="handle" value="([^"]+)"/.exec(html);
  const csrf = /name="csrf" value="([^"]+)"/.exec(html);
  assert.ok(handle && csrf, 'consent form is missing handle/csrf');
  return { handle: handle[1], csrf: csrf[1] };
}

function decide({ handle, csrf, decision = 'approve' } = {}) {
  return request(gatewayPort, {
    method: 'POST',
    path: DECISION_PATH,
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: `Bearer ${sessionJwt()}`,
      origin: ISSUER_ORIGIN,
    },
    body: formParams({ handle, csrf, decision }),
  });
}

function exchangeCode({ code, verifier, redirectUri = DESKTOP_ACTUAL, clientId = DESKTOP_CLIENT_ID }) {
  return request(gatewayPort, {
    method: 'POST',
    path: TOKEN_PATH,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: formParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: verifier,
    }),
  });
}

async function authorizeAndApprove(options = {}) {
  const pair = pkcePair();
  const consent = await startConsent({ ...options, challenge: pair.challenge });
  assert.equal(consent.status, 200, `consent page failed: ${consent.status} ${consent.raw.slice(0, 200)}`);
  const { handle, csrf } = consentFields(consent.raw);
  const decision = await decide({ handle, csrf });
  assert.equal(decision.status, 303, `decision failed: ${decision.status}`);
  const location = new URL(decision.headers.location);
  const code = location.searchParams.get('code');
  assert.ok(code, 'authorization response did not contain a code');
  return { pair, consent, decision, location, code };
}

test('a desktop client can complete the flow with a dynamically selected loopback port', async () => {
  const { pair, consent, location, code } = await authorizeAndApprove();

  // The consent page shows the exact URI that will receive the code, including
  // the port the client actually bound, and warns that it is loopback.
  assert.match(consent.raw, new RegExp(DESKTOP_ACTUAL.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  assert.match(consent.raw, /loopback address, which any local process could claim/);

  // The code goes to the actual port, never to the portless registered value.
  assert.equal(location.origin, 'http://127.0.0.1:53421');
  assert.equal(location.pathname, '/callback/abc123');
  assert.equal(location.searchParams.get('state'), 'state-1');
  assert.equal(location.searchParams.get('iss'), ISSUER);

  const tokenResponse = await exchangeCode({ code, verifier: pair.verifier });
  assert.equal(tokenResponse.status, 200, tokenResponse.raw);
  assert.match(tokenResponse.body.access_token, /^kdo_at_/);
  assert.equal(tokenResponse.body.scope, 'control.read');
});

test('the code is bound to the actual redirect_uri, not the registered one', async () => {
  const { pair, code } = await authorizeAndApprove();

  // The registered portless value must not redeem a code issued to a port.
  const portless = await exchangeCode({ code, verifier: pair.verifier, redirectUri: DESKTOP_REGISTERED });
  assert.equal(portless.status, 400);
  assert.equal(portless.body.error, 'invalid_grant');

  // A different dynamic port must not redeem it either.
  const otherPort = await exchangeCode({ code, verifier: pair.verifier, redirectUri: 'http://127.0.0.1:53422/callback/abc123' });
  assert.equal(otherPort.status, 400);
  assert.equal(otherPort.body.error, 'invalid_grant');

  // The mismatches are not a code-burn primitive: the real URI still works.
  const correct = await exchangeCode({ code, verifier: pair.verifier });
  assert.equal(correct.status, 200, correct.raw);

  // And the code is single use afterwards.
  const replay = await exchangeCode({ code, verifier: pair.verifier });
  assert.equal(replay.status, 400);
  assert.equal(replay.body.error, 'invalid_grant');
});

test('localhost and IPv6 loopback hosts get the same port exception', async () => {
  for (const [clientId, actual, origin] of [
    [LOCALHOST_CLIENT_ID, 'http://localhost:53421/callback/abc123', 'http://localhost:53421'],
    [V6_CLIENT_ID, 'http://[::1]:53421/callback/abc123', 'http://[::1]:53421'],
  ]) {
    const { pair, consent, location, code } = await authorizeAndApprove({ clientId, redirectUri: actual });
    assert.match(consent.raw, /loopback address, which any local process could claim/);
    assert.equal(location.origin, origin);
    const tokenResponse = await exchangeCode({ code, verifier: pair.verifier, redirectUri: actual, clientId });
    assert.equal(tokenResponse.status, 200, tokenResponse.raw);
  }
});

test('a loopback redirect without a port still works by exact match', async () => {
  const { pair, location, code } = await authorizeAndApprove({ redirectUri: DESKTOP_REGISTERED });
  assert.equal(location.origin, 'http://127.0.0.1');
  const tokenResponse = await exchangeCode({ code, verifier: pair.verifier, redirectUri: DESKTOP_REGISTERED });
  assert.equal(tokenResponse.status, 200, tokenResponse.raw);
});

test('loopback requests that differ in anything but the port are rejected without a redirect', async () => {
  const rejected = [
    ['http://127.0.0.1:53421/callback/other', 'different callback id'],
    ['http://127.0.0.1:53421/callback/abc123/', 'trailing slash'],
    ['http://127.0.0.1:53421/Callback/abc123', 'path case'],
    ['http://localhost:53421/callback/abc123', 'different loopback host'],
    ['http://[::1]:53421/callback/abc123', 'different loopback host (IPv6)'],
    ['https://127.0.0.1:53421/callback/abc123', 'scheme mismatch'],
    ['http://127.0.0.1:0/callback/abc123', 'zero port'],
    ['http://127.0.0.1:80/callback/abc123', 'scheme default port'],
    ['http://127.0.0.1:65536/callback/abc123', 'out of range port'],
    ['http://127.0.0.1:/callback/abc123', 'empty port'],
    ['http://user:pass@127.0.0.1:53421/callback/abc123', 'credentials'],
    ['http://127.0.0.1:53421/callback/abc123#frag', 'fragment'],
    ['http://127.0.0.1:53421/callback/abc123?x=1', 'query'],
    ['http://127.0.0.1:53421/callback/abc123/../other', 'dot segment'],
    ['http://0.0.0.0:53421/callback/abc123', 'unspecified address'],
    ['http://127.1:53421/callback/abc123', 'non-canonical loopback spelling'],
    ['http://127.0.0.1.evil.test:53421/callback/abc123', 'lookalike host'],
    ['http://localhost.evil.test:53421/callback/abc123', 'lookalike host'],
    ['http://2130706433:53421/callback/abc123', 'integer host'],
    ['http://127.0.0.1:53421', 'missing path'],
  ];
  for (const [redirectUri, label] of rejected) {
    const res = await startConsent({ redirectUri });
    assert.equal(res.status, 400, `${label}: expected 400, got ${res.status}`);
    assert.equal(res.headers.location, undefined, `${label}: must not redirect`);
    assert.equal(res.raw.includes('evil.test'), false, `${label}: rejected target must not be reflected`);
  }
});

test('non-loopback redirects keep exact matching and reject arbitrary ports', async () => {
  const withPort = await startConsent({ clientId: WEB_CLIENT_ID, redirectUri: 'https://client-b.example.test:8443/callback' });
  assert.equal(withPort.status, 400);
  assert.equal(withPort.headers.location, undefined);

  const httpVariant = await startConsent({ clientId: WEB_CLIENT_ID, redirectUri: 'http://client-b.example.test/callback' });
  assert.equal(httpVariant.status, 400);
  assert.equal(httpVariant.headers.location, undefined);

  const otherHost = await startConsent({ clientId: WEB_CLIENT_ID, redirectUri: 'https://attacker.example.test/callback' });
  assert.equal(otherHost.status, 400);
  assert.equal(otherHost.raw.includes('attacker.example.test'), false);

  // The exact registered value still works and shows no loopback warning.
  const exact = await startConsent({ clientId: WEB_CLIENT_ID, redirectUri: WEB_REGISTERED });
  assert.equal(exact.status, 200);
  assert.doesNotMatch(exact.raw, /loopback address/);
});

test('the loopback exception does not change scope, client or consent authority', async () => {
  // A desktop client still cannot ask for more than control.read.
  const badScope = await startConsent({ redirectUri: DESKTOP_ACTUAL, scope: 'control.write' });
  assert.equal(badScope.status, 302);
  assert.equal(new URL(badScope.headers.location).searchParams.get('error'), 'invalid_scope');
  assert.equal(new URL(badScope.headers.location).origin, 'http://127.0.0.1:53421');

  // A machine principal is still refused before consent is created.
  const machine = await request(gatewayPort, {
    method: 'GET',
    path: authorizePath({ redirectUri: DESKTOP_ACTUAL }),
    headers: { authorization: `Bearer ${sessionJwt({ role: 'species', principalType: 'machine' })}` },
  });
  assert.equal(machine.status, 403);
  assert.equal(machine.headers.location, undefined);
});

test('a denied desktop consent returns the error to the actual loopback URI', async () => {
  const consent = await startConsent({ redirectUri: DESKTOP_ACTUAL });
  const { handle, csrf } = consentFields(consent.raw);
  const denied = await decide({ handle, csrf, decision: 'deny' });
  assert.equal(denied.status, 303);
  const location = new URL(denied.headers.location);
  assert.equal(location.origin, 'http://127.0.0.1:53421');
  assert.equal(location.pathname, '/callback/abc123');
  assert.equal(location.searchParams.get('error'), 'access_denied');
  assert.equal(location.searchParams.get('iss'), ISSUER);
  assert.equal(location.searchParams.get('code'), null);
});
