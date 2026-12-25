'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

const DIRECTOR_TOKEN = 'test-director-mcp-bearer-token-long-enough';
const SERVICE_TOKEN = 'test-internal-service-token-long-enough';
const CONTEXT_SECRET = 'test-context-signing-secret-long-enough';

const ISSUER = 'http://127.0.0.1:45999';
const ISSUER_ORIGIN = 'http://127.0.0.1:45999';
const RESOURCE = `${ISSUER}/api/v1/director/mcp`;
const TOKEN_ENDPOINT = `${RESOURCE}/oauth/token`;
const PRM_URL = `${ISSUER}/.well-known/oauth-protected-resource/api/v1/director/mcp`;

const CLIENT_ID = 'https://client.example.test/client.json';
const REDIRECT_URI = 'https://client.example.test/callback';
const CLIENT_B_ID = 'https://client-b.example.test/client.json';
const REDIRECT_B_URI = 'https://client-b.example.test/callback';
const JWKS_URI = 'https://client.example.test/jwks.json';

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.CORS_ORIGINS = `http://localhost:5173,${ISSUER_ORIGIN}`;
process.env.PYTHON_SERVICE_TOKEN = SERVICE_TOKEN;
process.env.KCPG_CONTEXT_SIGNING_SECRET = CONTEXT_SECRET;
process.env.RATE_LIMIT_MAX = '5000';
process.env.IDENTITY_EXCHANGE_ENABLED = 'true';
process.env.KDO_DIRECTOR_MCP_ENABLED = 'true';
process.env.KDO_DIRECTOR_MCP_TOKEN = DIRECTOR_TOKEN;
process.env.KDO_DIRECTOR_MCP_WORKSPACES = JSON.stringify({ 'ws-a': 'tenant-a', 'ws-b': 'tenant-b' });
process.env.KDO_DIRECTOR_MCP_UPSTREAM_TIMEOUT_MS = '400';
process.env.KDO_DIRECTOR_MCP_MAX_REQUEST_BYTES = '4096';
process.env.KDO_DIRECTOR_MCP_MAX_RESPONSE_BYTES = '65536';
process.env.KDO_DIRECTOR_MCP_RATE_LIMIT_MAX = '600';
process.env.KDO_DIRECTOR_MCP_OAUTH_ENABLED = 'true';
process.env.KDO_DIRECTOR_MCP_OAUTH_ISSUER = ISSUER;
process.env.KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_ALLOWED_HOSTS = 'client.example.test,client-b.example.test';

const MCP_PATH = '/api/v1/director/mcp';
const AUTHORIZE_PATH = '/api/v1/director/mcp/oauth/authorize';
const DECISION_PATH = '/api/v1/director/mcp/oauth/authorize/decision';
const TOKEN_PATH = '/api/v1/director/mcp/oauth/token';
const REVOKE_PATH = '/api/v1/director/mcp/oauth/revoke';

const READ_TOOLS = [
  'director_list_missions',
  'director_mission_health',
  'director_task_status',
  'director_task_evidence',
  'director_list_proposals',
];
const MUTATION_TOOLS = [
  'director_dispatch_task',
  'director_execute_mission',
  'director_admit_mission',
  'director_approve_proposal',
  'director_publish_handoff',
  'director_deploy',
];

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

function writeJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
  res.end(body);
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

let gatewayPort;
let gatewayServer;
let upstreamServer;
let upstreamRequests;
let workspaceAuthz;
let createApp;
let config;
let store;
let contract;
let oauthRateLimit;
let directorMcpRateLimit;
let clientMetadata;
let backend;
let esKey;
let esJwk;

test.before(async () => {
  upstreamRequests = [];
  workspaceAuthz = { 'ws-a': true, 'ws-b': true };
  upstreamServer = http.createServer((req, res) => {
    res.on('error', () => {});
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      if (req.url === '/api/v1/auth/workspace') {
        if (req.headers.authorization !== `Bearer ${SERVICE_TOKEN}`) return writeJson(res, 401, { detail: 'auth' });
        let payload = null;
        try { payload = JSON.parse(raw || '{}'); } catch { /* ignore */ }
        const workspaceId = String(payload?.workspace_id || '');
        if (workspaceAuthz[workspaceId] === false) return writeJson(res, 403, { detail: 'workspace forbidden' });
        if (!Object.prototype.hasOwnProperty.call(workspaceAuthz, workspaceId)) {
          return writeJson(res, 404, { detail: 'workspace unknown' });
        }
        return writeJson(res, 200, {
          data: {
            principal_id: payload.principal_id,
            workspace_id: workspaceId,
            role: 'viewer',
          },
        });
      }

      if (req.url !== '/director/mcp') return writeJson(res, 404, { detail: 'not found' });

      let payload = null;
      try { payload = JSON.parse(raw || '{}'); } catch { /* leave null */ }
      const h = req.headers;
      const canonical = [
        h['x-kcpg-context-timestamp'],
        h['x-kcpg-context-request-id'],
        h['x-kcpg-context-workspace-id'],
        h['x-kcpg-context-actor-id'],
        h['x-kcpg-context-actor-role'],
      ].join('|');
      const expectedSignature = crypto.createHmac('sha256', CONTEXT_SECRET).update(canonical).digest('hex');
      upstreamRequests.push({ headers: h, payload, raw });

      if (h.authorization !== `Bearer ${DIRECTOR_TOKEN}` || h['x-kcpg-context-signature'] !== expectedSignature
        || h['x-kcpg-context-actor-role'] !== 'viewer') {
        return writeJson(res, 200, { jsonrpc: '2.0', id: payload?.id ?? null, error: { code: -32001, message: 'invalid_identity_signature' } });
      }
      if (payload?.method === 'tools/list') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload.id ?? null,
          result: {
            tools: [...READ_TOOLS, ...MUTATION_TOOLS].map((name) => ({
              name,
              description: name,
              inputSchema: { type: 'object', properties: {}, additionalProperties: false },
            })),
          },
        });
      }
      if (payload?.method === 'tools/call') {
        return writeJson(res, 200, {
          jsonrpc: '2.0',
          id: payload.id ?? null,
          result: {
            content: [{ type: 'text', text: 'ok' }],
            structuredContent: {
              tool: payload.params?.name,
              workspace_id: h['x-kcpg-context-workspace-id'],
              actor_id: h['x-kcpg-context-actor-id'],
              role: h['x-kcpg-context-actor-role'],
              read_only: true,
            },
          },
        });
      }
      return writeJson(res, 200, { jsonrpc: '2.0', id: payload?.id ?? null, result: {} });
    });
  });
  const upstreamPort = await listen(upstreamServer);
  process.env.PYTHON_CORE_BASE_URL = `http://127.0.0.1:${upstreamPort}`;

  ({ createApp } = require('../../src/app'));
  config = require('../../src/config');
  contract = require('../../src/contracts/directorOAuth');
  store = require('../../src/services/oauthStore');
  oauthRateLimit = require('../../src/services/oauthRateLimit');
  directorMcpRateLimit = require('../../src/services/directorMcpRateLimit');
  clientMetadata = require('../../src/services/oauthClientMetadata');

  esKey = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  esJwk = { ...esKey.publicKey.export({ format: 'jwk' }), kid: 'chatgpt-kid', alg: 'ES256', use: 'sig' };

  clientMetadata.__setDepsForTests({
    resolveHost: async () => [{ address: '93.184.216.34', family: 4 }],
    transportRequest: async ({ url }) => {
      if (url.pathname === '/client.json' && url.hostname === 'client.example.test') {
        return {
          statusCode: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            client_id: CLIENT_ID,
            client_name: 'Test MCP Client',
            redirect_uris: [REDIRECT_URI],
            token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
            token_endpoint_auth_method: 'none',
            jwks_uri: JWKS_URI,
          }),
        };
      }
      if (url.pathname === '/client.json' && url.hostname === 'client-b.example.test') {
        return {
          statusCode: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            client_id: CLIENT_B_ID,
            client_name: 'Other MCP Client',
            redirect_uris: [REDIRECT_B_URI],
            token_endpoint_auth_method: 'none',
          }),
        };
      }
      if (url.pathname === '/jwks.json') {
        return { statusCode: 200, contentType: 'application/json', body: JSON.stringify({ keys: [esJwk] }) };
      }
      return { statusCode: 404, contentType: 'application/json', body: '{}' };
    },
  });

  gatewayServer = http.createServer(createApp());
  gatewayPort = await listen(gatewayServer);
});

test.after(async () => {
  clientMetadata.__resetDepsForTests();
  oauthRateLimit.__resetStoreForTests();
  directorMcpRateLimit.__resetStoreForTests();
  store.__resetBackendForTests();
  if (gatewayServer) {
    gatewayServer.closeAllConnections?.();
    await new Promise((resolve) => gatewayServer.close(resolve));
  }
  if (upstreamServer) {
    upstreamServer.closeAllConnections?.();
    await new Promise((resolve) => upstreamServer.close(resolve));
  }
});

test.beforeEach(() => {
  upstreamRequests.length = 0;
  workspaceAuthz = { 'ws-a': true, 'ws-b': true };
  backend = new store.MemoryBackend();
  store.__setBackendForTests(backend);
  oauthRateLimit.__setStoreForTests({
    isReady: () => true,
    increment: async () => ({ totalHits: 1, resetTime: new Date(Date.now() + 60_000) }),
  });
  directorMcpRateLimit.__setStoreForTests({
    isReady: () => true,
    increment: async () => ({ totalHits: 1, resetTime: new Date(Date.now() + 60_000) }),
  });
});

function sessionJwt({
  sub = 'actor-a',
  workspaceId = 'ws-a',
  role = 'viewer',
  principalType = 'human',
  scopes,
} = {}) {
  const payload = {
    sub,
    email: 'actor@example.test',
    role,
    principal_type: principalType,
    workspace_id: workspaceId,
  };
  if (scopes) payload.scopes = scopes;
  return jwt.sign(payload, config.auth.jwtSecret, { algorithm: 'HS256', audience: config.auth.audience });
}

function authorizePath(overrides = {}) {
  const { challenge } = overrides;
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge || pkcePair().challenge,
    code_challenge_method: 'S256',
    state: 'state-1',
    resource: RESOURCE,
    scope: 'control.read',
  });
  for (const [key, value] of Object.entries(overrides)) {
    if (key === 'challenge') continue;
    if (value === null) params.delete(key);
    else params.set(key, String(value));
  }
  return `${AUTHORIZE_PATH}?${params.toString()}`;
}

async function startConsent({ jwtToken = sessionJwt(), overrides = {} } = {}) {
  return request(gatewayPort, {
    method: 'GET',
    path: authorizePath(overrides),
    headers: { authorization: `Bearer ${jwtToken}` },
  });
}

function consentFields(html) {
  const handle = /name="handle" value="([^"]+)"/.exec(html);
  const csrf = /name="csrf" value="([^"]+)"/.exec(html);
  assert.ok(handle && csrf, 'consent form is missing handle/csrf');
  return { handle: handle[1], csrf: csrf[1] };
}

async function decide({ handle, csrf, decision = 'approve', jwtToken = sessionJwt(), origin = ISSUER_ORIGIN } = {}) {
  const headers = {
    'content-type': 'application/x-www-form-urlencoded',
    authorization: `Bearer ${jwtToken}`,
  };
  if (origin !== null) headers.origin = origin;
  return request(gatewayPort, {
    method: 'POST',
    path: DECISION_PATH,
    headers,
    body: formParams({ handle, csrf, decision }),
  });
}

async function exchangeCode({
  code,
  verifier,
  redirectUri = REDIRECT_URI,
  clientId = CLIENT_ID,
  resource,
  extra = {},
} = {}) {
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
      resource,
      ...extra,
    }),
  });
}

async function obtainTokens({ jwtToken = sessionJwt(), overrides = {}, clientId = CLIENT_ID } = {}) {
  const pair = pkcePair();
  const consent = await startConsent({
    jwtToken,
    overrides: { ...overrides, challenge: pair.challenge, client_id: clientId, redirect_uri: clientId === CLIENT_ID ? REDIRECT_URI : REDIRECT_B_URI },
  });
  assert.equal(consent.status, 200, `consent page failed: ${consent.status} ${consent.raw.slice(0, 200)}`);
  const { handle, csrf } = consentFields(consent.raw);
  const decision = await decide({ handle, csrf, jwtToken });
  assert.equal(decision.status, 303, `decision failed: ${decision.status}`);
  const location = new URL(decision.headers.location);
  const code = location.searchParams.get('code');
  assert.ok(code, 'authorization response did not contain a code');

  const tokenResponse = await exchangeCode({
    code,
    verifier: pair.verifier,
    redirectUri: clientId === CLIENT_ID ? REDIRECT_URI : REDIRECT_B_URI,
    clientId,
  });
  assert.equal(tokenResponse.status, 200, `token exchange failed: ${tokenResponse.status} ${tokenResponse.raw}`);
  return tokenResponse.body;
}

async function refresh({ refreshToken, clientId = CLIENT_ID, scope, extra = {} } = {}) {
  return request(gatewayPort, {
    method: 'POST',
    path: TOKEN_PATH,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: formParams({ grant_type: 'refresh_token', refresh_token: refreshToken, client_id: clientId, scope, ...extra }),
  });
}

function mcp({ token, payload = { jsonrpc: '2.0', id: 1, method: 'ping' }, headers = {} } = {}) {
  return request(gatewayPort, {
    method: 'POST',
    path: MCP_PATH,
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...headers,
    },
    body: JSON.stringify(payload),
  });
}

async function craftAccessToken({
  workspaceId = 'ws-a',
  tenantId = 'tenant-a',
  role = 'viewer',
  scope = 'control.read',
  aud = RESOURCE,
  exp = Math.floor(Date.now() / 1000) + 900,
  familyId = `fam-${crypto.randomUUID()}`,
  familyRevoked = false,
} = {}) {
  const raw = `kdo_at_${crypto.randomBytes(32).toString('base64url')}`;
  await store.saveAccessToken(contract.tokenHash(raw), {
    v: 1,
    aud,
    sub: 'actor-a',
    workspace_id: workspaceId,
    tenant_id: tenantId,
    role,
    scope,
    client_id: CLIENT_ID,
    family_id: familyId,
    iat: Math.floor(Date.now() / 1000),
    exp,
  }, 3_600);
  if (familyRevoked) await store.revokeFamily(familyId, 3_600);
  else await store.createFamily(familyId, 3_600);
  return raw;
}

test('authorization code + PKCE S256 issues an audience-restricted token bound to the consent workspace', async () => {
  const pair = pkcePair();
  const consent = await startConsent({ overrides: { challenge: pair.challenge } });
  assert.equal(consent.status, 200);
  assert.match(consent.raw, /Authorize read-only Director access/);
  assert.match(consent.raw, /ws-a/);
  assert.match(consent.raw, /control\.read/);
  assert.match(consent.raw, /director_list_missions/);
  assert.match(consent.raw, /Test MCP Client/);
  assert.match(consent.raw, /cannot dispatch, admit, approve/);
  assert.equal(consent.headers['x-frame-options'], 'DENY');
  assert.match(consent.headers['content-security-policy'], /frame-ancestors 'none'/);

  const { handle, csrf } = consentFields(consent.raw);
  const decision = await decide({ handle, csrf });
  assert.equal(decision.status, 303);
  const location = new URL(decision.headers.location);
  assert.equal(`${location.origin}${location.pathname}`, REDIRECT_URI);
  assert.equal(location.searchParams.get('state'), 'state-1');
  assert.equal(location.searchParams.get('iss'), ISSUER);

  const tokenResponse = await exchangeCode({ code: location.searchParams.get('code'), verifier: pair.verifier });
  assert.equal(tokenResponse.status, 200);
  assert.equal(tokenResponse.headers['cache-control'], 'no-store');
  assert.equal(tokenResponse.body.token_type, 'Bearer');
  assert.equal(tokenResponse.body.scope, 'control.read');
  assert.equal(typeof tokenResponse.body.expires_in, 'number');
  assert.equal(tokenResponse.body.expires_in, config.directorOAuth.accessTokenTtlSeconds);
  assert.match(tokenResponse.body.access_token, /^kdo_at_/);
  assert.match(tokenResponse.body.refresh_token, /^kdo_rt_/);

  const res = await mcp({ token: tokenResponse.body.access_token, payload: { jsonrpc: '2.0', id: 9, method: 'tools/list' } });
  assert.equal(res.status, 200);
  assert.deepEqual(res.body.result.tools.map((tool) => tool.name), READ_TOOLS);

  assert.equal(upstreamRequests.length, 1);
  const upstream = upstreamRequests[0];
  assert.equal(upstream.headers['x-kcpg-context-workspace-id'], 'ws-a');
  assert.equal(upstream.headers['x-kcpg-context-actor-id'], 'actor-a');
  assert.equal(upstream.headers['x-kcpg-context-actor-role'], 'viewer');
  assert.equal(upstream.headers.authorization, `Bearer ${DIRECTOR_TOKEN}`);
  assert.equal(JSON.stringify(upstream.headers).includes(tokenResponse.body.access_token), false,
    'the OAuth bearer must never be forwarded to the backend');
  assert.equal(res.raw.includes(DIRECTOR_TOKEN), false);
  assert.equal(res.raw.includes(CONTEXT_SECRET), false);
});

test('an invalid PKCE verifier is refused without handing an attacker a code-burn primitive', async () => {
  const pair = pkcePair();
  const consent = await startConsent({ overrides: { challenge: pair.challenge } });
  const { handle, csrf } = consentFields(consent.raw);
  const location = new URL((await decide({ handle, csrf })).headers.location);
  const code = location.searchParams.get('code');

  const wrong = await exchangeCode({ code, verifier: pkcePair().verifier });
  assert.equal(wrong.status, 400);
  assert.equal(wrong.body.error, 'invalid_grant');

  // The failed attempt must not consume the code: only the holder of the
  // verifier can redeem it, and the redemption itself is single use.
  const correct = await exchangeCode({ code, verifier: pair.verifier });
  assert.equal(correct.status, 200);

  const replay = await exchangeCode({ code, verifier: pair.verifier });
  assert.equal(replay.status, 400);
  assert.equal(replay.body.error, 'invalid_grant');
});

test('authorization codes are single use', async () => {
  const pair = pkcePair();
  const consent = await startConsent({ overrides: { challenge: pair.challenge } });
  const { handle, csrf } = consentFields(consent.raw);
  const code = new URL((await decide({ handle, csrf })).headers.location).searchParams.get('code');

  assert.equal((await exchangeCode({ code, verifier: pair.verifier })).status, 200);
  const replay = await exchangeCode({ code, verifier: pair.verifier });
  assert.equal(replay.status, 400);
  assert.equal(replay.body.error, 'invalid_grant');
});

test('redirect URI, client binding, resource and scope are validated', async () => {
  // Unregistered redirect URI: rejected before any redirect happens.
  const badRedirect = await startConsent({ overrides: { redirect_uri: 'https://attacker.example.test/cb' } });
  assert.equal(badRedirect.status, 400);
  assert.equal(badRedirect.headers.location, undefined, 'must not redirect to an unregistered URI');
  assert.equal(badRedirect.raw.includes('attacker.example.test'), false);

  // Resource mismatch is reported to the registered client.
  const badResource = await startConsent({ overrides: { resource: 'https://other.example.test/api' } });
  assert.equal(badResource.status, 302);
  const badResourceLocation = new URL(badResource.headers.location);
  assert.equal(badResourceLocation.searchParams.get('error'), 'invalid_target');
  assert.equal(badResourceLocation.searchParams.get('iss'), ISSUER);

  // Unsupported scope.
  const badScope = await startConsent({ overrides: { scope: 'control.write' } });
  assert.equal(badScope.status, 302);
  assert.equal(new URL(badScope.headers.location).searchParams.get('error'), 'invalid_scope');

  // Missing state (MCP clients must use and verify it).
  const missingState = await startConsent({ overrides: { state: null } });
  assert.equal(missingState.status, 302);
  assert.equal(new URL(missingState.headers.location).searchParams.get('error'), 'invalid_request');

  // PKCE is mandatory and must be S256.
  const plainPkce = await startConsent({ overrides: { code_challenge_method: 'plain' } });
  assert.equal(plainPkce.status, 302);
  assert.equal(new URL(plainPkce.headers.location).searchParams.get('error'), 'invalid_request');

  // A code issued to one client cannot be redeemed by another client.
  const pair = pkcePair();
  const consent = await startConsent({ overrides: { challenge: pair.challenge } });
  const { handle, csrf } = consentFields(consent.raw);
  const code = new URL((await decide({ handle, csrf })).headers.location).searchParams.get('code');
  const otherClient = await exchangeCode({ code, verifier: pair.verifier, clientId: CLIENT_B_ID, redirectUri: REDIRECT_B_URI });
  assert.equal(otherClient.status, 400);
  assert.equal(otherClient.body.error, 'invalid_grant');

  const wrongRedirect = await exchangeCode({ code, verifier: pair.verifier, redirectUri: 'https://client.example.test/other' });
  assert.equal(wrongRedirect.status, 400);
  assert.equal(wrongRedirect.body.error, 'invalid_grant');
});

test('the consent decision is CSRF-, origin- and session-bound', async () => {
  const consent = await startConsent();
  const { handle, csrf } = consentFields(consent.raw);

  const wrongCsrf = await decide({ handle, csrf: `${csrf}x` });
  assert.equal(wrongCsrf.status, 403);
  assert.equal(wrongCsrf.headers.location, undefined);

  const missingOrigin = await decide({ handle, csrf, origin: null });
  assert.equal(missingOrigin.status, 403);

  const wrongOrigin = await decide({ handle, csrf, origin: 'https://attacker.example.test' });
  assert.equal(wrongOrigin.status, 403);

  // A different workspace session cannot approve the pending consent.
  const otherWorkspace = await decide({ handle, csrf, jwtToken: sessionJwt({ workspaceId: 'ws-b' }) });
  assert.equal(otherWorkspace.status, 403);

  // A machine identity cannot consent at all.
  const machine = await startConsent({ jwtToken: sessionJwt({ role: 'species', principalType: 'machine' }) });
  assert.equal(machine.status, 403);

  // The legitimate decision still works after the rejected attempts.
  const ok = await decide({ handle, csrf });
  assert.equal(ok.status, 303);
});

test('unauthenticated authorization requests are rejected without redirecting', async () => {
  const res = await request(gatewayPort, { method: 'GET', path: authorizePath() });
  assert.equal(res.status, 401);
  assert.equal(res.headers.location, undefined);

  const anonymous = await startConsent({ jwtToken: 'not-a-jwt' });
  assert.equal(anonymous.status, 401);
  assert.equal(anonymous.raw.includes('Sign in'), true);
});

test('a workspace outside the operator allowlist cannot obtain consent', async () => {
  const res = await startConsent({ jwtToken: sessionJwt({ workspaceId: 'ws-unmapped' }) });
  assert.equal(res.status, 503);
  assert.equal(res.headers.location, undefined);
});

test('denying consent returns access_denied with state and issuer', async () => {
  const consent = await startConsent();
  const { handle, csrf } = consentFields(consent.raw);
  const denied = await decide({ handle, csrf, decision: 'deny' });
  assert.equal(denied.status, 303);
  const location = new URL(denied.headers.location);
  assert.equal(location.searchParams.get('error'), 'access_denied');
  assert.equal(location.searchParams.get('state'), 'state-1');
  assert.equal(location.searchParams.get('iss'), ISSUER);
  assert.equal(location.searchParams.get('code'), null);
});

test('an access token is a 401 invalid_token once expired', async () => {
  const token = await craftAccessToken({ exp: Math.floor(Date.now() / 1000) - 1 });
  const res = await mcp({ token });
  assert.equal(res.status, 401);
  assert.equal(res.body.error.code, 'KDO_DIRECTOR_MCP_OAUTH_TOKEN_INVALID');
  assert.match(res.headers['www-authenticate'], /error="invalid_token"/);
  assert.equal(upstreamRequests.length, 0);
});

test('audience, scope and role are enforced on every MCP request', async () => {
  for (const crafted of [
    { aud: 'https://other.example.test/api' },
    { scope: 'director.write' },
    { role: 'operator' },
    { role: 'owner' },
  ]) {
    const token = await craftAccessToken(crafted);
    const res = await mcp({ token });
    assert.equal(res.status, 401, JSON.stringify(crafted));
    assert.equal(res.body.error.code, 'KDO_DIRECTOR_MCP_OAUTH_TOKEN_INVALID');
    assert.equal(upstreamRequests.length, 0);
  }

  const revokedFamily = await craftAccessToken({ familyRevoked: true });
  const res = await mcp({ token: revokedFamily });
  assert.equal(res.status, 401);
  assert.equal(upstreamRequests.length, 0);
});

test('a token bound to a workspace outside the allowlist or with a mismatched tenant is refused', async () => {
  const unknownWorkspace = await craftAccessToken({ workspaceId: 'ws-zzz', tenantId: 'tenant-zzz' });
  const unknown = await mcp({ token: unknownWorkspace });
  assert.equal(unknown.status, 403);
  assert.equal(unknown.body.error.code, 'KDO_DIRECTOR_MCP_OAUTH_SCOPE_DENIED');
  assert.match(unknown.headers['www-authenticate'], /error="insufficient_scope"/);

  const wrongTenant = await craftAccessToken({ workspaceId: 'ws-a', tenantId: 'tenant-b' });
  const mismatch = await mcp({ token: wrongTenant });
  assert.equal(mismatch.status, 403);
  assert.equal(upstreamRequests.length, 0);
});

test('caller-supplied workspace identity cannot override the token binding', async () => {
  const tokens = await obtainTokens();
  for (const headers of [{ 'x-workspace-id': 'ws-b' }, { 'x-kcpg-context-workspace-id': 'ws-b' }]) {
    const res = await mcp({ token: tokens.access_token, headers });
    assert.equal(res.status, 403);
    assert.equal(upstreamRequests.length, 0);
  }

  const bodyOverride = await mcp({
    token: tokens.access_token,
    payload: { jsonrpc: '2.0', id: 1, method: 'ping', workspace_id: 'ws-b' },
  });
  assert.equal(bodyOverride.status, 400);
  assert.equal(upstreamRequests.length, 0);
});

test('refresh tokens rotate and reuse revokes the whole family', async () => {
  const tokens = await obtainTokens();

  const rotated = await refresh({ refreshToken: tokens.refresh_token });
  assert.equal(rotated.status, 200);
  assert.notEqual(rotated.body.refresh_token, tokens.refresh_token);
  assert.match(rotated.body.access_token, /^kdo_at_/);

  // The new access token works, the old one is untouched (short TTL).
  assert.equal((await mcp({ token: rotated.body.access_token })).status, 200);

  // Replaying the redeemed refresh token is treated as compromise.
  const replay = await refresh({ refreshToken: tokens.refresh_token });
  assert.equal(replay.status, 400);
  assert.equal(replay.body.error, 'invalid_grant');

  // The family is revoked: even the freshly rotated access token is dead.
  const afterRevoke = await mcp({ token: rotated.body.access_token });
  assert.equal(afterRevoke.status, 401);

  const refreshAfterRevoke = await refresh({ refreshToken: rotated.body.refresh_token });
  assert.equal(refreshAfterRevoke.status, 400);
  assert.equal(refreshAfterRevoke.body.error, 'invalid_grant');
});

test('refresh request cannot escalate scope', async () => {
  const tokens = await obtainTokens();
  const escalated = await refresh({ refreshToken: tokens.refresh_token, scope: 'control.write' });
  assert.equal(escalated.status, 400);
  assert.equal(escalated.body.error, 'invalid_scope');
});

test('revoking a refresh token invalidates its access token', async () => {
  const tokens = await obtainTokens();
  const revoke = await request(gatewayPort, {
    method: 'POST',
    path: REVOKE_PATH,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: formParams({ token: tokens.refresh_token, token_type_hint: 'refresh_token', client_id: CLIENT_ID }),
  });
  assert.equal(revoke.status, 200);
  assert.equal(revoke.raw, '');
  assert.equal((await mcp({ token: tokens.access_token })).status, 401);
  const refreshAfter = await refresh({ refreshToken: tokens.refresh_token });
  assert.equal(refreshAfter.status, 400);
});

test('revoking an access token also revokes its refresh token', async () => {
  const tokens = await obtainTokens();
  const revoke = await request(gatewayPort, {
    method: 'POST',
    path: REVOKE_PATH,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: formParams({ token: tokens.access_token, token_type_hint: 'access_token', client_id: CLIENT_ID }),
  });
  assert.equal(revoke.status, 200);
  assert.equal((await mcp({ token: tokens.access_token })).status, 401);
  assert.equal((await refresh({ refreshToken: tokens.refresh_token })).body.error, 'invalid_grant');
});

test('another client cannot revoke a token it does not own', async () => {
  const tokens = await obtainTokens();
  const revoke = await request(gatewayPort, {
    method: 'POST',
    path: REVOKE_PATH,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: formParams({ token: tokens.access_token, client_id: CLIENT_B_ID }),
  });
  assert.equal(revoke.status, 200);
  assert.equal((await mcp({ token: tokens.access_token })).status, 200);
});

test('backend workspace authorization is revalidated on refresh and a revoked membership kills the family', async () => {
  const tokens = await obtainTokens();
  workspaceAuthz['ws-a'] = false;

  const response = await refresh({ refreshToken: tokens.refresh_token });
  assert.equal(response.status, 400);
  assert.equal(response.body.error, 'invalid_grant');

  const res = await mcp({ token: tokens.access_token });
  assert.equal(res.status, 401);
});

test('workspace authorization is revalidated when a code is redeemed', async () => {
  const pair = pkcePair();
  const consent = await startConsent({ overrides: { challenge: pair.challenge } });
  const { handle, csrf } = consentFields(consent.raw);
  const code = new URL((await decide({ handle, csrf })).headers.location).searchParams.get('code');

  workspaceAuthz['ws-a'] = false;
  const response = await exchangeCode({ code, verifier: pair.verifier });
  assert.equal(response.status, 400);
  assert.equal(response.body.error, 'invalid_grant');
});

test('private_key_jwt client authentication is accepted at the token endpoint', async () => {
  const pair = pkcePair();
  const consent = await startConsent({ overrides: { challenge: pair.challenge } });
  const { handle, csrf } = consentFields(consent.raw);
  const code = new URL((await decide({ handle, csrf })).headers.location).searchParams.get('code');

  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'ES256', typ: 'JWT', kid: 'chatgpt-kid' };
  const payload = {
    iss: CLIENT_ID,
    sub: CLIENT_ID,
    aud: TOKEN_ENDPOINT,
    iat: now,
    exp: now + 120,
    jti: crypto.randomUUID(),
  };
  const b64 = (value) => Buffer.from(value).toString('base64url');
  const signingInput = `${b64(JSON.stringify(header))}.${b64(JSON.stringify(payload))}`;
  const signature = crypto.sign('sha256', Buffer.from(signingInput), {
    key: esKey.privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  const assertion = `${signingInput}.${b64(signature)}`;

  const response = await exchangeCode({
    code,
    verifier: pair.verifier,
    extra: {
      client_assertion: assertion,
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    },
  });
  assert.equal(response.status, 200, response.raw);
  assert.equal(response.body.token_type, 'Bearer');
});

test('storage outage fails closed for authorize, token and MCP requests', async () => {
  const tokens = await obtainTokens();
  backend.setReady(false);

  const consent = await startConsent();
  assert.equal(consent.status, 503);
  assert.equal(consent.raw.includes('Authorization unavailable'), true);

  const token = await exchangeCode({ code: 'kdo_ac_whatever', verifier: pkcePair().verifier });
  assert.equal(token.status, 503);
  assert.equal(token.body.error, 'temporarily_unavailable');

  const res = await mcp({ token: tokens.access_token });
  assert.equal(res.status, 503);
  assert.equal(res.body.error.code, 'KDO_DIRECTOR_MCP_OAUTH_STORAGE_UNAVAILABLE');
  assert.equal(upstreamRequests.length, 0);

  // Metadata stays available: it is static configuration, not stored state.
  const metadataResponse = await request(gatewayPort, {
    method: 'GET',
    path: '/.well-known/oauth-protected-resource/api/v1/director/mcp',
  });
  assert.equal(metadataResponse.status, 200);
});

test('an OAuth access token is unusable on any other gateway route and KCPG sessions still work', async () => {
  const tokens = await obtainTokens();

  const me = await request(gatewayPort, {
    method: 'GET',
    path: '/api/v1/auth/me',
    headers: { authorization: `Bearer ${tokens.access_token}` },
  });
  assert.equal(me.status, 401);

  const kcpg = await mcp({ token: sessionJwt() });
  assert.equal(kcpg.status, 200);
  assert.equal(upstreamRequests.length, 1);
});

test('only the five read-only Director tools are reachable with an OAuth token', async () => {
  const tokens = await obtainTokens();

  for (const tool of READ_TOOLS) {
    upstreamRequests.length = 0;
    const res = await mcp({ token: tokens.access_token, payload: { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: tool, arguments: {} } } });
    assert.equal(res.status, 200, tool);
    assert.equal(upstreamRequests.length, 1, tool);
    assert.equal(upstreamRequests[0].payload.params.name, tool);
  }

  for (const tool of MUTATION_TOOLS) {
    upstreamRequests.length = 0;
    const res = await mcp({ token: tokens.access_token, payload: { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: tool, arguments: {} } } });
    assert.equal(res.status, 200, tool);
    assert.equal(res.body.error.code, -32601, tool);
    assert.equal(upstreamRequests.length, 0, `${tool} reached the backend`);
  }

  const unknown = await mcp({ token: tokens.access_token, payload: { jsonrpc: '2.0', id: 5, method: 'resources/list' } });
  assert.equal(unknown.body.error.code, -32601);
});

test('the token endpoint requires a registered client and a supported grant type', async () => {
  const unknownClient = await request(gatewayPort, {
    method: 'POST',
    path: TOKEN_PATH,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: formParams({ grant_type: 'authorization_code', code: 'x', redirect_uri: REDIRECT_URI, client_id: 'https://unknown.example.test/client.json', code_verifier: pkcePair().verifier }),
  });
  assert.equal(unknownClient.status, 400);
  assert.equal(unknownClient.body.error, 'invalid_client');

  const badGrant = await request(gatewayPort, {
    method: 'POST',
    path: TOKEN_PATH,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: formParams({ grant_type: 'client_credentials', client_id: CLIENT_ID }),
  });
  assert.equal(badGrant.status, 400);
  assert.equal(badGrant.body.error, 'unsupported_grant_type');
});

test('OAuth endpoints honour the fail-closed rate limiter', async () => {
  oauthRateLimit.__setStoreForTests({
    isReady: () => true,
    increment: async () => ({ totalHits: config.directorOAuth.rateLimitMax + 1, resetTime: new Date(Date.now() + 30_000) }),
  });
  const consent = await startConsent();
  assert.equal(consent.status, 429);
  assert.ok(consent.headers['retry-after']);

  oauthRateLimit.__setStoreForTests({
    isReady: () => false,
    increment: async () => ({ totalHits: 1, resetTime: new Date() }),
  });
  const token = await exchangeCode({ code: 'x', verifier: pkcePair().verifier });
  assert.equal(token.status, 503);
  assert.equal(token.body.error, 'temporarily_unavailable');
});

test('OAuth responses never contain backend credentials or the KCPG signing secret', async () => {
  const tokens = await obtainTokens();
  const responses = [
    await startConsent(),
    await mcp({ token: tokens.access_token, payload: { jsonrpc: '2.0', id: 1, method: 'tools/list' } }),
  ];
  for (const res of responses) {
    assert.equal(res.raw.includes(DIRECTOR_TOKEN), false);
    assert.equal(res.raw.includes(CONTEXT_SECRET), false);
    assert.equal(res.raw.includes(SERVICE_TOKEN), false);
  }

  const tokenResponse = await refresh({ refreshToken: tokens.refresh_token });
  assert.equal(tokenResponse.raw.includes(DIRECTOR_TOKEN), false);
  assert.equal(tokenResponse.raw.includes(CONTEXT_SECRET), false);
  assert.match(PRM_URL, /oauth-protected-resource/);
});
