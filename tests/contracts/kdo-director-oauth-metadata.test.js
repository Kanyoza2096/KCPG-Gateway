'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { execFileSync } = require('node:child_process');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.CORS_ORIGINS = 'http://localhost:5173,https://gateway.example.test';
process.env.PYTHON_SERVICE_TOKEN = 'test-internal-service-token';
process.env.KCPG_CONTEXT_SIGNING_SECRET = 'test-context-signing-secret-long-enough';
process.env.RATE_LIMIT_MAX = '1000';
process.env.KDO_DIRECTOR_MCP_OAUTH_ENABLED = 'true';
process.env.KDO_DIRECTOR_MCP_OAUTH_ISSUER = 'https://gateway.example.test';
process.env.KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_ALLOWED_HOSTS = 'client.example.test';

const contract = require('../../src/contracts/directorOAuth');
const config = require('../../src/config');
const oauth = require('../../src/services/directorOAuth');

const read = (relative) => fs.readFileSync(path.join(__dirname, '../..', relative), 'utf8');
const routeSource = read('src/routes/kdoDirectorOAuth.js');
const serviceSource = read('src/services/directorOAuth.js');
const indexSource = read('src/routes/index.js');
const configSource = read('src/config/index.js');
const envExample = read('.env.example');

const ISSUER = 'https://gateway.example.test';
const RESOURCE = 'https://gateway.example.test/api/v1/director/mcp';
const PRM_URL = `${ISSUER}/.well-known/oauth-protected-resource/api/v1/director/mcp`;

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function get(port, requestPath) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method: 'GET', path: requestPath }, (res) => {
      let raw = '';
      res.on('data', (chunk) => { raw += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = raw ? JSON.parse(raw) : null; } catch { /* keep raw */ }
        resolve({ status: res.statusCode, headers: res.headers, body: json, raw });
      });
    });
    req.once('error', reject);
    req.end();
  });
}

function post(port, requestPath, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method: 'POST',
      path: requestPath,
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
    }, (res) => {
      let raw = '';
      res.on('data', (chunk) => { raw += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = raw ? JSON.parse(raw) : null; } catch { /* keep raw */ }
        resolve({ status: res.statusCode, headers: res.headers, body: json, raw });
      });
    });
    req.once('error', reject);
    req.end(body);
  });
}

let server;
let port;

test.before(async () => {
  const { createApp } = require('../../src/app');
  server = http.createServer(createApp());
  port = await listen(server);
});

test.after(async () => {
  if (server) {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('Protected Resource Metadata is served at the RFC 9728 path-insertion location', async () => {
  const res = await get(port, '/.well-known/oauth-protected-resource/api/v1/director/mcp');
  assert.equal(res.status, 200);
  assert.match(res.headers['content-type'], /application\/json/);
  assert.deepEqual(res.body, {
    resource: RESOURCE,
    authorization_servers: [ISSUER],
    scopes_supported: ['control.read'],
    bearer_methods_supported: ['header'],
    resource_name: 'KDO Director read-only MCP',
  });
});

test('Protected Resource Metadata is also served at the root fallback', async () => {
  const res = await get(port, '/.well-known/oauth-protected-resource');
  assert.equal(res.status, 200);
  assert.equal(res.body.resource, RESOURCE);
  assert.deepEqual(res.body.authorization_servers, [ISSUER]);
});

test('Authorization Server Metadata advertises PKCE S256, CIMD, grant and auth methods', async () => {
  const res = await get(port, '/.well-known/oauth-authorization-server');
  assert.equal(res.status, 200);
  assert.match(res.headers['content-type'], /application\/json/);

  const body = res.body;
  assert.equal(body.issuer, ISSUER);
  assert.equal(body.authorization_endpoint, `${ISSUER}/api/v1/director/mcp/oauth/authorize`);
  assert.equal(body.token_endpoint, `${RESOURCE}/oauth/token`);
  assert.equal(body.revocation_endpoint, `${RESOURCE}/oauth/revoke`);
  assert.deepEqual(body.response_types_supported, ['code']);
  assert.deepEqual(body.response_modes_supported, ['query']);
  assert.deepEqual(body.grant_types_supported, ['authorization_code', 'refresh_token']);
  assert.deepEqual(body.token_endpoint_auth_methods_supported, ['none', 'private_key_jwt']);
  assert.deepEqual(body.token_endpoint_auth_signing_alg_values_supported, ['ES256', 'RS256']);
  assert.deepEqual(body.revocation_endpoint_auth_methods_supported, ['none', 'private_key_jwt']);
  assert.deepEqual(body.code_challenge_methods_supported, ['S256']);
  assert.deepEqual(body.scopes_supported, ['control.read']);
  assert.equal(body.authorization_response_iss_parameter_supported, true);
  assert.equal(body.client_id_metadata_document_supported, true);

  // No dynamic client registration is advertised: CIMD is the only automatic
  // registration mechanism implemented here, so clients must not discover DCR.
  assert.equal(Object.prototype.hasOwnProperty.call(body, 'registration_endpoint'), false);

  // OIDC scopes are deliberately absent so clients do not request them.
  assert.equal(body.scopes_supported.includes('openid'), false);
});

test('the metadata documents contain no secret material', async () => {
  const prm = await get(port, '/.well-known/oauth-protected-resource/api/v1/director/mcp');
  const as = await get(port, '/.well-known/oauth-authorization-server');
  for (const res of [prm, as]) {
    assert.equal(res.raw.includes('test-internal-service-token'), false);
    assert.equal(res.raw.includes('test-context-signing-secret'), false);
    assert.equal(res.raw.toLowerCase().includes('token_value'), false);
  }
});

test('unauthenticated MCP requests carry the RFC 9728 challenge with the resource metadata URL', async () => {
  const res = await post(port, '/api/v1/director/mcp', JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }));
  assert.equal(res.status, 401);
  const header = res.headers['www-authenticate'];
  assert.ok(header, 'WWW-Authenticate header is missing');
  assert.match(header, /^Bearer /);
  assert.ok(header.includes(`resource_metadata="${PRM_URL}"`), header);
  assert.match(header, /scope="control\.read"/);
});

test('PKCE S256 helpers match RFC 7636 test vector', () => {
  // RFC 7636 Appendix B verifier/challenge pair.
  const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  const challenge = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
  assert.equal(contract.pkceS256(verifier), challenge);
  assert.equal(contract.verifyPkce(verifier, challenge), true);
  assert.equal(contract.verifyPkce(`${verifier}x`, challenge), false);
  assert.equal(contract.verifyPkce('short', challenge), false);
  assert.equal(contract.verifyPkce(verifier, 'plain'), false);
});

test('client identifiers and redirect URIs are validated before use', () => {
  assert.equal(contract.validateClientId('https://client.example.test/client.json').ok, true);
  for (const [value, reason] of [
    ['', 'missing_client_id'],
    ['client.example.test/client.json', 'client_id_not_absolute_url'],
    ['http://client.example.test/client.json', 'https_required'],
    ['https://client.example.test/', 'client_id_path_required'],
    ['https://user:pass@client.example.test/client.json', 'credentials_not_allowed'],
    ['https://client.example.test/client.json#frag', 'client_id_fragment_not_allowed'],
    ['https://client.example.test/client.json?x=1', 'client_id_query_not_allowed'],
    ['https://client.example.test/../client.json', 'client_id_dot_segment'],
  ]) {
    const result = contract.validateClientId(value);
    assert.equal(result.ok, false, `${value} should be rejected`);
    assert.equal(result.reason, reason, `${value} reason`);
  }

  assert.equal(contract.validateRedirectUri('https://client.example.test/callback').ok, true);
  assert.equal(contract.validateRedirectUri('http://client.example.test/callback').ok, false);
  assert.equal(contract.validateRedirectUri('https://client.example.test/callback#frag').ok, false);
});

test('the authorization endpoint is not a general-purpose OAuth client surface', () => {
  // The authorization request never reads actor, workspace, tenant, role or
  // scope overrides from client input: the workspace comes from the session.
  assert.doesNotMatch(routeSource, /query\.workspace_id/);
  assert.doesNotMatch(routeSource, /query\.tenant/);
  assert.doesNotMatch(routeSource, /query\.actor/);
  assert.doesNotMatch(routeSource, /query\.role/);
  assert.doesNotMatch(serviceSource, /params\.workspace_id/);
  assert.doesNotMatch(serviceSource, /params\.tenant/);
  assert.doesNotMatch(serviceSource, /params\.role/);
  assert.doesNotMatch(serviceSource, /params\.actor/);

  // Consent is server-rendered and CSRF-protected; the exact workspace is shown.
  assert.match(routeSource, /csrf/);
  assert.match(routeSource, /form-action 'self'/);
  assert.match(routeSource, /record\.workspace_id/);
  assert.match(routeSource, /record\.redirect_uri/);
  assert.match(serviceSource, /timingSafeEqualStrings/);
  assert.match(serviceSource, /redirect_uri_not_registered|assertRedirectUriRegistered/);
});

test('the OAuth surface is mounted before the Director MCP bridge and the BFF', () => {
  const oauthMount = indexSource.indexOf("'/api/v1/director/mcp/oauth'");
  const bridgeMount = indexSource.indexOf("router.use('/api/v1/director/mcp', kdoDirectorMcp)");
  const bffMount = indexSource.indexOf("router.use('/api/v1', bff)");
  assert.ok(oauthMount >= 0, 'OAuth router is not mounted');
  assert.ok(bridgeMount > oauthMount, 'OAuth router must be mounted before the JSON-RPC namespace');
  assert.ok(bffMount > bridgeMount, 'bridge must stay before the generic BFF');

  assert.ok(indexSource.includes("'/.well-known/oauth-protected-resource/api/v1/director/mcp'"));
  assert.ok(indexSource.includes("'/.well-known/oauth-authorization-server'"));
});

test('the configuration exposes only variable names and defaults OAuth off', () => {
  for (const key of [
    'KDO_DIRECTOR_MCP_OAUTH_ENABLED',
    'KDO_DIRECTOR_MCP_OAUTH_ISSUER',
    'KDO_DIRECTOR_MCP_OAUTH_RESOURCE',
    'KDO_DIRECTOR_MCP_OAUTH_ACCESS_TOKEN_TTL_SECONDS',
    'KDO_DIRECTOR_MCP_OAUTH_REFRESH_TOKEN_TTL_SECONDS',
    'KDO_DIRECTOR_MCP_OAUTH_CODE_TTL_SECONDS',
    'KDO_DIRECTOR_MCP_OAUTH_CONSENT_TTL_SECONDS',
    'KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_TTL_SECONDS',
    'KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_ALLOWED_HOSTS',
    'KDO_DIRECTOR_MCP_OAUTH_RATE_LIMIT_MAX',
    'KDO_DIRECTOR_MCP_OAUTH_RATE_LIMIT_WINDOW_MS',
  ]) {
    assert.ok(configSource.includes(key), `config is missing ${key}`);
    assert.ok(envExample.includes(key), `.env.example is missing ${key}`);
  }
  assert.equal(config.directorOAuth.enabled, true);
  assert.equal(config.directorOAuth.ready, true);
  assert.equal(config.directorOAuth.resource, RESOURCE);
  assert.deepEqual([...config.directorOAuth.allowedClientMetadataHosts], ['client.example.test']);
  assert.equal(config.directorMcp.enabled, false, 'OAuth must not activate the Director MCP bridge');

  // A clean process defaults both flags off.
  const childEnv = { ...process.env };
  for (const key of Object.keys(childEnv)) {
    if (key.startsWith('KDO_DIRECTOR_MCP_OAUTH_')) delete childEnv[key];
  }
  const output = execFileSync(process.execPath, ['-e', `
    process.env.NODE_ENV = 'test';
    const c = require('./src/config');
    process.stdout.write(JSON.stringify({
      enabled: c.directorOAuth.enabled,
      ready: c.directorOAuth.ready,
      issuer: c.directorOAuth.issuer,
      resource: c.directorOAuth.resource,
      bridge: c.directorMcp.enabled,
    }));
  `], { cwd: path.join(__dirname, '../..'), env: childEnv, encoding: 'utf8' });
  assert.deepEqual(JSON.parse(output), { enabled: false, ready: false, issuer: null, resource: null, bridge: false });
});

test('misconfigured OAuth reports a sanitized configuration error and no issuer', () => {
  const childEnv = { ...process.env, KDO_DIRECTOR_MCP_OAUTH_ENABLED: 'true' };
  delete childEnv.KDO_DIRECTOR_MCP_OAUTH_ISSUER;
  delete childEnv.KDO_DIRECTOR_MCP_OAUTH_RESOURCE;
  const output = execFileSync(process.execPath, ['-e', `
    process.env.NODE_ENV = 'test';
    const c = require('./src/config');
    process.stdout.write(JSON.stringify({
      enabled: c.directorOAuth.enabled,
      ready: c.directorOAuth.ready,
      configError: c.directorOAuth.configError,
    }));
  `], { cwd: path.join(__dirname, '../..'), env: childEnv, encoding: 'utf8' });
  const parsed = JSON.parse(output);
  assert.equal(parsed.enabled, true);
  assert.equal(parsed.ready, false);
  assert.match(parsed.configError, /KDO_DIRECTOR_MCP_OAUTH_ISSUER/);
  assert.doesNotMatch(parsed.configError, /test-internal-service-token/);
});

test('the service builds metadata from configuration only', () => {
  assert.deepEqual(oauth.protectedResourceMetadata(), contract.buildProtectedResourceMetadata({
    resource: RESOURCE,
    issuer: ISSUER,
  }));
  const as = oauth.authorizationServerMetadata();
  assert.equal(as.issuer, ISSUER);
  assert.equal(as.client_id_metadata_document_supported, true);
});

test('disabling the OAuth flag invalidates every OAuth credential immediately', () => {
  const childEnv = { ...process.env };
  for (const key of Object.keys(childEnv)) {
    if (key.startsWith('KDO_DIRECTOR_MCP_OAUTH_')) delete childEnv[key];
  }
  const output = execFileSync(process.execPath, ['-e', `
    process.env.NODE_ENV = 'test';
    const oauth = require('./src/services/directorOAuth');
    oauth.verifyAccessToken('kdo_at_disabled_flag_token').then(
      () => process.stdout.write('accepted'),
      (err) => process.stdout.write(String(err.description || err.code)),
    );
  `], { cwd: path.join(__dirname, '../..'), env: childEnv, encoding: 'utf8' });
  assert.equal(output, 'oauth_disabled');
});

test('OAuth sources never log credentials, assertion material or request URLs from Host', () => {
  const sources = [
    routeSource,
    serviceSource,
    read('src/services/oauthStore.js'),
    read('src/services/oauthClientMetadata.js'),
    read('src/services/oauthClientAssertion.js'),
    read('src/services/oauthRateLimit.js'),
    read('src/contracts/directorOAuth.js'),
    read('src/routes/kdoDirectorMcp.js'),
  ];
  for (const source of sources) {
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*Authorization/i);
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*access_token/i);
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*refresh_token/i);
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*\bassertion\b\s*[:,}]/i);
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*\bcsrf\b\s*[:,}]/i);
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*\bverifier\b\s*[:,}]/i);
    assert.doesNotMatch(source, /logger\.(debug|info|warn|error)\([^;]*JSON\.stringify\(req\.body\)/i);
    assert.doesNotMatch(source, /console\.(log|error|warn)\(/);
    // No response URL, redirect or metadata value may be built from the Host header.
    assert.doesNotMatch(source, /req\.(get\(['"]host|hostname|headers\.host)/i);
    assert.doesNotMatch(source, /headers\[['"]host['"]\]/i);
  }
});
