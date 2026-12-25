'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-gateway-secret-which-is-long-enough';
process.env.KDO_DIRECTOR_MCP_OAUTH_ENABLED = 'true';
process.env.KDO_DIRECTOR_MCP_OAUTH_ISSUER = 'https://gateway.example.test';
process.env.KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_ALLOWED_HOSTS = 'client.example.test';

const metadata = require('../../src/services/oauthClientMetadata');
const assertions = require('../../src/services/oauthClientAssertion');
const store = require('../../src/services/oauthStore');

const CLIENT_ID = 'https://client.example.test/client.json';
const REDIRECT_URI = 'https://client.example.test/callback';
const JWKS_URI = 'https://client.example.test/jwks.json';
const TOKEN_ENDPOINT = 'https://gateway.example.test/api/v1/director/mcp/oauth/token';

let backend;
let resolveCalls;

test.beforeEach(() => {
  backend = new store.MemoryBackend();
  store.__setBackendForTests(backend);
  resolveCalls = 0;
  metadata.__setDepsForTests({
    resolveHost: async () => {
      resolveCalls += 1;
      return [{ address: '93.184.216.34', family: 4 }];
    },
    transportRequest: async () => ({ statusCode: 404, contentType: 'text/plain', body: '' }),
  });
});

test.after(() => {
  metadata.__resetDepsForTests();
  store.__resetBackendForTests();
});

function clientDocument(overrides = {}) {
  return {
    client_id: CLIENT_ID,
    client_name: 'Example MCP Client',
    redirect_uris: [REDIRECT_URI],
    token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
    token_endpoint_auth_method: 'none',
    jwks_uri: JWKS_URI,
    ...overrides,
  };
}

test('reserved and private addresses are never treated as fetchable', () => {
  for (const address of [
    '0.0.0.0', '10.0.0.1', '100.64.0.1', '127.0.0.1', '169.254.169.254',
    '172.16.5.4', '172.31.255.255', '192.0.2.1', '192.168.1.1', '198.18.0.1',
    '203.0.113.9', '224.0.0.1', '240.0.0.1',
    '::', '::1', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'ff02::1', '::ffff:10.0.0.1',
    'not-an-ip',
  ]) {
    assert.equal(metadata.isPrivateOrReservedAddress(address), true, address);
  }
  for (const address of ['8.8.8.8', '1.1.1.1', '93.184.216.34', '2606:4700:4700::1111']) {
    assert.equal(metadata.isPrivateOrReservedAddress(address), false, address);
  }
});

test('CIMD document validation enforces the specification rules', () => {
  const normalized = metadata.normalizeClientDocument(clientDocument(), CLIENT_ID);
  assert.equal(normalized.client_id, CLIENT_ID);
  assert.equal(normalized.client_host, 'client.example.test');
  assert.deepEqual(normalized.auth_methods, ['none', 'private_key_jwt']);
  assert.equal(normalized.legacy_auth_method, 'none');
  assert.equal(normalized.jwks_uri, JWKS_URI);
  assert.deepEqual(normalized.redirect_uris, [REDIRECT_URI]);

  const noneOnly = metadata.normalizeClientDocument({
    client_id: CLIENT_ID,
    redirect_uris: [REDIRECT_URI],
    token_endpoint_auth_method: 'none',
  }, CLIENT_ID);
  assert.deepEqual(noneOnly.auth_methods, ['none']);
  assert.equal(noneOnly.jwks_uri, null);

  const cases = [
    [{ ...clientDocument(), client_id: 'https://client.example.test/other.json' }, 'client_document_client_id_mismatch'],
    [{ ...clientDocument(), redirect_uris: [] }, 'client_document_redirect_uris_required'],
    [{ ...clientDocument(), redirect_uris: 'https://client.example.test/cb' }, 'client_document_redirect_uris_required'],
    [{ ...clientDocument(), redirect_uris: ['http://client.example.test/cb'] }, 'client_document_redirect_uri_invalid'],
    [{ ...clientDocument(), redirect_uris: ['https://client.example.test/cb#frag'] }, 'client_document_redirect_uri_invalid'],
    [{ ...clientDocument(), client_secret: 'nope' }, 'client_document_shared_secret_not_allowed'],
    [{ ...clientDocument(), token_endpoint_auth_methods_supported: ['client_secret_basic'] }, 'client_document_auth_method_not_allowed'],
    [{ client_id: CLIENT_ID, redirect_uris: [REDIRECT_URI] }, 'client_document_auth_method_required'],
    [{
      client_id: CLIENT_ID,
      redirect_uris: [REDIRECT_URI],
      token_endpoint_auth_method: 'private_key_jwt',
    }, 'client_document_jwks_uri_required'],
    [{
      client_id: CLIENT_ID,
      redirect_uris: [REDIRECT_URI],
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: 'http://client.example.test/jwks.json',
    }, 'client_document_jwks_uri_invalid'],
    [{
      client_id: CLIENT_ID,
      redirect_uris: Array.from({ length: 21 }, (_, i) => `https://client.example.test/cb${i}`),
      token_endpoint_auth_method: 'none',
    }, 'client_document_redirect_uris_too_many'],
  ];
  for (const [document, code] of cases) {
    assert.throws(() => metadata.normalizeClientDocument(document, CLIENT_ID), (err) => {
      assert.ok(err instanceof metadata.ClientMetadataError);
      assert.equal(err.code, code);
      return true;
    }, code);
  }
});

test('desktop loopback redirects stay registrable in production while every other URL keeps HTTPS', () => {
  const config = require('../../src/config');
  const original = config.nodeEnv;
  config.nodeEnv = 'production';
  try {
    const loopback = metadata.normalizeClientDocument(
      clientDocument({ redirect_uris: ['http://127.0.0.1/callback/abc123', 'http://[::1]/callback/abc123'] }),
      CLIENT_ID
    );
    assert.deepEqual(loopback.redirect_uris, ['http://127.0.0.1/callback/abc123', 'http://[::1]/callback/abc123']);

    for (const redirectUris of [
      ['http://client.example.test/cb'],
      ['http://localhost.evil.test/cb'],
      ['http://0.0.0.0/cb'],
      ['http://127.0.0.1/callback#frag'],
      ['http://127.0.0.1/callback?x=1'],
      ['http://user:pass@127.0.0.1/callback'],
    ]) {
      assert.throws(
        () => metadata.normalizeClientDocument(clientDocument({ redirect_uris: redirectUris }), CLIENT_ID),
        (err) => err instanceof metadata.ClientMetadataError && err.code === 'client_document_redirect_uri_invalid',
        redirectUris[0]
      );
    }

    // The client identifier and the JWKS URI are fetched by this gateway, so
    // they keep the production HTTPS requirement.
    assert.throws(
      () => metadata.normalizeClientDocument(
        clientDocument({ redirect_uris: ['https://client.example.test/cb'], jwks_uri: 'http://127.0.0.1/jwks.json' }),
        CLIENT_ID
      ),
      (err) => err instanceof metadata.ClientMetadataError && err.code === 'client_document_jwks_uri_invalid'
    );
  } finally {
    config.nodeEnv = original;
  }
});

test('a client host outside the operator allowlist is refused before any DNS lookup', async () => {
  await assert.rejects(
    () => metadata.fetchClientDocument('https://evil.example.test/client.json'),
    (err) => err instanceof metadata.ClientMetadataError && err.code === 'client_document_host_not_allowed'
  );
  assert.equal(resolveCalls, 0);
});

test('private DNS answers abort the fetch and a mixed answer is not tolerated', async () => {
  metadata.__setDepsForTests({ resolveHost: async () => [{ address: '10.1.2.3', family: 4 }] });
  await assert.rejects(
    () => metadata.fetchClientDocument(CLIENT_ID),
    (err) => err instanceof metadata.ClientMetadataError && err.code === 'client_document_address_private'
  );

  metadata.__setDepsForTests({
    resolveHost: async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '127.0.0.1', family: 4 },
    ],
  });
  await assert.rejects(
    () => metadata.fetchClientDocument(CLIENT_ID),
    (err) => err instanceof metadata.ClientMetadataError && err.code === 'client_document_address_private'
  );
});

test('DNS is resolved once and the connection is pinned to the validated address', async () => {
  let observed = null;
  let resolution = 0;
  metadata.__setDepsForTests({
    resolveHost: async () => {
      resolution += 1;
      return resolution === 1
        ? [{ address: '93.184.216.34', family: 4 }]
        : [{ address: '10.0.0.5', family: 4 }];
    },
    transportRequest: async (options) => {
      observed = options;
      return { statusCode: 200, contentType: 'application/json', body: JSON.stringify(clientDocument()) };
    },
  });

  const client = await metadata.fetchClientDocument(CLIENT_ID);
  assert.equal(client.client_id, CLIENT_ID);
  assert.equal(resolution, 1, 'DNS must be resolved exactly once');
  assert.equal(observed.address, '93.184.216.34', 'transport must use the validated address');
  assert.equal(observed.url.hostname, 'client.example.test');
});

test('client metadata fetch rejects redirects, wrong content types, bad JSON and oversized bodies', async () => {
  const cases = [
    [async () => ({ statusCode: 302, contentType: 'application/json', body: '{}' }), 'client_document_http_error'],
    [async () => ({ statusCode: 200, contentType: 'text/html', body: '{}' }), 'client_document_not_json'],
    [async () => ({ statusCode: 200, contentType: 'application/json', body: '{' }), 'client_document_invalid_json'],
    [async () => ({
      statusCode: 200,
      contentType: 'application/json',
      body: `{"client_id":"${CLIENT_ID}","padding":"${'x'.repeat(metadata.MAX_CLIENT_DOCUMENT_BYTES)}"}`,
    }), 'client_document_response_too_large'],
  ];
  for (const [transportRequest, code] of cases) {
    backend.records.clear();
    metadata.__setDepsForTests({ transportRequest });
    await assert.rejects(() => metadata.fetchClientDocument(CLIENT_ID), (err) => {
      assert.ok(err instanceof metadata.ClientMetadataError);
      assert.equal(err.code, code);
      return true;
    }, code);
  }
});

test('successful client documents are cached and failures are never cached', async () => {
  let calls = 0;
  metadata.__setDepsForTests({
    transportRequest: async () => {
      calls += 1;
      if (calls === 1) throw new Error('socket hang up');
      return { statusCode: 200, contentType: 'application/json', body: JSON.stringify(clientDocument()) };
    },
  });

  await assert.rejects(() => metadata.fetchClientDocument(CLIENT_ID), /Client metadata is not acceptable/);
  const first = await metadata.fetchClientDocument(CLIENT_ID);
  assert.equal(first.client_id, CLIENT_ID);
  const second = await metadata.fetchClientDocument(CLIENT_ID);
  assert.equal(second.client_id, CLIENT_ID);
  assert.equal(calls, 2, 'a failed fetch must not be cached, a success must be');
});

test('JWKS documents are bounded and validated', async () => {
  const key = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = { ...key.publicKey.export({ format: 'jwk' }), kid: 'kid-1', alg: 'ES256', use: 'sig' };

  metadata.__setDepsForTests({
    transportRequest: async () => ({ statusCode: 200, contentType: 'application/json', body: JSON.stringify({ keys: [jwk] }) }),
  });
  const jwks = await metadata.fetchJwks(JWKS_URI);
  assert.equal(jwks.keys[0].kid, 'kid-1');

  backend.records.clear();
  metadata.__setDepsForTests({
    transportRequest: async () => ({ statusCode: 200, contentType: 'application/json', body: JSON.stringify({ nope: true }) }),
  });
  await assert.rejects(() => metadata.fetchJwks(JWKS_URI), /Client metadata is not acceptable/);
});

function b64url(value) {
  return Buffer.from(value).toString('base64url');
}

function signAssertion({ privateKey, header, payload }) {
  const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}`;
  const signature = crypto.sign('sha256', Buffer.from(input, 'utf8'), {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return `${input}.${b64url(signature)}`;
}

function assertionFixture({ alg = 'ES256', payloadOverrides = {}, headerOverrides = {} } = {}) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'kid-1', alg: 'ES256', use: 'sig' };
  metadata.__setDepsForTests({
    transportRequest: async () => ({ statusCode: 200, contentType: 'application/json', body: JSON.stringify({ keys: [jwk] }) }),
  });
  const now = Math.floor(Date.now() / 1000);
  const header = { alg, typ: 'JWT', kid: 'kid-1', ...headerOverrides };
  const payload = {
    iss: CLIENT_ID,
    sub: CLIENT_ID,
    aud: TOKEN_ENDPOINT,
    iat: now,
    exp: now + 120,
    jti: crypto.randomUUID(),
    ...payloadOverrides,
  };
  const client = { client_id: CLIENT_ID, auth_methods: ['private_key_jwt'], jwks_uri: JWKS_URI };
  return { assertion: signAssertion({ privateKey, header, payload }), client };
}

test('a valid private_key_jwt assertion is accepted against the published JWKS', async () => {
  const { assertion, client } = assertionFixture();
  const verified = await assertions.verifyClientAssertion({
    assertion,
    client,
    tokenEndpointUrl: TOKEN_ENDPOINT,
  });
  assert.deepEqual(verified, { alg: 'ES256', kid: 'kid-1' });
});

test('a replayed private_key_jwt assertion is refused', async () => {
  const { assertion, client } = assertionFixture();
  await assertions.verifyClientAssertion({ assertion, client, tokenEndpointUrl: TOKEN_ENDPOINT });
  await assert.rejects(
    () => assertions.verifyClientAssertion({ assertion, client, tokenEndpointUrl: TOKEN_ENDPOINT }),
    (err) => err instanceof assertions.ClientAssertionError && err.reason === 'client_assertion_replayed'
  );
});

test('invalid client assertions are refused with specific reasons', async () => {
  const cases = [
    [{ payloadOverrides: { aud: 'https://other.example.test/token' } }, 'client_assertion_audience_mismatch'],
    [{ payloadOverrides: { exp: Math.floor(Date.now() / 1000) - 5 } }, 'client_assertion_expired'],
    [{ payloadOverrides: { iat: Math.floor(Date.now() / 1000) + 600 } }, 'client_assertion_issued_in_future'],
    [{ payloadOverrides: { iss: 'https://evil.example.test/client.json' } }, 'client_assertion_subject_mismatch'],
    [{ payloadOverrides: { jti: undefined } }, 'client_assertion_jti_required'],
    [{ headerOverrides: { alg: 'none' } }, 'client_assertion_alg_not_allowed'],
    [{ headerOverrides: { kid: 'unknown-kid' } }, 'client_assertion_unknown_kid'],
    [{ headerOverrides: { kid: undefined } }, 'client_assertion_kid_required'],
  ];
  for (const [options, reason] of cases) {
    backend.records.clear();
    const { assertion, client } = assertionFixture(options);
    await assert.rejects(
      () => assertions.verifyClientAssertion({ assertion, client, tokenEndpointUrl: TOKEN_ENDPOINT }),
      (err) => err instanceof assertions.ClientAssertionError && err.reason === reason,
      reason
    );
  }

  // A client that did not register private_key_jwt cannot use it.
  const { assertion } = assertionFixture();
  await assert.rejects(
    () => assertions.verifyClientAssertion({
      assertion,
      client: { client_id: CLIENT_ID, auth_methods: ['none'], jwks_uri: null },
      tokenEndpointUrl: TOKEN_ENDPOINT,
    }),
    (err) => err instanceof assertions.ClientAssertionError && err.reason === 'client_assertion_method_not_registered'
  );
});

test('a tampered assertion signature is refused', async () => {
  const { assertion, client } = assertionFixture();
  const parts = assertion.split('.');
  const tampered = `${parts[0]}.${parts[1]}.${b64url(Buffer.from('not-the-signature'))}`;
  await assert.rejects(
    () => assertions.verifyClientAssertion({ assertion: tampered, client, tokenEndpointUrl: TOKEN_ENDPOINT }),
    (err) => err instanceof assertions.ClientAssertionError && err.reason === 'client_assertion_signature_invalid'
  );
});
