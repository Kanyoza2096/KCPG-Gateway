'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const contract = require('../../src/contracts/directorOAuth');

// RFC 8252 §7.3 loopback redirection. A native client registers the redirect
// without a port and selects an ephemeral port per authorization request. Only
// the port may differ; everything else is still exact matching.
const V4_REGISTERED = 'http://127.0.0.1/callback/abc123';
const V4_ACTUAL = 'http://127.0.0.1:53421/callback/abc123';
const LOCALHOST_REGISTERED = 'http://localhost/callback/abc123';
const LOCALHOST_ACTUAL = 'http://localhost:53421/callback/abc123';
const V6_REGISTERED = 'http://[::1]/callback/abc123';
const V6_ACTUAL = 'http://[::1]:53421/callback/abc123';

test('the supported loopback hosts are the three canonical spellings', () => {
  assert.deepEqual([...contract.LOOPBACK_HOSTS], ['127.0.0.1', '[::1]', 'localhost']);
  for (const host of contract.LOOPBACK_HOSTS) {
    assert.equal(contract.isLoopbackHost(host), true, host);
  }
  for (const host of [
    '0.0.0.0', '127.1', '127.0.0.2', '[::2]', '::1', '[0:0:0:0:0:0:0:1]',
    'localhost.evil.test', '127.0.0.1.evil.test', 'localhost.', 'LOCALHOST.EVIL.TEST', '',
  ]) {
    assert.equal(contract.isLoopbackHost(host), false, host);
  }
});

test('a dynamically selected loopback port is accepted for every supported host', () => {
  assert.equal(contract.redirectUriMatches(V4_REGISTERED, V4_ACTUAL), true);
  assert.equal(contract.redirectUriMatches(LOCALHOST_REGISTERED, LOCALHOST_ACTUAL), true);
  assert.equal(contract.redirectUriMatches(V6_REGISTERED, V6_ACTUAL), true);

  // Port boundaries and repeated selection of different ports.
  assert.equal(contract.redirectUriMatches(V4_REGISTERED, 'http://127.0.0.1:1/callback/abc123'), true);
  assert.equal(contract.redirectUriMatches(V4_REGISTERED, 'http://127.0.0.1:65535/callback/abc123'), true);
  for (const port of [1024, 3000, 41827, 53421]) {
    assert.equal(contract.redirectUriMatches(V4_REGISTERED, `http://127.0.0.1:${port}/callback/abc123`), true, String(port));
  }

  // The registered loopback redirect may also be https.
  assert.equal(
    contract.redirectUriMatches('https://127.0.0.1/callback/abc123', 'https://127.0.0.1:8443/callback/abc123'),
    true
  );

  // Host comparison is case-insensitive, as host names are.
  assert.equal(contract.redirectUriMatches(V4_REGISTERED, 'http://127.0.0.1:53421/callback/abc123'), true);
  assert.equal(contract.redirectUriMatches(LOCALHOST_REGISTERED, 'http://LOCALHOST:53421/callback/abc123'), true);

  // RFC 3986 allows leading zeros in the port digits; the value is the same.
  assert.equal(contract.loopbackRedirectMatches(V4_REGISTERED, 'http://127.0.0.1:03000/callback/abc123'), true);

  // An empty query is not a query.
  assert.equal(contract.redirectUriMatches(V4_REGISTERED, 'http://127.0.0.1:53421/callback/abc123?'), true);
});

test('exact string equality still matches every registered redirect', () => {
  assert.equal(contract.redirectUriMatches('https://client.example.test/callback', 'https://client.example.test/callback'), true);
  assert.equal(contract.redirectUriMatches(V4_REGISTERED, V4_REGISTERED), true);
  assert.equal(contract.redirectUriMatches('https://client.example.test/cb?x=1', 'https://client.example.test/cb?x=1'), true);
});

test('the loopback exception never widens a non-loopback redirect', () => {
  const registered = 'https://client.example.test/callback';
  for (const requested of [
    'https://client.example.test:8443/callback',
    'https://client.example.test:443/callback',
    'http://client.example.test:8080/callback',
    'https://client.example.test/callback/',
    'https://client.example.test/Callback',
    'https://client.example.test/callback?x=1',
    'https://other.example.test/callback',
    'https://client.example.test.evil.test/callback',
    'https://sub.client.example.test/callback',
  ]) {
    assert.equal(contract.redirectUriMatches(registered, requested), false, requested);
  }

  // A non-loopback URI that carries a port is not eligible for the exception
  // even when the request repeats the same host and path.
  assert.equal(
    contract.redirectUriMatches('https://client.example.test/callback', 'https://client.example.test:3000/callback'),
    false
  );
  // Arbitrary ports are never accepted for a non-loopback host, whatever the
  // registered value looks like.
  assert.equal(
    contract.redirectUriMatches('https://client.example.test:3000/callback', 'https://client.example.test:3001/callback'),
    false
  );
});

test('the exception requires a registered loopback URI without a port', () => {
  // A registered URI that already pins a port keeps exact matching only.
  for (const registered of [
    'http://127.0.0.1:53421/callback/abc123',
    'http://127.0.0.1:80/callback/abc123',
    'https://127.0.0.1:443/callback/abc123',
  ]) {
    assert.equal(contract.loopbackRedirectMatches(registered, 'http://127.0.0.1:53422/callback/abc123'), false, registered);
    assert.equal(contract.loopbackRedirectMatches(registered, registered), false, registered);
    assert.equal(contract.redirectUriMatches(registered, registered), true, registered);
  }

  // Non-loopback registered URIs are never eligible, port or no port.
  assert.equal(
    contract.loopbackRedirectMatches('https://client.example.test/callback', 'https://client.example.test:53421/callback'),
    false
  );
});

test('the requested redirect must select a valid explicit nonzero port', () => {
  for (const requested of [
    V4_REGISTERED, // no port at all: exact match only
    'http://127.0.0.1:0/callback/abc123',
    'http://127.0.0.1:80/callback/abc123', // scheme default, normalised away
    'http://127.0.0.1:080/callback/abc123',
    'http://127.0.0.1:65536/callback/abc123',
    'http://127.0.0.1:99999/callback/abc123',
    'http://127.0.0.1:/callback/abc123',
    'http://127.0.0.1:+53421/callback/abc123',
    'http://127.0.0.1:5.3421/callback/abc123',
    'http://127.0.0.1:port/callback/abc123',
  ]) {
    assert.equal(contract.loopbackRedirectMatches(V4_REGISTERED, requested), false, requested);
  }
});

test('the requested redirect must keep the registered scheme, host, path and query', () => {
  const rejected = [
    ['https://127.0.0.1:53421/callback/abc123', 'scheme mismatch'],
    ['http://localhost:53421/callback/abc123', 'different loopback host'],
    ['http://[::1]:53421/callback/abc123', 'different loopback host (IPv6)'],
    ['http://127.0.0.1:53421/callback/other', 'different callback id'],
    ['http://127.0.0.1:53421/callback', 'path prefix only'],
    ['http://127.0.0.1:53421/callback/abc123/', 'trailing slash'],
    ['http://127.0.0.1:53421/callback/ABC123', 'path case'],
    ['http://127.0.0.1:53421/callback/abc123?x=1', 'query added'],
    ['http://127.0.0.1:53421/callback/abc123#frag', 'fragment'],
    ['http://user:pass@127.0.0.1:53421/callback/abc123', 'credentials'],
    ['http://user@127.0.0.1:53421/callback/abc123', 'username only'],
    ['http://127.0.0.1:53421/callback/abc123/../other', 'dot segment'],
    ['http://127.0.0.1:53421/callback/%2e%2e/other', 'encoded dot segment'],
    ['//127.0.0.1:53421/callback/abc123', 'scheme relative'],
    ['/callback/abc123', 'path only'],
    ['', 'empty'],
    ['not a url', 'malformed'],
    ['ftp://127.0.0.1:53421/callback/abc123', 'non-http scheme'],
    ['javascript://127.0.0.1:53421/callback/abc123', 'script scheme'],
  ];
  for (const [requested, label] of rejected) {
    assert.equal(contract.redirectUriMatches(V4_REGISTERED, requested), false, `${label}: ${requested}`);
  }
});

test('unsafe loopback spellings and lookalike hosts are never accepted', () => {
  for (const requested of [
    'http://0.0.0.0:53421/callback/abc123',
    'http://127.1:53421/callback/abc123',
    'http://127.0.0.1.:53421/callback/abc123',
    'http://127.0.0.1.evil.test:53421/callback/abc123',
    'http://localhost.evil.test:53421/callback/abc123',
    'http://localhost.:53421/callback/abc123',
    'http://[::2]:53421/callback/abc123',
    'http://[0:0:0:0:0:0:0:1]:53421/callback/abc123',
    'http://[::ffff:127.0.0.1]:53421/callback/abc123',
    'http://2130706433:53421/callback/abc123',
    'http://0x7f000001:53421/callback/abc123',
  ]) {
    assert.equal(contract.redirectUriMatches(V4_REGISTERED, requested), false, requested);
  }
});

test('registered redirect lookup returns the matched value or null', () => {
  const redirectUris = ['https://client.example.test/callback', V4_REGISTERED, LOCALHOST_REGISTERED];
  assert.equal(contract.findRegisteredRedirectUri(redirectUris, 'https://client.example.test/callback'),
    'https://client.example.test/callback');
  assert.equal(contract.findRegisteredRedirectUri(redirectUris, V4_ACTUAL), V4_REGISTERED);
  assert.equal(contract.findRegisteredRedirectUri(redirectUris, LOCALHOST_ACTUAL), LOCALHOST_REGISTERED);
  assert.equal(contract.findRegisteredRedirectUri(redirectUris, 'https://attacker.example.test/callback'), null);
  assert.equal(contract.findRegisteredRedirectUri(redirectUris, 'http://127.0.0.1:53421/callback/other'), null);
  assert.equal(contract.findRegisteredRedirectUri([], V4_ACTUAL), null);
  assert.equal(contract.findRegisteredRedirectUri(null, V4_ACTUAL), null);
  assert.equal(contract.findRegisteredRedirectUri([V4_REGISTERED], null), null);
  assert.equal(contract.findRegisteredRedirectUri([V4_REGISTERED], 42), null);
});

test('redirect URI validation accepts loopback HTTP only for loopback hosts', () => {
  for (const value of [
    'http://127.0.0.1/callback/abc123',
    'http://localhost/callback/abc123',
    'http://[::1]/callback/abc123',
    'https://127.0.0.1/callback/abc123',
    'https://client.example.test/callback',
  ]) {
    assert.equal(contract.validateRedirectUri(value, { allowHttpLoopback: true }).ok, true, value);
  }

  for (const [value, reason] of [
    ['http://client.example.test/callback', 'https_required'],
    ['http://localhost.evil.test/callback', 'https_required'],
    ['http://0.0.0.0/callback', 'https_required'],
    ['http://127.0.0.1/callback#frag', 'query_or_fragment_not_allowed'],
    ['http://127.0.0.1/callback?x=1', 'query_or_fragment_not_allowed'],
    ['http://user:pass@127.0.0.1/callback', 'credentials_not_allowed'],
    ['', 'missing_redirect_uri'],
  ]) {
    const result = contract.validateRedirectUri(value, { allowHttpLoopback: true });
    assert.equal(result.ok, false, value);
    assert.equal(result.reason, reason, value);
  }

  // The default stays strict: callers must opt in explicitly.
  assert.equal(contract.validateRedirectUri('http://127.0.0.1/callback/abc123').ok, false);
});

test('loopback redirect detection is used for the consent warning only', () => {
  for (const value of [V4_REGISTERED, V4_ACTUAL, LOCALHOST_ACTUAL, V6_ACTUAL, 'https://127.0.0.1/cb']) {
    assert.equal(contract.isLoopbackRedirectUri(value), true, value);
  }
  for (const value of ['https://client.example.test/callback', 'http://localhost.evil.test/cb', '', null, 'nonsense']) {
    assert.equal(contract.isLoopbackRedirectUri(value), false, String(value));
  }
});
