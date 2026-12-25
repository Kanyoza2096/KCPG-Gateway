'use strict';

const dns = require('node:dns');
const https = require('node:https');
const http = require('node:http');
const net = require('node:net');
const config = require('../config');
const contract = require('../contracts/directorOAuth');
const store = require('./oauthStore');
const logger = require('../utils/logger');

// Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-00)
// discovery. The client_id is an attacker-controllable URL, so the fetch path
// is treated as an SSRF boundary:
//   - HTTPS only in production (loopback HTTP only for local development);
//   - host allowlist when configured;
//   - DNS is resolved once, every answer must be public, and the connection is
//     pinned to the validated address so a second lookup cannot rebind it;
//   - no redirects, no compression, bounded time and bounded response size;
//   - JSON content type required, client_id must match the document URL.
// Errors are never cached (CIMD §4.4).

const MAX_CLIENT_DOCUMENT_BYTES = 5_120;
const MAX_JWKS_BYTES = 65_536;
const FETCH_TIMEOUT_MS = 5_000;
const MAX_REDIRECT_URIS = 20;
const MAX_JWKS_KEYS = 20;
const USER_AGENT = `kcpg/${config.version} director-mcp-oauth`;

class ClientMetadataError extends Error {
  constructor(code) {
    super('Client metadata is not acceptable');
    this.name = 'ClientMetadataError';
    this.code = String(code || 'client_metadata_invalid');
  }
}

const privateIpv4 = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

function ipv4ToInt(address) {
  return address.split('.').reduce((acc, part) => (acc * 256) + Number(part), 0);
}

function isPrivateIpv4(address) {
  const value = ipv4ToInt(address);
  return privateIpv4.some(([base, bits]) => {
    const mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
    return (value & mask) === (ipv4ToInt(base) & mask);
  });
}

function isPrivateIpv6(address) {
  const normalized = String(address).toLowerCase();
  if (normalized === '::' || normalized === '::1') return true;
  if (/^f[cd][0-9a-f]{2}:/.test(normalized)) return true; // fc00::/7 unique local
  if (/^fe[89ab][0-9a-f]:/.test(normalized)) return true; // fe80::/10 link local
  if (/^ff[0-9a-f]{2}:/.test(normalized)) return true; // ff00::/8 multicast
  const mapped = normalized.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPrivateIpv4(mapped[1]);
  return false;
}

/** True for any address a gateway must never connect to on behalf of a client. */
function isPrivateOrReservedAddress(address) {
  const family = net.isIP(String(address));
  if (family === 4) return isPrivateIpv4(String(address));
  if (family === 6) return isPrivateIpv6(String(address));
  return true;
}

async function defaultResolveHost(hostname) {
  const records = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  return records.map((record) => ({ address: record.address, family: record.family }));
}

function isJsonContentType(value) {
  const contentType = String(value || '').split(';')[0].trim().toLowerCase();
  return contentType === 'application/json' || /^application\/[a-z0-9.+-]+\+json$/.test(contentType);
}

function defaultTransportRequest({ url, address, family, maxBytes, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === 'https:';
    const transport = isHttps ? https : http;
    const request = transport.request({
      method: 'GET',
      host: address,
      family,
      port: url.port ? Number(url.port) : (isHttps ? 443 : 80),
      path: `${url.pathname}${url.search}`,
      // TLS SNI and certificate validation stay bound to the URL hostname even
      // though the socket is pinned to the validated address.
      servername: isHttps ? url.hostname : undefined,
      headers: {
        Host: url.host,
        Accept: 'application/json',
        'Accept-Encoding': 'identity',
        'User-Agent': USER_AGENT,
      },
      // Pinning the lookup closes the DNS-rebinding window between our check
      // and the socket connect.
      lookup: (_hostname, _options, callback) => callback(null, address, family),
      timeout: timeoutMs,
      agent: false,
      rejectUnauthorized: true,
    }, (response) => {
      const chunks = [];
      let total = 0;
      response.on('data', (chunk) => {
        total += chunk.length;
        if (total > maxBytes) {
          request.destroy(new Error('response_too_large'));
          return;
        }
        chunks.push(chunk);
      });
      response.on('end', () => {
        resolve({
          statusCode: response.statusCode,
          contentType: response.headers['content-type'],
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
      response.on('error', reject);
    });
    request.on('timeout', () => request.destroy(new Error('timeout')));
    request.on('error', reject);
    request.end();
  });
}

let deps = {
  resolveHost: defaultResolveHost,
  transportRequest: defaultTransportRequest,
};

function __setDepsForTests(next) {
  if (process.env.NODE_ENV !== 'test') throw new Error('Client metadata dependency injection is test-only');
  deps = { ...deps, ...next };
}

function __resetDepsForTests() {
  if (process.env.NODE_ENV !== 'test') throw new Error('Client metadata dependency injection is test-only');
  deps = { resolveHost: defaultResolveHost, transportRequest: defaultTransportRequest };
}

function hostAllowed(hostname) {
  const allowlist = config.directorOAuth.allowedClientMetadataHosts || [];
  if (!allowlist.length) return true;
  return allowlist.includes(String(hostname).toLowerCase());
}

/**
 * Resolve a hostname exactly once and require every answer to be public. A
 * single private answer aborts the fetch instead of letting the transport pick
 * a different record.
 */
async function resolvePublicAddress(hostname) {
  const allowLoopback = config.nodeEnv !== 'production' && contract.LOOPBACK_HOSTS.includes(String(hostname).toLowerCase());
  let records;
  try {
    records = await deps.resolveHost(hostname);
  } catch {
    throw new ClientMetadataError('client_document_dns_failed');
  }
  if (!Array.isArray(records) || !records.length) {
    throw new ClientMetadataError('client_document_dns_failed');
  }
  for (const record of records) {
    const address = String(record?.address || '');
    const family = Number(record?.family) || net.isIP(address);
    if (!family || !net.isIP(address)) throw new ClientMetadataError('client_document_address_invalid');
    if (address === '0.0.0.0' || address === '::') throw new ClientMetadataError('client_document_address_reserved');
    if (isPrivateOrReservedAddress(address) && !allowLoopback) {
      throw new ClientMetadataError('client_document_address_private');
    }
  }
  return { address: String(records[0].address), family: Number(records[0].family) || net.isIP(String(records[0].address)) };
}

async function fetchJson(urlValue, { maxBytes, codePrefix }) {
  const allowHttpLoopback = config.nodeEnv !== 'production';
  const secured = contract.parseSecureUrl(urlValue, { allowHttpLoopback });
  if (!secured.url) throw new ClientMetadataError(`${codePrefix}_url_${secured.reason || 'invalid'}`);

  const parsed = secured.parsed;
  if (!hostAllowed(parsed.hostname)) throw new ClientMetadataError(`${codePrefix}_host_not_allowed`);

  const target = await resolvePublicAddress(parsed.hostname);

  let response;
  try {
    response = await deps.transportRequest({
      url: parsed,
      address: target.address,
      family: target.family,
      maxBytes,
      timeoutMs: FETCH_TIMEOUT_MS,
    });
  } catch (err) {
    const reason = String(err?.message || err?.code || '');
    logger.warn('director_oauth_client_fetch_failed', {
      reason: /too_large/i.test(reason) ? 'response_too_large' : /timeout/i.test(reason) ? 'timeout' : 'transport_error',
    });
    throw new ClientMetadataError(`${codePrefix}_fetch_failed`);
  }

  const status = Number(response?.statusCode);
  if (!Number.isFinite(status) || status < 200 || status >= 300) {
    throw new ClientMetadataError(`${codePrefix}_http_error`);
  }
  if (!isJsonContentType(response?.contentType)) {
    throw new ClientMetadataError(`${codePrefix}_not_json`);
  }
  const body = typeof response?.body === 'string' ? response.body : '';
  if (Buffer.byteLength(body, 'utf8') > maxBytes) {
    throw new ClientMetadataError(`${codePrefix}_response_too_large`);
  }
  let document;
  try {
    document = JSON.parse(body);
  } catch {
    throw new ClientMetadataError(`${codePrefix}_invalid_json`);
  }
  if (!document || typeof document !== 'object' || Array.isArray(document)) {
    throw new ClientMetadataError(`${codePrefix}_invalid_document`);
  }
  return document;
}

/**
 * Validate and normalize a fetched CIMD document for a given client_id.
 * Exported so the rules can be tested without any network access.
 */
function normalizeClientDocument(document, clientId) {
  if (!document || typeof document !== 'object' || Array.isArray(document)) {
    throw new ClientMetadataError('client_document_invalid');
  }
  if (typeof document.client_id !== 'string' || document.client_id !== clientId) {
    throw new ClientMetadataError('client_document_client_id_mismatch');
  }
  if (Object.prototype.hasOwnProperty.call(document, 'client_secret')
    || Object.prototype.hasOwnProperty.call(document, 'client_secret_expires_at')) {
    throw new ClientMetadataError('client_document_shared_secret_not_allowed');
  }

  const allowHttpLoopback = config.nodeEnv !== 'production';
  const rawRedirectUris = document.redirect_uris;
  if (!Array.isArray(rawRedirectUris) || !rawRedirectUris.length) {
    throw new ClientMetadataError('client_document_redirect_uris_required');
  }
  if (rawRedirectUris.length > MAX_REDIRECT_URIS) {
    throw new ClientMetadataError('client_document_redirect_uris_too_many');
  }
  const redirectUris = [];
  for (const candidate of rawRedirectUris) {
    if (typeof candidate !== 'string') throw new ClientMetadataError('client_document_redirect_uri_invalid');
    // Redirect targets are opened by the user agent, never fetched by this
    // gateway, so the RFC 8252 §7.3 loopback exception applies in production
    // too: a desktop client's local listener cannot obtain a certificate. The
    // client_id and jwks_uri keep the stricter environment gate above.
    const checked = contract.validateRedirectUri(candidate, { allowHttpLoopback: true });
    if (!checked.ok) throw new ClientMetadataError('client_document_redirect_uri_invalid');
    redirectUris.push(candidate);
  }

  // ChatGPT publishes both the plural set and the legacy singular preference
  // during the CIMD transition; either is accepted, but shared-secret methods
  // are never allowed.
  let methods = [];
  if (Array.isArray(document.token_endpoint_auth_methods_supported)) {
    methods = document.token_endpoint_auth_methods_supported;
  } else if (Array.isArray(document.token_endpoint_auth_methods)) {
    methods = document.token_endpoint_auth_methods;
  } else if (typeof document.token_endpoint_auth_method === 'string') {
    methods = [document.token_endpoint_auth_method];
  }
  if (!methods.length) throw new ClientMetadataError('client_document_auth_method_required');
  if (!methods.every((method) => contract.CLIENT_AUTH_METHODS.includes(method))) {
    throw new ClientMetadataError('client_document_auth_method_not_allowed');
  }
  const authMethods = [...new Set(methods)];
  const legacyMethod = typeof document.token_endpoint_auth_method === 'string'
    && authMethods.includes(document.token_endpoint_auth_method)
    ? document.token_endpoint_auth_method
    : null;

  let jwksUri = null;
  if (authMethods.includes('private_key_jwt')) {
    if (typeof document.jwks_uri !== 'string') {
      throw new ClientMetadataError('client_document_jwks_uri_required');
    }
    const securedJwks = contract.parseSecureUrl(document.jwks_uri, { allowHttpLoopback });
    if (!securedJwks.url) throw new ClientMetadataError('client_document_jwks_uri_invalid');
    jwksUri = document.jwks_uri;
  }

  const clientName = typeof document.client_name === 'string' && contract.SAFE_CLIENT_NAME.test(document.client_name)
    ? document.client_name
    : null;

  return {
    client_id: clientId,
    client_name: clientName,
    client_host: new URL(clientId).hostname,
    redirect_uris: [...new Set(redirectUris)],
    auth_methods: authMethods,
    legacy_auth_method: legacyMethod,
    jwks_uri: jwksUri,
    fetched_at: Date.now(),
  };
}

async function fetchClientDocument(clientId) {
  const validated = contract.validateClientId(clientId, { allowHttpLoopback: config.nodeEnv !== 'production' });
  if (!validated.ok) throw new ClientMetadataError(`client_id_${validated.reason}`);

  const cacheKey = contract.tokenHash(clientId);
  const cached = await store.getCachedClientDocument(cacheKey);
  if (cached) return cached;

  const document = await fetchJson(clientId, {
    maxBytes: MAX_CLIENT_DOCUMENT_BYTES,
    codePrefix: 'client_document',
  });
  const normalized = normalizeClientDocument(document, clientId);
  await store.cacheClientDocument(cacheKey, normalized, config.directorOAuth.clientMetadataTtlSeconds);
  return normalized;
}

async function fetchJwks(jwksUri) {
  const cacheKey = contract.tokenHash(jwksUri);
  const cached = await store.getCachedJwks(cacheKey);
  if (cached) return cached;

  const document = await fetchJson(jwksUri, { maxBytes: MAX_JWKS_BYTES, codePrefix: 'client_jwks' });
  if (!Array.isArray(document.keys) || !document.keys.length || document.keys.length > MAX_JWKS_KEYS) {
    throw new ClientMetadataError('client_jwks_invalid');
  }
  for (const key of document.keys) {
    if (!key || typeof key !== 'object' || Array.isArray(key)) throw new ClientMetadataError('client_jwks_invalid');
    if (typeof key.kty !== 'string') throw new ClientMetadataError('client_jwks_invalid');
  }
  const jwks = { keys: document.keys };
  await store.cacheJwks(cacheKey, jwks, config.directorOAuth.clientMetadataTtlSeconds);
  return jwks;
}

module.exports = {
  ClientMetadataError,
  MAX_CLIENT_DOCUMENT_BYTES,
  MAX_JWKS_BYTES,
  isPrivateOrReservedAddress,
  isJsonContentType,
  normalizeClientDocument,
  resolvePublicAddress,
  fetchClientDocument,
  fetchJwks,
  __setDepsForTests,
  __resetDepsForTests,
};
