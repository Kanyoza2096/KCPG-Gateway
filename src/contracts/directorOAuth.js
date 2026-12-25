'use strict';

const crypto = require('crypto');

// Dedicated OAuth 2.1 authorization surface for the read-only Director MCP
// resource. This module is pure: no configuration or network access.

const MCP_RESOURCE_PATH = '/api/v1/director/mcp';
const OAUTH_BASE_PATH = `${MCP_RESOURCE_PATH}/oauth`;

const PROTECTED_RESOURCE_METADATA_PATH = `/.well-known/oauth-protected-resource${MCP_RESOURCE_PATH}`;
const AUTHORIZATION_SERVER_METADATA_PATH = '/.well-known/oauth-authorization-server';

const AUTHORIZATION_ENDPOINT_PATH = `${OAUTH_BASE_PATH}/authorize`;
const DECISION_ENDPOINT_PATH = `${OAUTH_BASE_PATH}/authorize/decision`;
const TOKEN_ENDPOINT_PATH = `${OAUTH_BASE_PATH}/token`;
const REVOCATION_ENDPOINT_PATH = `${OAUTH_BASE_PATH}/revoke`;

// The only scope this authorization server can ever grant. It is the same
// gateway-local authority the KCPG session path already requires.
const OAUTH_SCOPE = 'control.read';
const SUPPORTED_SCOPES = Object.freeze([OAUTH_SCOPE]);

// The OAuth surface is read-only by construction. This mirrors the bridge role
// constant and is asserted by the contract tests.
const OAUTH_ROLE = 'viewer';

const ACCESS_TOKEN_PREFIX = 'kdo_at_';
const REFRESH_TOKEN_PREFIX = 'kdo_rt_';
const AUTHORIZATION_CODE_PREFIX = 'kdo_ac_';

const CLIENT_AUTH_METHODS = Object.freeze(['none', 'private_key_jwt']);

// RFC 7636 §4.2: 43-128 characters from the unreserved set.
const PKCE_VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
// base64url(sha256(verifier)) is always 43 characters.
const PKCE_CHALLENGE = /^[A-Za-z0-9_-]{43}$/;

const SAFE_STATE = /^[\x20-\x7E]{1,512}$/;
const SAFE_CLIENT_NAME = /^[\x20-\x7E]{1,200}$/;
const SAFE_HOST = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;

const LOOPBACK_HOSTS = Object.freeze(['127.0.0.1', '[::1]', 'localhost']);

const OAUTH_ERRORS = Object.freeze({
  invalid_request: 'invalid_request',
  invalid_client: 'invalid_client',
  invalid_grant: 'invalid_grant',
  unauthorized_client: 'unauthorized_client',
  unsupported_grant_type: 'unsupported_grant_type',
  invalid_scope: 'invalid_scope',
  invalid_target: 'invalid_target',
  unsupported_response_type: 'unsupported_response_type',
  access_denied: 'access_denied',
  invalid_token: 'invalid_token',
  insufficient_scope: 'insufficient_scope',
  server_error: 'server_error',
  temporarily_unavailable: 'temporarily_unavailable',
});

function tokenHash(token) {
  return crypto.createHash('sha256').update(String(token), 'utf8').digest('hex');
}

function randomToken(prefix) {
  return `${prefix}${crypto.randomBytes(32).toString('base64url')}`;
}

function hasTokenPrefix(value, prefix) {
  return typeof value === 'string' && value.length > prefix.length && value.startsWith(prefix);
}

function pkceS256(verifier) {
  return crypto.createHash('sha256').update(String(verifier), 'utf8').digest('base64url');
}

function timingSafeEqualStrings(a, b) {
  const left = Buffer.from(String(a), 'utf8');
  const right = Buffer.from(String(b), 'utf8');
  if (left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

function verifyPkce(verifier, challenge) {
  if (typeof verifier !== 'string' || !PKCE_VERIFIER.test(verifier)) return false;
  if (typeof challenge !== 'string' || !PKCE_CHALLENGE.test(challenge)) return false;
  return timingSafeEqualStrings(pkceS256(verifier), challenge);
}

/**
 * Parse an absolute URL that must not carry credentials, a query or a fragment.
 * HTTPS is mandatory in production; unencrypted loopback is accepted only when
 * `allowHttpLoopback` is set (local development and tests).
 */
function parseSecureUrl(raw, { allowHttpLoopback = false } = {}) {
  const value = String(raw || '').trim();
  if (!value) return { url: null, parsed: null, reason: 'not_configured' };
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return { url: null, parsed: null, reason: 'invalid_url' };
  }
  if (parsed.username || parsed.password) return { url: null, parsed, reason: 'credentials_not_allowed' };
  if (parsed.search || parsed.hash) return { url: null, parsed, reason: 'query_or_fragment_not_allowed' };
  if (parsed.protocol !== 'https:') {
    const loopback = parsed.protocol === 'http:' && allowHttpLoopback && LOOPBACK_HOSTS.includes(parsed.hostname);
    if (!loopback) return { url: null, parsed, reason: 'https_required' };
  }
  return { url: parsed.href, parsed, reason: null };
}

/**
 * CIMD §3 client identifier rules: https, a path component, no single/double
 * dot segments, no fragment, no userinfo. A query string is discouraged by the
 * specification, so it is rejected here as local policy.
 */
function validateClientId(clientId, { allowHttpLoopback = false } = {}) {
  const value = String(clientId || '').trim();
  if (!value) return { ok: false, reason: 'missing_client_id', url: null };
  if (!/^https?:\/\//i.test(value)) return { ok: false, reason: 'client_id_not_absolute_url', url: null };
  // The WHATWG parser silently resolves dot segments, so check the raw path.
  if (/\/\.{1,2}(?:\/|$|\?|#)/.test(value)) {
    return { ok: false, reason: 'client_id_dot_segment', url: null };
  }

  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return { ok: false, reason: 'client_id_invalid_url', url: null };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'credentials_not_allowed', url: null };
  }
  if (parsed.hash) return { ok: false, reason: 'client_id_fragment_not_allowed', url: null };
  if (parsed.search) return { ok: false, reason: 'client_id_query_not_allowed', url: null };
  if (parsed.protocol !== 'https:') {
    const loopback = parsed.protocol === 'http:' && allowHttpLoopback && LOOPBACK_HOSTS.includes(parsed.hostname);
    if (!loopback) return { ok: false, reason: 'https_required', url: null };
  }
  if (parsed.pathname === '/' || parsed.pathname === '') {
    return { ok: false, reason: 'client_id_path_required', url: null };
  }
  for (const segment of parsed.pathname.split('/')) {
    if (segment === '.' || segment === '..') return { ok: false, reason: 'client_id_dot_segment', url: null };
  }
  return { ok: true, reason: null, url: value };
}

/**
 * Redirect URIs follow the same shape rules as OAuth 2.1 / MCP require: exact
 * string matching later, HTTPS in production, and unencrypted loopback only for
 * local development. Fragments and userinfo are never accepted.
 */
function validateRedirectUri(redirectUri, { allowHttpLoopback = false } = {}) {
  const value = String(redirectUri || '').trim();
  if (!value) return { ok: false, reason: 'missing_redirect_uri', parsed: null };
  const secured = parseSecureUrl(value, { allowHttpLoopback });
  if (!secured.url) return { ok: false, reason: secured.reason, parsed: secured.parsed };
  return { ok: true, reason: null, parsed: secured.parsed };
}

function canonicalResource(resource) {
  const parsed = new URL(String(resource));
  return `${parsed.protocol}//${parsed.host}${parsed.pathname}`.replace(/\/+$/, '') || `${parsed.protocol}//${parsed.host}`;
}

function resourcesMatch(candidate, expected) {
  try {
    return canonicalResource(candidate) === canonicalResource(expected);
  } catch {
    return false;
  }
}

function splitScope(raw) {
  return String(raw || '')
    .split(/\s+/)
    .map((value) => value.trim())
    .filter(Boolean);
}

function isSupportedScopeSet(scopes) {
  if (!Array.isArray(scopes) || !scopes.length) return false;
  return scopes.every((scope) => SUPPORTED_SCOPES.includes(scope));
}

function buildProtectedResourceMetadata({ resource, issuer }) {
  return {
    resource,
    authorization_servers: [issuer],
    scopes_supported: [...SUPPORTED_SCOPES],
    bearer_methods_supported: ['header'],
    resource_name: 'KDO Director read-only MCP',
  };
}

function buildAuthorizationServerMetadata({
  issuer,
  authorizationEndpoint,
  tokenEndpoint,
  revocationEndpoint,
}) {
  return {
    issuer,
    authorization_endpoint: authorizationEndpoint,
    token_endpoint: tokenEndpoint,
    revocation_endpoint: revocationEndpoint,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_methods_supported: [...CLIENT_AUTH_METHODS],
    token_endpoint_auth_signing_alg_values_supported: ['ES256', 'RS256'],
    revocation_endpoint_auth_methods_supported: [...CLIENT_AUTH_METHODS],
    code_challenge_methods_supported: ['S256'],
    scopes_supported: [...SUPPORTED_SCOPES],
    // RFC 9207: every authorization response (success and error) carries `iss`.
    authorization_response_iss_parameter_supported: true,
    // draft-ietf-oauth-client-id-metadata-document-00 §5.
    client_id_metadata_document_supported: true,
  };
}

/**
 * RFC 9207 / RFC 6749 §4.1.2 authorization response builder. `iss` is always
 * appended, including on error responses, because the metadata advertises
 * `authorization_response_iss_parameter_supported`.
 */
function buildAuthorizationResponse({ redirectUri, issuer, code, state, error, errorDescription }) {
  const target = new URL(redirectUri);
  if (code) target.searchParams.set('code', code);
  if (error) target.searchParams.set('error', error);
  if (error && errorDescription) target.searchParams.set('error_description', errorDescription);
  if (state) target.searchParams.set('state', state);
  target.searchParams.set('iss', issuer);
  return target.href;
}

function oauthErrorBody(error, description) {
  const body = { error };
  if (description) body.error_description = description;
  return body;
}

function isSafeHost(host) {
  return SAFE_HOST.test(String(host || '').toLowerCase());
}

module.exports = {
  MCP_RESOURCE_PATH,
  OAUTH_BASE_PATH,
  PROTECTED_RESOURCE_METADATA_PATH,
  AUTHORIZATION_SERVER_METADATA_PATH,
  AUTHORIZATION_ENDPOINT_PATH,
  DECISION_ENDPOINT_PATH,
  TOKEN_ENDPOINT_PATH,
  REVOCATION_ENDPOINT_PATH,
  OAUTH_SCOPE,
  SUPPORTED_SCOPES,
  OAUTH_ROLE,
  ACCESS_TOKEN_PREFIX,
  REFRESH_TOKEN_PREFIX,
  AUTHORIZATION_CODE_PREFIX,
  CLIENT_AUTH_METHODS,
  PKCE_VERIFIER,
  PKCE_CHALLENGE,
  SAFE_STATE,
  SAFE_CLIENT_NAME,
  LOOPBACK_HOSTS,
  OAUTH_ERRORS,
  tokenHash,
  randomToken,
  hasTokenPrefix,
  pkceS256,
  timingSafeEqualStrings,
  verifyPkce,
  parseSecureUrl,
  validateClientId,
  validateRedirectUri,
  canonicalResource,
  resourcesMatch,
  splitScope,
  isSupportedScopeSet,
  buildProtectedResourceMetadata,
  buildAuthorizationServerMetadata,
  buildAuthorizationResponse,
  oauthErrorBody,
  isSafeHost,
};
