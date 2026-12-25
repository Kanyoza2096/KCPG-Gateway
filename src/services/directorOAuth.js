'use strict';

const crypto = require('crypto');
const axios = require('axios');
const config = require('../config');
const contract = require('../contracts/directorOAuth');
const { roleAtLeast, hasScopes } = require('../contracts/commands');
const { DIRECTOR_REQUIRED_SCOPE } = require('../contracts/kdoDirectorMcp');
const { SAFE_WORKSPACE, hasCanonicalSeparator } = require('../contracts/kdoDirectorMcp');
const store = require('./oauthStore');
const clientMetadata = require('./oauthClientMetadata');
const clientAssertion = require('./oauthClientAssertion');
const logger = require('../utils/logger');

// Authorization-code + PKCE S256 authorization server for the read-only
// Director MCP resource. Every trust decision lives here:
//   - the KCPG principal and the exact workspace are bound at consent time and
//     can never be overridden by an OAuth request parameter;
//   - the issued access token is audience-restricted to this one MCP resource
//     and carries exactly the `control.read` scope and `viewer` role;
//   - mutations (refresh rotation, code redemption) are atomic in the shared
//     store and fail closed when it is unavailable.

class OAuthRequestError extends Error {
  constructor(code, description, { status = 400 } = {}) {
    super(description || code);
    this.name = 'OAuthRequestError';
    this.code = code;
    this.status = status;
    this.description = description || null;
  }
}

function isEnabled() {
  return config.directorOAuth.enabled === true;
}

function isReady() {
  return config.directorOAuth.enabled === true && config.directorOAuth.ready === true;
}

function workspaceTenant(workspaceId) {
  const map = config.directorMcp.workspaceTenants;
  return Object.prototype.hasOwnProperty.call(map, workspaceId) ? map[workspaceId] : null;
}

function protectedResourceMetadata() {
  return contract.buildProtectedResourceMetadata({
    resource: config.directorOAuth.resource,
    issuer: config.directorOAuth.issuer,
  });
}

function authorizationServerMetadata() {
  return contract.buildAuthorizationServerMetadata({
    issuer: config.directorOAuth.issuer,
    authorizationEndpoint: config.directorOAuth.authorizationEndpoint,
    tokenEndpoint: config.directorOAuth.tokenEndpoint,
    revocationEndpoint: config.directorOAuth.revocationEndpoint,
  });
}

function wwwAuthenticateHeader({ error, description } = {}) {
  const parts = [`resource_metadata="${config.directorOAuth.protectedResourceMetadataUrl}"`];
  parts.push(`scope="${contract.OAUTH_SCOPE}"`);
  if (error) parts.push(`error="${error}"`);
  if (description) parts.push(`error_description="${description}"`);
  return `Bearer ${parts.join(', ')}`;
}

/** Authentication-only checks. Used by the deny path too. */
function requireSessionBinding(user) {
  if (!user || !user.sub) {
    throw new OAuthRequestError('access_denied', 'authentication_required', { status: 401 });
  }
  if (user.principalType !== 'human') {
    throw new OAuthRequestError('access_denied', 'human_principal_required', { status: 403 });
  }
  const principalId = String(user.sub).trim();
  if (!principalId || hasCanonicalSeparator(principalId)) {
    throw new OAuthRequestError('access_denied', 'principal_identifier_invalid', { status: 403 });
  }
  const workspaceId = String(user.workspaceId || '').trim();
  if (!workspaceId || workspaceId === 'platform' || !SAFE_WORKSPACE.test(workspaceId)) {
    throw new OAuthRequestError('access_denied', 'active_workspace_required', { status: 403 });
  }
  const allowed = new Set((user.workspaceIds || []).map(String));
  if (user.workspaceId) allowed.add(String(user.workspaceId));
  if (!allowed.has(workspaceId)) {
    throw new OAuthRequestError('access_denied', 'workspace_access_denied', { status: 403 });
  }
  return { principalId, workspaceId, role: user.role };
}

function requireDirectorAuthority(user) {
  const binding = requireSessionBinding(user);
  if (!roleAtLeast(binding.role, contract.OAUTH_ROLE)) {
    throw new OAuthRequestError('access_denied', 'workspace_role_required', { status: 403 });
  }
  if (!hasScopes(user, [DIRECTOR_REQUIRED_SCOPE])) {
    throw new OAuthRequestError('access_denied', 'control_read_scope_required', { status: 403 });
  }
  const tenantId = workspaceTenant(binding.workspaceId);
  if (!tenantId) {
    throw new OAuthRequestError('invalid_request', 'workspace_not_enabled_for_director_mcp', { status: 503 });
  }
  return { ...binding, tenantId };
}

/**
 * Canonical, backend-owned revalidation of the principal/workspace pair. It is
 * performed when an authorization code is redeemed and on every refresh, so a
 * revoked membership cannot keep minting access tokens.
 */
async function revalidatePrincipalWorkspace({ principalId, workspaceId, requestId }) {
  if (!config.python.identityExchangeEnabled) return { revalidated: false, authorized: true };
  if (!config.python.serviceToken) {
    throw new OAuthRequestError('temporarily_unavailable', 'identity_exchange_unavailable', { status: 503 });
  }
  let response;
  try {
    response = await axios.post(`${config.python.baseUrl}/api/v1/auth/workspace`, {
      principal_id: principalId,
      workspace_id: workspaceId,
    }, {
      timeout: 10_000,
      validateStatus: () => true,
      headers: {
        Authorization: `Bearer ${config.python.serviceToken}`,
        Accept: 'application/json',
        'Content-Type': 'application/json',
        'X-Request-Id': requestId || '',
      },
    });
  } catch {
    throw new OAuthRequestError('temporarily_unavailable', 'identity_exchange_unavailable', { status: 503 });
  }
  if (response.status === 401 || response.status === 403 || response.status === 404) {
    return { revalidated: true, authorized: false };
  }
  if (response.status < 200 || response.status >= 300) {
    throw new OAuthRequestError('temporarily_unavailable', 'identity_exchange_unavailable', { status: 503 });
  }
  const payload = response.data?.data || response.data;
  if (String(payload?.principal_id || '') !== String(principalId)
    || String(payload?.workspace_id || '') !== String(workspaceId)) {
    return { revalidated: true, authorized: false };
  }
  // Even a matching membership is only sufficient at viewer level.
  if (!roleAtLeast(String(payload?.role || ''), contract.OAUTH_ROLE)) {
    return { revalidated: true, authorized: false };
  }
  return { revalidated: true, authorized: true, role: contract.OAUTH_ROLE };
}

/**
 * Resolve a CIMD client. Fetch/validation failures are reported as
 * `invalid_client` and never redirect the user agent (CIMD §4.3).
 */
async function resolveClient(clientId) {
  const validated = contract.validateClientId(clientId, { allowHttpLoopback: config.nodeEnv !== 'production' });
  if (!validated.ok) {
    throw new OAuthRequestError('invalid_client', `client_id_${validated.reason}`, { status: 400 });
  }
  try {
    return await clientMetadata.fetchClientDocument(clientId);
  } catch (err) {
    logger.warn('director_oauth_client_rejected', {
      reason: err instanceof clientMetadata.ClientMetadataError ? err.code : 'client_metadata_unavailable',
    });
    if (err instanceof store.OAuthStoreUnavailable) {
      throw new OAuthRequestError('temporarily_unavailable', 'oauth_storage_unavailable', { status: 503 });
    }
    throw new OAuthRequestError('invalid_client', 'client_metadata_not_acceptable', { status: 400 });
  }
}

async function authenticateClient({ client, assertion, tokenEndpointUrl }) {
  if (assertion) {
    if (!client.auth_methods.includes('private_key_jwt')) {
      throw new OAuthRequestError('invalid_client', 'client_assertion_method_not_registered', { status: 401 });
    }
    try {
      await clientAssertion.verifyClientAssertion({ assertion, client, tokenEndpointUrl });
    } catch (err) {
      if (err instanceof store.OAuthStoreUnavailable) {
        throw new OAuthRequestError('temporarily_unavailable', 'oauth_storage_unavailable', { status: 503 });
      }
      logger.warn('director_oauth_client_assertion_rejected', {
        reason: err instanceof clientAssertion.ClientAssertionError ? err.reason : 'client_assertion_invalid',
      });
      throw new OAuthRequestError('invalid_client', 'client_authentication_failed', { status: 401 });
    }
    return { method: 'private_key_jwt' };
  }
  if (client.auth_methods.includes('none')) return { method: 'none' };
  throw new OAuthRequestError('invalid_client', 'client_authentication_required', { status: 401 });
}

/**
 * A redirect target is trusted only after it matched a registered value. Exact
 * string equality is the rule; the only exception is the RFC 8252 §7.3 desktop
 * loopback redirect, where the client registers the URI without a port and binds
 * an ephemeral port at authorization time (see
 * `contract.loopbackRedirectMatches`). The caller keeps using the requested URI
 * itself as the redirect target, so the code is bound to the port that was
 * actually used and the token request must repeat it exactly.
 */
function assertRedirectUriRegistered(client, redirectUri) {
  const matched = contract.findRegisteredRedirectUri(client.redirect_uris, redirectUri);
  if (!matched) throw new OAuthRequestError('invalid_request', 'redirect_uri_not_registered', { status: 400 });
  return redirectUri;
}

function assertResourceBinding(resource) {
  if (resource === undefined || resource === null || String(resource).trim() === '') return;
  if (!contract.resourcesMatch(String(resource), config.directorOAuth.resource)) {
    throw new OAuthRequestError('invalid_target', 'resource_not_supported', { status: 400 });
  }
}

function assertScopeSupported(scope) {
  if (scope === undefined || scope === null || String(scope).trim() === '') return;
  const scopes = contract.splitScope(scope);
  if (!contract.isSupportedScopeSet(scopes)) {
    throw new OAuthRequestError('invalid_scope', 'scope_not_supported', { status: 400 });
  }
}

function assertState(state) {
  if (typeof state !== 'string' || !contract.SAFE_STATE.test(state)) {
    throw new OAuthRequestError('invalid_request', 'state_required', { status: 400 });
  }
}

function assertPkceChallenge(codeChallenge, codeChallengeMethod) {
  if (codeChallengeMethod !== 'S256') {
    throw new OAuthRequestError('invalid_request', 'code_challenge_method_must_be_S256', { status: 400 });
  }
  if (typeof codeChallenge !== 'string' || !contract.PKCE_CHALLENGE.test(codeChallenge)) {
    throw new OAuthRequestError('invalid_request', 'code_challenge_invalid', { status: 400 });
  }
}

async function createPendingConsent({ user, client, redirectUri, codeChallenge, state, resource, scope, requestId }) {
  const principal = requireDirectorAuthority(user);
  const handle = crypto.randomBytes(32).toString('base64url');
  const record = {
    v: 1,
    sub: principal.principalId,
    workspace_id: principal.workspaceId,
    tenant_id: principal.tenantId,
    role: contract.OAUTH_ROLE,
    scope: contract.OAUTH_SCOPE,
    client_id: client.client_id,
    client_name: client.client_name,
    client_host: client.client_host,
    redirect_uri: redirectUri,
    code_challenge: codeChallenge,
    state,
    resource: config.directorOAuth.resource,
    csrf: crypto.randomBytes(32).toString('base64url'),
    request_id: requestId || null,
    created_at: Date.now(),
    expires_at: Date.now() + (config.directorOAuth.consentTtlSeconds * 1000),
  };
  await store.saveConsent(handle, record, config.directorOAuth.consentTtlSeconds);
  return { handle, record };
}

async function decideConsent({ handle, csrf, decision, user, requestId }) {
  if (typeof handle !== 'string' || !handle || handle.length > 128) {
    throw new OAuthRequestError('invalid_request', 'consent_handle_invalid', { status: 400 });
  }
  const record = await store.getConsent(handle);
  if (!record) throw new OAuthRequestError('invalid_request', 'consent_request_expired', { status: 400 });
  if (typeof csrf !== 'string' || !contract.timingSafeEqualStrings(csrf, String(record.csrf || ''))) {
    throw new OAuthRequestError('invalid_request', 'consent_csrf_invalid', { status: 403 });
  }

  const binding = requireSessionBinding(user);
  if (binding.principalId !== record.sub || binding.workspaceId !== record.workspace_id) {
    throw new OAuthRequestError('access_denied', 'consent_session_mismatch', { status: 403 });
  }

  await store.deleteConsent(handle);

  if (decision !== 'approve') {
    return {
      approved: false,
      redirectUrl: contract.buildAuthorizationResponse({
        redirectUri: record.redirect_uri,
        issuer: config.directorOAuth.issuer,
        error: 'access_denied',
        state: record.state,
      }),
    };
  }

  // Consent-time re-check that the workspace is still enabled for Director.
  if (!workspaceTenant(record.workspace_id)) {
    throw new OAuthRequestError('invalid_request', 'workspace_not_enabled_for_director_mcp', { status: 503 });
  }

  const code = contract.randomToken(contract.AUTHORIZATION_CODE_PREFIX);
  await store.saveAuthorizationCode(contract.tokenHash(code), {
    v: 1,
    sub: record.sub,
    workspace_id: record.workspace_id,
    tenant_id: record.tenant_id,
    role: contract.OAUTH_ROLE,
    scope: contract.OAUTH_SCOPE,
    client_id: record.client_id,
    redirect_uri: record.redirect_uri,
    code_challenge: record.code_challenge,
    resource: record.resource,
    request_id: requestId || null,
    expires_at: Date.now() + (config.directorOAuth.codeTtlSeconds * 1000),
  }, config.directorOAuth.codeTtlSeconds);

  logger.info('director_oauth_consent_granted', {
    requestId,
    clientId: record.client_id,
    workspaceId: record.workspace_id,
  });

  return {
    approved: true,
    redirectUrl: contract.buildAuthorizationResponse({
      redirectUri: record.redirect_uri,
      issuer: config.directorOAuth.issuer,
      code,
      state: record.state,
    }),
  };
}

async function issueTokenSet({ binding, clientId, familyId = null, existingFamily = false }) {
  const nowSeconds = Math.floor(Date.now() / 1000);
  const family = familyId || crypto.randomUUID();
  if (existingFamily) {
    await store.touchFamily(family, config.directorOAuth.refreshTokenTtlSeconds);
  } else {
    await store.createFamily(family, config.directorOAuth.refreshTokenTtlSeconds);
  }

  const accessToken = contract.randomToken(contract.ACCESS_TOKEN_PREFIX);
  const refreshToken = contract.randomToken(contract.REFRESH_TOKEN_PREFIX);
  const base = {
    v: 1,
    aud: config.directorOAuth.resource,
    sub: binding.sub,
    workspace_id: binding.workspace_id,
    tenant_id: binding.tenant_id,
    role: contract.OAUTH_ROLE,
    scope: contract.OAUTH_SCOPE,
    client_id: clientId,
    family_id: family,
    iat: nowSeconds,
    exp: nowSeconds + config.directorOAuth.accessTokenTtlSeconds,
  };

  await store.saveAccessToken(
    contract.tokenHash(accessToken),
    base,
    config.directorOAuth.accessTokenTtlSeconds
  );
  await store.saveRefreshToken(
    contract.tokenHash(refreshToken),
    { ...base, used: false, exp: nowSeconds + config.directorOAuth.refreshTokenTtlSeconds },
    config.directorOAuth.refreshTokenTtlSeconds
  );

  return {
    familyId: family,
    body: {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: config.directorOAuth.accessTokenTtlSeconds,
      refresh_token: refreshToken,
      scope: contract.OAUTH_SCOPE,
    },
  };
}

function requireFormString(value, name) {
  if (typeof value !== 'string' || !value) {
    throw new OAuthRequestError('invalid_request', `${name}_required`, { status: 400 });
  }
  return value;
}

async function exchangeAuthorizationCode({ client, params, requestId }) {
  const code = requireFormString(params.code, 'code');
  const redirectUri = requireFormString(params.redirect_uri, 'redirect_uri');
  const codeVerifier = requireFormString(params.code_verifier, 'code_verifier');
  assertResourceBinding(params.resource);

  const codeHash = contract.tokenHash(code);
  const record = await store.getAuthorizationCode(codeHash);
  if (!record) throw new OAuthRequestError('invalid_grant', 'authorization_code_invalid', { status: 400 });
  if (record.client_id !== client.client_id) {
    throw new OAuthRequestError('invalid_grant', 'authorization_code_client_mismatch', { status: 400 });
  }
  if (!contract.timingSafeEqualStrings(record.redirect_uri, redirectUri)) {
    throw new OAuthRequestError('invalid_grant', 'authorization_code_redirect_mismatch', { status: 400 });
  }
  if (!Number.isFinite(record.expires_at) || record.expires_at <= Date.now()) {
    throw new OAuthRequestError('invalid_grant', 'authorization_code_expired', { status: 400 });
  }
  if (!contract.verifyPkce(codeVerifier, record.code_challenge)) {
    throw new OAuthRequestError('invalid_grant', 'code_verifier_invalid', { status: 400 });
  }

  const revalidation = await revalidatePrincipalWorkspace({
    principalId: record.sub,
    workspaceId: record.workspace_id,
    requestId,
  });
  if (revalidation.revalidated && !revalidation.authorized) {
    await store.takeAuthorizationCode(codeHash);
    throw new OAuthRequestError('invalid_grant', 'principal_no_longer_authorized', { status: 400 });
  }

  const consumed = await store.takeAuthorizationCode(codeHash);
  if (!consumed) throw new OAuthRequestError('invalid_grant', 'authorization_code_already_used', { status: 400 });

  const tenantId = workspaceTenant(record.workspace_id);
  if (!tenantId || tenantId !== record.tenant_id) {
    throw new OAuthRequestError('invalid_grant', 'workspace_not_enabled_for_director_mcp', { status: 400 });
  }

  const issued = await issueTokenSet({ binding: record, clientId: client.client_id });
  logger.info('director_oauth_token_issued', {
    requestId,
    clientId: client.client_id,
    workspaceId: record.workspace_id,
  });
  return issued.body;
}

async function refreshAccessToken({ client, params, requestId }) {
  const refreshToken = requireFormString(params.refresh_token, 'refresh_token');
  if (params.scope !== undefined) assertScopeSupported(params.scope);

  const rotation = await store.markRefreshTokenUsed(contract.tokenHash(refreshToken));

  if (rotation.status === 'reuse') {
    if (rotation.record?.family_id) {
      await store.revokeFamily(rotation.record.family_id, config.directorOAuth.refreshTokenTtlSeconds);
    }
    logger.warn('director_oauth_refresh_reuse_detected', {
      requestId,
      clientId: client.client_id,
      familyRevoked: Boolean(rotation.record?.family_id),
    });
    throw new OAuthRequestError('invalid_grant', 'refresh_token_reused', { status: 400 });
  }
  if (rotation.status !== 'ok' || !rotation.record) {
    throw new OAuthRequestError('invalid_grant', 'refresh_token_invalid', { status: 400 });
  }

  const record = rotation.record;
  if (record.client_id !== client.client_id) {
    await store.revokeFamily(record.family_id, config.directorOAuth.refreshTokenTtlSeconds);
    throw new OAuthRequestError('invalid_grant', 'refresh_token_client_mismatch', { status: 400 });
  }
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(record.exp) || record.exp <= nowSeconds) {
    await store.revokeFamily(record.family_id, config.directorOAuth.refreshTokenTtlSeconds);
    throw new OAuthRequestError('invalid_grant', 'refresh_token_expired', { status: 400 });
  }
  if (!contract.resourcesMatch(record.aud, config.directorOAuth.resource)) {
    throw new OAuthRequestError('invalid_grant', 'refresh_token_audience_mismatch', { status: 400 });
  }
  if (record.role !== contract.OAUTH_ROLE || record.scope !== contract.OAUTH_SCOPE) {
    await store.revokeFamily(record.family_id, config.directorOAuth.refreshTokenTtlSeconds);
    throw new OAuthRequestError('invalid_grant', 'refresh_token_authority_invalid', { status: 400 });
  }

  const family = await store.getFamily(record.family_id);
  if (!family || family.revoked) {
    throw new OAuthRequestError('invalid_grant', 'refresh_token_revoked', { status: 400 });
  }

  const tenantId = workspaceTenant(record.workspace_id);
  if (!tenantId || tenantId !== record.tenant_id) {
    await store.revokeFamily(record.family_id, config.directorOAuth.refreshTokenTtlSeconds);
    throw new OAuthRequestError('invalid_grant', 'workspace_not_enabled_for_director_mcp', { status: 400 });
  }

  if (params.scope !== undefined) {
    const requested = contract.splitScope(params.scope);
    if (!requested.every((scope) => scope === record.scope)) {
      throw new OAuthRequestError('invalid_scope', 'scope_escalation_denied', { status: 400 });
    }
  }

  const revalidation = await revalidatePrincipalWorkspace({
    principalId: record.sub,
    workspaceId: record.workspace_id,
    requestId,
  });
  if (revalidation.revalidated && !revalidation.authorized) {
    await store.revokeFamily(record.family_id, config.directorOAuth.refreshTokenTtlSeconds);
    throw new OAuthRequestError('invalid_grant', 'principal_no_longer_authorized', { status: 400 });
  }

  const issued = await issueTokenSet({
    binding: record,
    clientId: client.client_id,
    familyId: record.family_id,
    existingFamily: true,
  });
  logger.info('director_oauth_token_refreshed', {
    requestId,
    clientId: client.client_id,
    workspaceId: record.workspace_id,
  });
  return issued.body;
}

/** RFC 7009 revocation. Revoking either token type revokes the whole family. */
async function revokeToken({ token, requestId, clientId }) {
  if (typeof token !== 'string' || !token) return { revoked: false };
  let record = null;
  if (contract.hasTokenPrefix(token, contract.REFRESH_TOKEN_PREFIX)) {
    record = await store.getRefreshToken(contract.tokenHash(token));
  } else if (contract.hasTokenPrefix(token, contract.ACCESS_TOKEN_PREFIX)) {
    record = await store.getAccessToken(contract.tokenHash(token));
  } else {
    return { revoked: false };
  }
  if (!record || typeof record.family_id !== 'string') return { revoked: false };
  // A client may only revoke tokens it was issued. Unknown tokens still return
  // success to the caller (RFC 7009) so the endpoint is not a token oracle.
  if (clientId && record.client_id && record.client_id !== clientId) return { revoked: false };
  await store.revokeFamily(record.family_id, config.directorOAuth.refreshTokenTtlSeconds);
  logger.info('director_oauth_token_revoked', {
    requestId,
    clientId: clientId || record.client_id || null,
    workspaceId: record.workspace_id || null,
  });
  return { revoked: true };
}

/**
 * Validate an OAuth-issued access token for the Director MCP route.
 *
 * OAuth tokens are opaque and only this function understands them, so they are
 * unusable against every other gateway route. The returned principal reuses the
 * canonical KCPG session shape, which lets the existing guard chain
 * (requireWorkspace, requireDirectorMcpSession, tenant allowlist) run unchanged.
 */
async function verifyAccessToken(rawToken) {
  if (!isEnabled()) {
    // Flag off must invalidate every OAuth credential immediately, even if a
    // token record is still present in the shared store until its TTL.
    throw new OAuthRequestError('invalid_token', 'oauth_disabled', { status: 401 });
  }
  if (!contract.hasTokenPrefix(rawToken, contract.ACCESS_TOKEN_PREFIX)) {
    throw new OAuthRequestError('invalid_token', 'access_token_invalid', { status: 401 });
  }
  const record = await store.getAccessToken(contract.tokenHash(rawToken));
  if (!record) throw new OAuthRequestError('invalid_token', 'access_token_invalid', { status: 401 });

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(record.exp) || record.exp <= nowSeconds) {
    throw new OAuthRequestError('invalid_token', 'access_token_expired', { status: 401 });
  }
  if (!contract.resourcesMatch(record.aud, config.directorOAuth.resource)) {
    throw new OAuthRequestError('invalid_token', 'access_token_audience_mismatch', { status: 401 });
  }
  if (record.scope !== contract.OAUTH_SCOPE || record.role !== contract.OAUTH_ROLE) {
    throw new OAuthRequestError('invalid_token', 'access_token_authority_invalid', { status: 401 });
  }

  const subject = String(record.sub || '').trim();
  if (!subject || hasCanonicalSeparator(subject)) {
    throw new OAuthRequestError('invalid_token', 'access_token_authority_invalid', { status: 401 });
  }
  const workspaceId = String(record.workspace_id || '').trim();
  if (!workspaceId || workspaceId === 'platform' || !SAFE_WORKSPACE.test(workspaceId)) {
    throw new OAuthRequestError('invalid_token', 'access_token_workspace_invalid', { status: 401 });
  }
  const tenantId = workspaceTenant(workspaceId);
  if (!tenantId || tenantId !== record.tenant_id) {
    throw new OAuthRequestError('insufficient_scope', 'workspace_not_enabled_for_director_mcp', { status: 403 });
  }

  const family = await store.getFamily(record.family_id);
  if (!family || family.revoked) {
    throw new OAuthRequestError('invalid_token', 'access_token_revoked', { status: 401 });
  }

  return {
    sub: subject,
    email: null,
    role: contract.OAUTH_ROLE,
    workspaceId,
    workspaceIds: [workspaceId],
    scopes: [contract.OAUTH_SCOPE],
    principalType: 'human',
    platformRole: '',
    platformPermissions: [],
    raw: { oauth: true },
    oauth: {
      clientId: record.client_id || null,
      familyId: record.family_id,
      scope: record.scope,
      audience: record.aud,
    },
  };
}

module.exports = {
  OAuthRequestError,
  isEnabled,
  isReady,
  protectedResourceMetadata,
  authorizationServerMetadata,
  wwwAuthenticateHeader,
  workspaceTenant,
  requireSessionBinding,
  requireDirectorAuthority,
  revalidatePrincipalWorkspace,
  resolveClient,
  authenticateClient,
  assertRedirectUriRegistered,
  assertResourceBinding,
  assertScopeSupported,
  assertState,
  assertPkceChallenge,
  createPendingConsent,
  decideConsent,
  exchangeAuthorizationCode,
  refreshAccessToken,
  revokeToken,
  verifyAccessToken,
};
