'use strict';

const express = require('express');
const config = require('../config');
const contract = require('../contracts/directorOAuth');
const { verifyToken, extractToken } = require('../utils/token');
const { DIRECTOR_READ_TOOLS } = require('../contracts/kdoDirectorMcp');
const oauth = require('../services/directorOAuth');
const store = require('../services/oauthStore');
const { consumeOAuthCall, OAuthRateLimitUnavailable } = require('../services/oauthRateLimit');
const logger = require('../utils/logger');

// HTTP surface of the dedicated Director MCP authorization layer:
//   GET  /.well-known/oauth-protected-resource/api/v1/director/mcp   (RFC 9728)
//   GET  /.well-known/oauth-protected-resource                        (RFC 9728 root)
//   GET  /.well-known/oauth-authorization-server                      (RFC 8414)
//   GET  /api/v1/director/mcp/oauth/authorize
//   POST /api/v1/director/mcp/oauth/authorize/decision
//   POST /api/v1/director/mcp/oauth/token
//   POST /api/v1/director/mcp/oauth/revoke                            (RFC 7009)
//
// Every endpoint 404s while KDO_DIRECTOR_MCP_OAUTH_ENABLED is off, so the
// feature is invisible and inert by default.

const router = express.Router();

const HTML_SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
});

function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function applyNoStore(res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
}

function notFound(res) {
  applyNoStore(res);
  return res.status(404).json({ error: 'not_found' });
}

function unavailable(res, description = 'oauth_storage_unavailable') {
  applyNoStore(res);
  return res.status(503).json(contract.oauthErrorBody('temporarily_unavailable', description));
}

let notConfiguredWarned = false;
function metadataNotReady(res) {
  if (!notConfiguredWarned) {
    notConfiguredWarned = true;
    // Variable names only; values are never logged.
    logger.warn('director_oauth_not_configured', { variables: config.directorOAuth.configError });
  }
  applyNoStore(res);
  return res.status(503).json(contract.oauthErrorBody('temporarily_unavailable', 'oauth_not_configured'));
}

function sendMetadata(res, body, maxAge) {
  res.setHeader('Cache-Control', `public, max-age=${maxAge}`);
  res.type('application/json').send(JSON.stringify(body));
}

const protectedResourceHandler = (req, res) => {
  if (!oauth.isEnabled()) return notFound(res);
  if (!oauth.isReady()) return metadataNotReady(res);
  return sendMetadata(res, oauth.protectedResourceMetadata(), 300);
};

const authorizationServerMetadataHandler = (req, res) => {
  if (!oauth.isEnabled()) return notFound(res);
  if (!oauth.isReady()) return metadataNotReady(res);
  return sendMetadata(res, oauth.authorizationServerMetadata(), 300);
};

/** RFC 9728 path-insertion form for the MCP resource. */
const protectedResourceRouter = express.Router();
protectedResourceRouter.get('/', protectedResourceHandler);
protectedResourceRouter.use((_req, res) => {
  res.setHeader('Allow', 'GET');
  return notFound(res);
});

/** RFC 9728 root fallback, kept in sync with the resource-specific document. */
const protectedResourceRootRouter = express.Router();
protectedResourceRootRouter.get('/', protectedResourceHandler);
protectedResourceRootRouter.use((_req, res) => {
  res.setHeader('Allow', 'GET');
  return notFound(res);
});

const authorizationServerMetadataRouter = express.Router();
authorizationServerMetadataRouter.get('/', authorizationServerMetadataHandler);
authorizationServerMetadataRouter.use((_req, res) => {
  res.setHeader('Allow', 'GET');
  return notFound(res);
});

function rateLimited(bucket) {
  return async (req, res, next) => {
    try {
      const identity = req.ip || req.socket?.remoteAddress || 'unknown';
      const result = await consumeOAuthCall({ bucket, identity });
      if (!result.allowed) {
        applyNoStore(res);
        res.setHeader('Retry-After', String(result.retryAfter));
        return res.status(429).json(contract.oauthErrorBody('temporarily_unavailable', 'rate_limited'));
      }
      return next();
    } catch (err) {
      if (err instanceof OAuthRateLimitUnavailable) {
        logger.warn('director_oauth_rate_limiter_unavailable', { requestId: req.requestId, reason: err.reason });
        return unavailable(res, 'rate_limiter_unavailable');
      }
      return next(err);
    }
  };
}

function sendTokenError(res, err) {
  applyNoStore(res);
  const status = Number(err.status) || 400;
  const body = contract.oauthErrorBody(
    contract.OAUTH_ERRORS[err.code] || 'invalid_request',
    err.description || null
  );
  return res.status(status).json(body);
}

function renderPage(res, status, title, bodyHtml) {
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${escapeHtml(title)}</title>
<style>
:root { color-scheme: light dark; }
body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 0; padding: 2rem 1rem; line-height: 1.5; }
main { max-width: 34rem; margin: 0 auto; }
h1 { font-size: 1.35rem; margin: 0 0 1rem; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: .35rem 1rem; margin: 1.25rem 0; }
dt { font-weight: 600; }
dd { margin: 0; overflow-wrap: anywhere; }
ul { margin: .25rem 0 0; padding-left: 1.1rem; }
form { display: flex; gap: .75rem; flex-wrap: wrap; margin-top: 1.5rem; }
button { font: inherit; padding: .55rem 1rem; border-radius: .4rem; border: 1px solid currentColor; background: transparent; cursor: pointer; }
button[value="approve"] { background: #1a7f37; border-color: #1a7f37; color: #fff; }
.note { font-size: .9rem; opacity: .8; }
</style>
</head>
<body><main>
${bodyHtml}
</main></body>
</html>`;
  applyNoStore(res);
  for (const [name, value] of Object.entries(HTML_SECURITY_HEADERS)) res.setHeader(name, value);
  return res.status(status).type('text/html; charset=utf-8').send(html);
}

function errorPage(res, status, title, detail) {
  return renderPage(res, status, title, `<h1>${escapeHtml(title)}</h1><p>${escapeHtml(detail)}</p>`);
}

function renderConsent(res, record, handle) {
  const clientLabel = record.client_name
    ? `${escapeHtml(record.client_name)} <span class="note">(${escapeHtml(record.client_host)})</span>`
    : escapeHtml(record.client_host);
  const tools = DIRECTOR_READ_TOOLS.map((tool) => `<li><code>${escapeHtml(tool)}</code></li>`).join('');
  const redirectHost = (() => {
    try { return new URL(record.redirect_uri).host; } catch { return record.redirect_uri; }
  })();
  const loopbackWarning = contract.LOOPBACK_HOSTS.includes(String(redirectHost).split(':')[0])
    ? '<p class="note">Warning: this client returns the authorization code to a loopback address, which any local process could claim.</p>'
    : '';

  return renderPage(res, 200, 'Authorize read-only Director access', `
<h1>Authorize read-only Director access</h1>
<p><strong>${clientLabel}</strong> is requesting access to the KDO Director through this KCPG Gateway.</p>
<dl>
  <dt>Signed-in principal</dt><dd><code>${escapeHtml(record.sub)}</code></dd>
  <dt>Workspace</dt><dd><code>${escapeHtml(record.workspace_id)}</code></dd>
  <dt>Role</dt><dd>viewer (read-only)</dd>
  <dt>Scope</dt><dd><code>${escapeHtml(record.scope)}</code></dd>
  <dt>Director tools</dt><dd><ul>${tools}</ul></dd>
  <dt>Redirects to</dt><dd><code>${escapeHtml(record.redirect_uri)}</code></dd>
</dl>
<p class="note">This grants read-only access to the five Director projections above for this workspace only. It cannot dispatch, admit, approve, reject, execute, publish, deploy or mutate anything.</p>
${loopbackWarning}
<form method="post" action="${escapeHtml(contract.DECISION_ENDPOINT_PATH)}">
  <input type="hidden" name="handle" value="${escapeHtml(handle)}">
  <input type="hidden" name="csrf" value="${escapeHtml(record.csrf)}">
  <button type="submit" name="decision" value="approve">Approve read-only access</button>
  <button type="submit" name="decision" value="deny">Deny</button>
</form>
`);
}

function singleString(value) {
  return typeof value === 'string' ? value : null;
}

function assertSameOrigin(req) {
  const issuerOrigin = new URL(config.directorOAuth.issuer).origin;
  const origin = req.get('origin');
  if (origin) {
    if (origin !== issuerOrigin) {
      throw new oauth.OAuthRequestError('invalid_request', 'origin_not_allowed', { status: 403 });
    }
    return;
  }
  const referer = req.get('referer');
  if (referer) {
    let parsed;
    try { parsed = new URL(referer); } catch { parsed = null; }
    if (!parsed || parsed.origin !== issuerOrigin) {
      throw new oauth.OAuthRequestError('invalid_request', 'origin_not_allowed', { status: 403 });
    }
    return;
  }
  throw new oauth.OAuthRequestError('invalid_request', 'origin_required', { status: 403 });
}

function resolveSessionUser(req) {
  const token = extractToken(req);
  if (!token) {
    throw new oauth.OAuthRequestError('access_denied', 'authentication_required', { status: 401 });
  }
  try {
    return verifyToken(token);
  } catch {
    throw new oauth.OAuthRequestError('access_denied', 'session_invalid', { status: 401 });
  }
}

function safeRedirectErrorCode(code) {
  return Object.prototype.hasOwnProperty.call(contract.OAUTH_ERRORS, code) ? code : 'invalid_request';
}

// Request-parameter failures that RFC 6749 §4.1.2.1 reports back to the client.
// Everything else (authentication, authorization, availability) is rendered to
// the user agent so an unauthenticated browser gets a sign-in instruction rather
// than an opaque redirect.
const REDIRECTABLE_AUTHORIZE_ERRORS = new Set([
  'invalid_request',
  'invalid_scope',
  'invalid_target',
  'unsupported_response_type',
]);

router.use((_req, res, next) => {
  applyNoStore(res);
  next();
});

router.use((_req, res, next) => {
  if (!oauth.isEnabled()) return notFound(res);
  if (!oauth.isReady()) return metadataNotReady(res);
  return next();
});

router.get('/authorize', rateLimited('authorize'), async (req, res) => {
  const clientId = singleString(req.query.client_id);
  const redirectUri = singleString(req.query.redirect_uri);
  const state = singleString(req.query.state);
  const codeChallenge = singleString(req.query.code_challenge);
  const codeChallengeMethod = singleString(req.query.code_challenge_method);
  const resource = singleString(req.query.resource);
  const scope = singleString(req.query.scope);
  const responseType = singleString(req.query.response_type);

  let redirectTarget = null;
  try {
    if (responseType !== 'code') {
      throw new oauth.OAuthRequestError('unsupported_response_type', 'response_type_must_be_code', { status: 400 });
    }
    if (!clientId) throw new oauth.OAuthRequestError('invalid_client', 'client_id_required', { status: 400 });
    if (!redirectUri) throw new oauth.OAuthRequestError('invalid_request', 'redirect_uri_required', { status: 400 });

    // The redirect target is only trusted after the client document was fetched
    // and the URI matched a registered value exactly.
    const client = await oauth.resolveClient(clientId);
    oauth.assertRedirectUriRegistered(client, redirectUri);
    redirectTarget = redirectUri;

    oauth.assertPkceChallenge(codeChallenge, codeChallengeMethod);
    oauth.assertState(state);
    oauth.assertResourceBinding(resource);
    oauth.assertScopeSupported(scope);

    const user = resolveSessionUser(req);
    const { handle, record } = await oauth.createPendingConsent({
      user,
      client,
      redirectUri,
      codeChallenge,
      state,
      resource,
      scope,
      requestId: req.requestId,
    });
    return renderConsent(res, record, handle);
  } catch (err) {
    if (!(err instanceof oauth.OAuthRequestError)) {
      if (err instanceof store.OAuthStoreUnavailable) return errorPage(res, 503, 'Authorization unavailable', 'OAuth storage is unavailable. Try again shortly.');
      logger.error('director_oauth_authorize_failed', { requestId: req.requestId, reason: 'unexpected_error' });
      return errorPage(res, 500, 'Authorization failed', 'The authorization request could not be processed.');
    }
    if (err.status === 503) {
      logger.warn('director_oauth_authorize_rejected', {
        requestId: req.requestId,
        status: err.status,
        reason: err.description || err.code,
      });
      return errorPage(res, 503, 'Authorization unavailable', 'OAuth storage is unavailable or the workspace is not enabled for Director MCP. Try again shortly.');
    }
    // Only request-parameter errors are returned to the (already validated)
    // redirect URI. Authentication, authorization and availability failures are
    // shown to the user agent instead of being redirected.
    if (redirectTarget && err.status === 400 && REDIRECTABLE_AUTHORIZE_ERRORS.has(err.code)) {
      return res.redirect(302, contract.buildAuthorizationResponse({
        redirectUri: redirectTarget,
        issuer: config.directorOAuth.issuer,
        error: safeRedirectErrorCode(err.code),
        errorDescription: err.description || undefined,
        state: contract.SAFE_STATE.test(state || '') ? state : null,
      }));
    }
    logger.warn('director_oauth_authorize_rejected', {
      requestId: req.requestId,
      status: err.status,
      reason: err.description || err.code,
    });
    const status = Number(err.status) || 400;
    const message = status === 401
      ? 'Sign in to the KCPG console in this browser, then open this authorization link again.'
      : status === 403
        ? 'This KCPG principal is not allowed to authorize read-only Director access for the active workspace.'
        : 'This authorization request was rejected. Return to the requesting application and try again.';
    return errorPage(res, status, 'Authorization request rejected', message);
  }
});

const decisionParser = express.urlencoded({ extended: false, limit: '4kb' });

router.post('/authorize/decision', rateLimited('decision'), decisionParser, async (req, res) => {
  try {
    assertSameOrigin(req);
    const handle = singleString(req.body?.handle);
    const csrf = singleString(req.body?.csrf);
    const decision = singleString(req.body?.decision) === 'approve' ? 'approve' : 'deny';
    const user = resolveSessionUser(req);
    const outcome = await oauth.decideConsent({ handle, csrf, decision, user, requestId: req.requestId });
    return res.redirect(303, outcome.redirectUrl);
  } catch (err) {
    if (err instanceof store.OAuthStoreUnavailable) {
      return errorPage(res, 503, 'Authorization unavailable', 'OAuth storage is unavailable. Try again shortly.');
    }
    if (err instanceof oauth.OAuthRequestError) {
      logger.warn('director_oauth_consent_rejected', {
        requestId: req.requestId,
        status: err.status,
        reason: err.description || err.code,
      });
      const status = Number(err.status) || 400;
      const message = status === 401
        ? 'Sign in to the KCPG console in this browser, then open the authorization link again.'
        : 'The consent request is invalid or has expired. Return to the requesting application and start again.';
      return errorPage(res, status, 'Consent not accepted', message);
    }
    logger.error('director_oauth_consent_failed', { requestId: req.requestId, reason: 'unexpected_error' });
    return errorPage(res, 500, 'Authorization failed', 'The consent decision could not be processed.');
  }
});

const tokenParser = express.urlencoded({ extended: false, limit: '8kb' });

function clientAssertionParams(body) {
  const assertion = singleString(body?.client_assertion);
  if (!assertion) return { assertion: null };
  const type = singleString(body?.client_assertion_type);
  if (type !== 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer') {
    throw new oauth.OAuthRequestError('invalid_client', 'client_assertion_type_invalid', { status: 401 });
  }
  return { assertion };
}

router.post('/token', rateLimited('token'), tokenParser, async (req, res) => {
  try {
    const clientId = singleString(req.body?.client_id);
    if (!clientId) throw new oauth.OAuthRequestError('invalid_client', 'client_id_required', { status: 401 });
    const { assertion } = clientAssertionParams(req.body);
    const client = await oauth.resolveClient(clientId);
    const authentication = await oauth.authenticateClient({
      client,
      assertion,
      tokenEndpointUrl: config.directorOAuth.tokenEndpoint,
    });

    const grantType = singleString(req.body?.grant_type);
    let tokens;
    if (grantType === 'authorization_code') {
      tokens = await oauth.exchangeAuthorizationCode({
        client,
        params: req.body,
        requestId: req.requestId,
      });
    } else if (grantType === 'refresh_token') {
      tokens = await oauth.refreshAccessToken({
        client,
        params: req.body,
        requestId: req.requestId,
      });
    } else {
      throw new oauth.OAuthRequestError('unsupported_grant_type', 'grant_type_not_supported', { status: 400 });
    }

    applyNoStore(res);
    return res.status(200).json({ ...tokens, token_type: 'Bearer' });
  } catch (err) {
    if (err instanceof store.OAuthStoreUnavailable) return unavailable(res);
    if (err instanceof oauth.OAuthRequestError) {
      logger.warn('director_oauth_token_rejected', {
        requestId: req.requestId,
        status: err.status,
        reason: err.description || err.code,
      });
      return sendTokenError(res, err);
    }
    logger.error('director_oauth_token_failed', { requestId: req.requestId, reason: 'unexpected_error' });
    return sendTokenError(res, new oauth.OAuthRequestError('server_error', 'token_endpoint_failed', { status: 500 }));
  }
});

router.post('/revoke', rateLimited('revoke'), tokenParser, async (req, res) => {
  try {
    const clientId = singleString(req.body?.client_id);
    const token = singleString(req.body?.token);
    if (!clientId) throw new oauth.OAuthRequestError('invalid_client', 'client_id_required', { status: 401 });
    const { assertion } = clientAssertionParams(req.body);
    const client = await oauth.resolveClient(clientId);
    await oauth.authenticateClient({
      client,
      assertion,
      tokenEndpointUrl: config.directorOAuth.tokenEndpoint,
    });
    await oauth.revokeToken({ token, requestId: req.requestId, clientId: client.client_id });
    applyNoStore(res);
    return res.status(200).end();
  } catch (err) {
    if (err instanceof store.OAuthStoreUnavailable) return unavailable(res);
    if (err instanceof oauth.OAuthRequestError) {
      logger.warn('director_oauth_revoke_rejected', {
        requestId: req.requestId,
        status: err.status,
        reason: err.description || err.code,
      });
      return sendTokenError(res, err);
    }
    logger.error('director_oauth_revoke_failed', { requestId: req.requestId, reason: 'unexpected_error' });
    applyNoStore(res);
    return res.status(200).end();
  }
});

router.use((_req, res) => {
  res.setHeader('Allow', 'GET, POST');
  return notFound(res);
});

module.exports = {
  oauthRouter: router,
  protectedResourceRouter,
  protectedResourceRootRouter,
  authorizationServerMetadataRouter,
};
