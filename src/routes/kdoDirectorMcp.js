'use strict';

const express = require('express');
const config = require('../config');
const { requireAuth, requireWorkspace } = require('../middleware/auth');
const logger = require('../utils/logger');
const {
  jsonRpcError,
  validateRequestEnvelope,
  filterToolsListResult,
} = require('../contracts/kdoDirectorMcp');
const {
  rejectCallerAuthority,
  requireDirectorMcpSession,
  requireDirectorBridgeReady,
  enforceDirectorMcpRateLimit,
  resolveTrustedDirectorTenant,
  writeMcpError: bridgeError,
} = require('../services/directorMcpGuards');
const { forwardSignedDirectorMcpRequest } = require('../services/directorMcpForwarder');
const oauth = require('../services/directorOAuth');
const oauthStore = require('../services/oauthStore');
const { ACCESS_TOKEN_PREFIX } = require('../contracts/directorOAuth');

const router = express.Router();

const BRIDGE_MARKER = 'director-read-only-v1';

function extractOAuthBearer(req) {
  const header = req.headers?.authorization;
  if (typeof header !== 'string') return null;
  const parts = header.trim().split(/\s+/);
  if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer') return null;
  return parts[1].startsWith(ACCESS_TOKEN_PREFIX) ? parts[1] : null;
}

/**
 * Accept either the established KCPG session (Bearer JWT or gateway cookie) or
 * an OAuth access token issued by the dedicated authorization layer. The OAuth
 * token is opaque, so no other gateway route can validate it; here it is mapped
 * to the same server-side principal shape and then the unchanged guard chain
 * (requireWorkspace, requireDirectorMcpSession, tenant allowlist) runs.
 *
 * The OAuth bearer is never forwarded to the backend: the forwarder builds its
 * own transport headers from server-side configuration.
 */
async function authenticateDirectorMcp(req, res, next) {
  const oauthToken = oauth.isEnabled() ? extractOAuthBearer(req) : null;
  if (!oauthToken) return requireAuth(req, res, next);

  try {
    req.user = await oauth.verifyAccessToken(oauthToken);
    req.workspaceId = req.user.workspaceId;
    req.directorMcpOAuth = req.user.oauth;
    return next();
  } catch (err) {
    if (err instanceof oauthStore.OAuthStoreUnavailable) {
      logger.warn('director_oauth_storage_unavailable', { requestId: req.requestId, reason: err.reason });
      return res.status(503).type('application/json').send(JSON.stringify({
        error: {
          code: 'KDO_DIRECTOR_MCP_OAUTH_STORAGE_UNAVAILABLE',
          message: 'Director MCP OAuth authorization storage is unavailable',
        },
      }));
    }
    if (err instanceof oauth.OAuthRequestError) {
      const status = err.status === 403 ? 403 : 401;
      logger.warn('director_mcp_oauth_token_rejected', {
        requestId: req.requestId,
        status,
        reason: err.description || err.code,
      });
      if (status === 403) {
        res.setHeader('WWW-Authenticate', oauth.wwwAuthenticateHeader({ error: 'insufficient_scope' }));
      }
      return res.status(status).type('application/json').send(JSON.stringify({
        error: {
          code: status === 403 ? 'KDO_DIRECTOR_MCP_OAUTH_SCOPE_DENIED' : 'KDO_DIRECTOR_MCP_OAUTH_TOKEN_INVALID',
          message: status === 403
            ? 'The OAuth access token is not authorized for this workspace'
            : 'The OAuth access token is invalid, expired or revoked',
        },
      }));
    }
    return next(err);
  }
}

/**
 * RFC 9728 §5.1 / MCP authorization: unauthenticated responses advertise the
 * Protected Resource Metadata document so a generic MCP client can discover the
 * authorization server. Insufficient-scope responses add their own challenge at
 * the point where scope is rejected. Only active when OAuth is on.
 */
function attachOAuthChallenge(req, res, next) {
  if (!oauth.isEnabled()) return next();
  const writeHead = res.writeHead;
  res.writeHead = function writeHeadWithChallenge(...args) {
    const status = typeof args[0] === 'number' ? args[0] : this.statusCode;
    if (status === 401 && !this.headersSent) {
      this.setHeader('WWW-Authenticate', oauth.wwwAuthenticateHeader({ error: 'invalid_token' }));
    }
    return writeHead.apply(this, args);
  };
  return next();
}

function appendVary(res, values) {
  const existing = String(res.getHeader('Vary') || '')
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  for (const value of values) {
    if (!existing.some((current) => current.toLowerCase() === value.toLowerCase())) existing.push(value);
  }
  res.setHeader('Vary', existing.join(', '));
}

function applyBridgeHeaders(res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('X-KCPG-Director-MCP-Bridge', BRIDGE_MARKER);
  appendVary(res, ['Authorization', 'Cookie']);
}

function rejectOversizeRequest(req, res, next) {
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > config.directorMcp.maxRequestBytes) {
    return res.status(413).json(jsonRpcError(null, -32600, 'request_too_large'));
  }
  return next();
}

function validateParsedBody(req, res, next) {
  if (req.body === undefined) {
    return res.status(400).json(jsonRpcError(null, -32700, 'parse_error'));
  }
  const serialized = JSON.stringify(req.body);
  if (Buffer.byteLength(serialized, 'utf8') > config.directorMcp.maxRequestBytes) {
    return res.status(413).json(jsonRpcError(null, -32600, 'request_too_large'));
  }
  return next();
}

function sendJsonRpcPayload(req, res, status, payload) {
  const serialized = JSON.stringify(payload);
  if (Buffer.byteLength(serialized, 'utf8') > config.directorMcp.maxResponseBytes) {
    logger.warn('director_mcp_upstream_response_too_large', { requestId: req.requestId });
    return bridgeError(
      res,
      502,
      'KDO_DIRECTOR_MCP_UPSTREAM_TOO_LARGE',
      'The Director MCP backend response exceeded the bridge limit'
    );
  }
  return res.status(status).type('application/json').send(serialized);
}

async function forwardToBackend(req, res) {
  const requestId = req.requestId || null;
  const outcome = await forwardSignedDirectorMcpRequest({
    workspaceId: req.directorMcpWorkspaceId,
    actorId: req.directorMcpActorId,
    body: req.body,
  });

  if (outcome.kind === 'transport_error') {
    const mapped = outcome.mapped;
    logger.error('director_mcp_forward_failed', {
      requestId,
      method: req.body?.method || null,
      tool: req.body?.params?.name || null,
      reason: mapped.code,
    });
    return bridgeError(res, mapped.status, mapped.code, mapped.message);
  }

  const upstreamStatus = outcome.status;
  if (outcome.correlationId) res.setHeader('X-Correlation-ID', outcome.correlationId);

  if (upstreamStatus === 202) {
    return res.status(202).end();
  }

  const payload = outcome.payload;
  if (!payload) {
    logger.warn('director_mcp_upstream_contract_rejected', {
      requestId,
      status: upstreamStatus,
      reason: 'content_type_or_json',
    });
    return bridgeError(
      res,
      502,
      'KDO_DIRECTOR_MCP_UPSTREAM_SCHEMA_INVALID',
      'The Director MCP backend response did not match the contract'
    );
  }

  if (upstreamStatus === 200) {
    if (req.body?.method === 'tools/list') {
      const filtered = filterToolsListResult(payload);
      if (filtered.filtered) return sendJsonRpcPayload(req, res, 200, filtered.payload);
    }
    return sendJsonRpcPayload(req, res, 200, payload);
  }

  if (upstreamStatus === 400) {
    return sendJsonRpcPayload(req, res, 400, payload);
  }

  if (upstreamStatus === 413) {
    return res.status(413).json(jsonRpcError(null, -32600, 'request_too_large'));
  }

  if (upstreamStatus === 429) {
    const retryAfter = outcome.retryAfter;
    res.setHeader('Retry-After', /^\d{1,4}$/.test(retryAfter || '') ? retryAfter : '60');
    return bridgeError(
      res,
      429,
      'KDO_DIRECTOR_MCP_UPSTREAM_RATE_LIMITED',
      'The Director MCP backend rate limit was exceeded'
    );
  }

  if (upstreamStatus === 401 || upstreamStatus === 403) {
    logger.warn('director_mcp_upstream_identity_rejected', { requestId, status: upstreamStatus });
    return bridgeError(
      res,
      502,
      'KDO_DIRECTOR_MCP_UPSTREAM_AUTH_FAILED',
      'The Director MCP backend rejected the gateway identity'
    );
  }

  if (upstreamStatus === 404) {
    // The backend returns 404 when KDO_DIRECTOR_MCP_ENABLED is off. A disabled
    // or missing upstream is an availability failure, not a client error.
    return bridgeError(
      res,
      503,
      'KDO_DIRECTOR_MCP_BACKEND_UNAVAILABLE',
      'The Director MCP backend is unavailable or not activated'
    );
  }

  logger.error('director_mcp_upstream_error', { requestId, status: upstreamStatus });
  return bridgeError(res, 502, 'KDO_DIRECTOR_MCP_UPSTREAM_ERROR', 'The Director MCP backend failed');
}

router.use((_req, res, next) => {
  applyBridgeHeaders(res);
  next();
});

// POST-only namespace. No router.all and no generic passthrough.
router.use((req, res, next) => {
  if (req.method === 'POST') return next();
  res.setHeader('Allow', 'POST');
  return bridgeError(res, 405, 'KDO_DIRECTOR_MCP_METHOD_NOT_ALLOWED', 'The Director MCP bridge is POST-only');
});

router.use(rejectCallerAuthority);
router.use(attachOAuthChallenge);
router.use(authenticateDirectorMcp);
router.use(requireWorkspace);
router.use(requireDirectorMcpSession);
router.use(requireDirectorBridgeReady);
router.use(enforceDirectorMcpRateLimit);
router.use(resolveTrustedDirectorTenant);
router.use(rejectOversizeRequest);
router.use(validateParsedBody);

router.post('/', async (req, res) => {
  const validation = validateRequestEnvelope(req.body);
  if (!validation.ok) {
    return res.status(200).json(validation.error);
  }
  return forwardToBackend(req, res);
});

// Close the namespace. An unmatched MCP path is a 404 and must never fall
// through to the Director proxy or the generic BFF.
router.use((_req, res) => bridgeError(res, 404, 'KDO_DIRECTOR_MCP_ROUTE_NOT_FOUND', 'Director MCP route not found'));

module.exports = router;
