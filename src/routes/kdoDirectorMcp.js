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

const router = express.Router();

const BRIDGE_MARKER = 'director-read-only-v1';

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
router.use(requireAuth);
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
