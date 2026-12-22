'use strict';

const express = require('express');
const axios = require('axios');
const config = require('../config');
const { requireAuth, requireWorkspace } = require('../middleware/auth');
const { roleAtLeast, hasScopes } = require('../contracts/commands');
const { ForbiddenError, BadRequestError } = require('../utils/errors');
const logger = require('../utils/logger');
const {
  MCP_ROLE,
  MCP_READ_SCOPE,
  SAFE_WORKSPACE,
  SAFE_ACTOR,
  hasCanonicalSeparator,
  jsonRpcError,
  validateRequestEnvelope,
  filterToolsListResult,
  buildCanonicalString,
  signCanonicalString,
  generateNonce,
} = require('../contracts/kdoSystemTestingMcp');
const {
  KdoMcpRateLimitUnavailable,
  consumeKdoMcpCall,
} = require('../services/kdoMcpRateLimit');

const router = express.Router();

const BRIDGE_MARKER = 'read-only-v1';
const FORBIDDEN_HEADER_PREFIXES = Object.freeze([
  'x-kdo-mcp-',
  'x-kcpg-',
  'x-user-',
  'x-director-workload-',
  'x-tenant-',
]);
const FORBIDDEN_HEADER_NAMES = Object.freeze(new Set([
  'x-workspace-id',
  'x-api-key',
  'x-command-id',
]));
const FORBIDDEN_IDENTITY_KEYS = Object.freeze(new Set([
  'tenant_id',
  'tenantId',
  'workspace_id',
  'workspaceId',
  'actor_id',
  'actorId',
  'role',
  'scopes',
]));
const SAFE_PROVENANCE = /^[\x20-\x7E]{1,256}$/;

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
  res.setHeader('X-KCPG-KDO-MCP-Bridge', BRIDGE_MARKER);
  appendVary(res, ['Authorization', 'Cookie']);
}

function bridgeError(res, status, code, message) {
  return res.status(status).json({ error: { code, message } });
}

function rejectCallerAuthority(req, _res, next) {
  try {
    for (const name of Object.keys(req.headers || {})) {
      const lower = name.toLowerCase();
      if (FORBIDDEN_HEADER_NAMES.has(lower)
        || FORBIDDEN_HEADER_PREFIXES.some((prefix) => lower.startsWith(prefix))) {
        throw new ForbiddenError('Caller-supplied authority headers are not accepted');
      }
    }

    if (Object.keys(req.query || {}).length) {
      throw new BadRequestError('This endpoint does not accept query parameters');
    }

    if (req.body && typeof req.body === 'object' && !Array.isArray(req.body)) {
      for (const key of FORBIDDEN_IDENTITY_KEYS) {
        if (Object.prototype.hasOwnProperty.call(req.body, key)) {
          throw new BadRequestError('Caller-supplied identity fields are not accepted');
        }
      }
      if (req.body.params && typeof req.body.params === 'object' && !Array.isArray(req.body.params)) {
        for (const key of FORBIDDEN_IDENTITY_KEYS) {
          if (Object.prototype.hasOwnProperty.call(req.body.params, key)) {
            throw new BadRequestError('Caller-supplied identity fields are not accepted');
          }
        }
      }
    }

    return next();
  } catch (err) {
    return next(err);
  }
}

function requireReadOnlyMcpSession(req, _res, next) {
  try {
    const user = req.user;
    if (!user || !user.sub) throw new ForbiddenError('An authenticated MCP session is required');
    if (!roleAtLeast(user.role, 'viewer')) throw new ForbiddenError('A workspace role is required');
    if (!hasScopes(user, ['control.read'])) {
      throw new ForbiddenError('The MCP bridge requires the control.read scope');
    }

    const workspaceId = String(req.workspaceId || '').trim();
    if (!workspaceId) throw new ForbiddenError('An active workspace is required');
    if (workspaceId === 'platform') throw new ForbiddenError('Platform scope is not exposed by the MCP bridge');
    if (!SAFE_WORKSPACE.test(workspaceId)) throw new ForbiddenError('The workspace identifier is invalid');

    const actorId = String(user.sub).trim();
    if (!SAFE_ACTOR.test(actorId) || hasCanonicalSeparator(actorId)) {
      throw new ForbiddenError('The authenticated actor identifier is invalid');
    }

    req.kdoMcpActorId = actorId;
    req.kdoMcpWorkspaceId = workspaceId;
    return next();
  } catch (err) {
    return next(err);
  }
}

function requireBridgeReady(req, res, next) {
  if (!config.kdoMcp.enabled) {
    return bridgeError(res, 503, 'KDO_MCP_NOT_ACTIVATED', 'The KDO MCP bridge is not activated');
  }
  if (!config.kdoMcp.ready || config.kdoMcp.configError) {
    logger.error('kdo_mcp_configuration_invalid', {
      requestId: req.requestId,
      configError: config.kdoMcp.configError,
    });
    return bridgeError(res, 503, 'KDO_MCP_NOT_CONFIGURED', 'The KDO MCP bridge is not configured');
  }
  return next();
}

function resolveTrustedTenant(req, res, next) {
  const tenantMap = config.kdoMcp.tenantMap;
  const tenantId = Object.prototype.hasOwnProperty.call(tenantMap, req.kdoMcpWorkspaceId)
    ? tenantMap[req.kdoMcpWorkspaceId]
    : null;
  if (!tenantId) {
    logger.warn('kdo_mcp_tenant_not_configured', {
      requestId: req.requestId,
      workspaceId: req.kdoMcpWorkspaceId,
    });
    return bridgeError(res, 503, 'KDO_MCP_TENANT_NOT_CONFIGURED', 'No trusted tenant is configured for this workspace');
  }
  req.kdoMcpTenantId = tenantId;
  return next();
}

async function enforceKdoMcpRateLimit(req, res, next) {
  try {
    const result = await consumeKdoMcpCall({
      principalId: req.kdoMcpActorId,
      workspaceId: req.kdoMcpWorkspaceId,
    });
    if (!result.allowed) {
      res.setHeader('Retry-After', String(result.retryAfter));
      return bridgeError(res, 429, 'KDO_MCP_RATE_LIMITED', 'KDO MCP bridge rate limit exceeded');
    }
    return next();
  } catch (err) {
    if (err instanceof KdoMcpRateLimitUnavailable) {
      logger.warn('kdo_mcp_rate_limiter_unavailable', { requestId: req.requestId, reason: err.reason });
      return bridgeError(res, 503, 'KDO_MCP_RATE_LIMITER_UNAVAILABLE', 'KDO MCP bridge rate limiter is unavailable');
    }
    return next(err);
  }
}

function rejectOversizeRequest(req, res, next) {
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > config.kdoMcp.maxRequestBytes) {
    return res.status(413).json(jsonRpcError(null, -32600, 'request_too_large'));
  }
  return next();
}

function validateParsedBody(req, res, next) {
  if (req.body === undefined) {
    return res.status(400).json(jsonRpcError(null, -32700, 'parse_error'));
  }
  const serialized = JSON.stringify(req.body);
  if (Buffer.byteLength(serialized, 'utf8') > config.kdoMcp.maxRequestBytes) {
    return res.status(413).json(jsonRpcError(null, -32600, 'request_too_large'));
  }
  return next();
}

function safeProvenanceHeader(headers, name) {
  const raw = headers?.[name];
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  return SAFE_PROVENANCE.test(value) ? value : null;
}

function mapForwardFailure(err) {
  const code = String(err?.code || '').toUpperCase();
  const message = String(err?.message || '').toLowerCase();
  if (code.includes('MAX_CONTENT_LENGTH') || code.includes('MAX_BODY_LENGTH')
    || message.includes('maxcontentlength') || message.includes('maxbodylength')) {
    return { status: 502, code: 'KDO_MCP_UPSTREAM_TOO_LARGE', message: 'The KDO MCP backend response exceeded the bridge limit' };
  }
  if (code === 'ECONNABORTED' || code === 'ETIMEDOUT' || code === 'ECONNRESET'
    || message.includes('timeout') || message.includes('socket hang up')) {
    return { status: 504, code: 'KDO_MCP_UPSTREAM_TIMEOUT', message: 'The KDO MCP backend timed out' };
  }
  return { status: 502, code: 'KDO_MCP_UPSTREAM_UNAVAILABLE', message: 'The KDO MCP backend is unavailable' };
}

function parseUpstreamPayload(response) {
  const contentType = String(response.headers?.['content-type'] || '').toLowerCase();
  if (!contentType.includes('application/json')) return null;
  if (typeof response.data === 'string') {
    if (!response.data) return null;
    try {
      return JSON.parse(response.data);
    } catch {
      return null;
    }
  }
  if (response.data && typeof response.data === 'object') return response.data;
  return null;
}

function sendJsonRpcPayload(req, res, status, payload) {
  const serialized = JSON.stringify(payload);
  if (Buffer.byteLength(serialized, 'utf8') > config.kdoMcp.maxResponseBytes) {
    logger.warn('kdo_mcp_upstream_response_too_large', { requestId: req.requestId });
    return bridgeError(res, 502, 'KDO_MCP_UPSTREAM_TOO_LARGE', 'The KDO MCP backend response exceeded the bridge limit');
  }
  return res.status(status).type('application/json').send(serialized);
}

async function forwardToBackend(req, res, next) {
  const timestamp = String(Date.now());
  const nonce = generateNonce();
  const canonical = buildCanonicalString({
    tenantId: req.kdoMcpTenantId,
    workspaceId: req.kdoMcpWorkspaceId,
    actorId: req.kdoMcpActorId,
    role: MCP_ROLE,
    scopes: MCP_READ_SCOPE,
    timestamp,
    nonce,
  });
  const signature = signCanonicalString(config.kdoMcp.signingSecret, canonical);
  const body = JSON.stringify(req.body);
  const requestId = req.requestId || generateNonce();

  let response;
  try {
    response = await axios({
      method: 'POST',
      url: `${config.python.baseUrl}${config.kdoMcp.upstreamPath}`,
      data: body,
      headers: {
        Authorization: `Bearer ${config.kdoMcp.token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'Accept-Encoding': 'identity',
        'User-Agent': `kcpg/${config.version}`,
        'X-Request-Id': requestId,
        'X-Correlation-ID': requestId,
        'X-KDO-MCP-Tenant-Id': req.kdoMcpTenantId,
        'X-KDO-MCP-Workspace-Id': req.kdoMcpWorkspaceId,
        'X-KDO-MCP-Actor-Id': req.kdoMcpActorId,
        'X-KDO-MCP-Role': MCP_ROLE,
        'X-KDO-MCP-Scopes': MCP_READ_SCOPE,
        'X-KDO-MCP-Timestamp': timestamp,
        'X-KDO-MCP-Nonce': nonce,
        'X-KDO-MCP-Signature': signature,
      },
      timeout: config.kdoMcp.upstreamTimeoutMs,
      maxContentLength: config.kdoMcp.maxResponseBytes,
      maxBodyLength: config.kdoMcp.maxRequestBytes,
      maxRedirects: 0,
      validateStatus: () => true,
      decompress: false,
      responseType: 'text',
      transformResponse: [(data) => data],
    });
  } catch (err) {
    const mapped = mapForwardFailure(err);
    logger.error('kdo_mcp_forward_failed', {
      requestId,
      method: req.body?.method || null,
      tool: req.body?.params?.name || null,
      reason: mapped.code,
    });
    return bridgeError(res, mapped.status, mapped.code, mapped.message);
  }

  const upstreamStatus = Number(response.status);
  const correlation = safeProvenanceHeader(response.headers, 'x-correlation-id');
  if (correlation) res.setHeader('X-Correlation-ID', correlation);

  if (upstreamStatus === 202) {
    return res.status(202).end();
  }

  const payload = parseUpstreamPayload(response);
  if (!payload) {
    logger.warn('kdo_mcp_upstream_contract_rejected', {
      requestId,
      status: upstreamStatus,
      reason: 'content_type_or_json',
    });
    return bridgeError(res, 502, 'KDO_MCP_UPSTREAM_SCHEMA_INVALID', 'The KDO MCP backend response did not match the contract');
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

  if (upstreamStatus === 429) {
    const retryAfter = safeProvenanceHeader(response.headers, 'retry-after');
    res.setHeader('Retry-After', /^\d{1,4}$/.test(retryAfter || '') ? retryAfter : '60');
    return bridgeError(res, 429, 'KDO_MCP_UPSTREAM_RATE_LIMITED', 'The KDO MCP backend rate limit was exceeded');
  }

  if (upstreamStatus === 401 || upstreamStatus === 403) {
    logger.warn('kdo_mcp_upstream_identity_rejected', { requestId, status: upstreamStatus });
    return bridgeError(res, 502, 'KDO_MCP_UPSTREAM_AUTH_FAILED', 'The KDO MCP backend rejected the gateway identity');
  }

  if (upstreamStatus === 404) {
    return bridgeError(res, 503, 'KDO_MCP_BACKEND_UNAVAILABLE', 'The KDO MCP backend is unavailable');
  }

  logger.error('kdo_mcp_upstream_error', { requestId, status: upstreamStatus });
  return bridgeError(res, 502, 'KDO_MCP_UPSTREAM_ERROR', 'The KDO MCP backend failed');
}

router.use((_req, res, next) => {
  applyBridgeHeaders(res);
  next();
});

// POST-only namespace. No router.all and no generic passthrough.
router.use((req, res, next) => {
  if (req.method === 'POST') return next();
  res.setHeader('Allow', 'POST');
  return bridgeError(res, 405, 'KDO_MCP_METHOD_NOT_ALLOWED', 'The KDO MCP bridge is POST-only');
});

router.use(rejectCallerAuthority);
router.use(requireAuth);
router.use(requireWorkspace);
router.use(requireReadOnlyMcpSession);
router.use(requireBridgeReady);
router.use(enforceKdoMcpRateLimit);
router.use(resolveTrustedTenant);
router.use(rejectOversizeRequest);
router.use(validateParsedBody);

router.post('/', async (req, res, next) => {
  const validation = validateRequestEnvelope(req.body);
  if (!validation.ok) {
    return res.status(200).json(validation.error);
  }
  return forwardToBackend(req, res, next);
});

// Close the namespace. An unmatched MCP path is a 404 and must never fall
// through to the generic BFF or another broader proxy.
router.use((_req, res) => bridgeError(res, 404, 'KDO_MCP_ROUTE_NOT_FOUND', 'KDO MCP route not found'));

module.exports = router;
