'use strict';

const config = require('../config');
const logger = require('../utils/logger');
const { roleAtLeast, hasScopes } = require('../contracts/commands');
const { ForbiddenError, BadRequestError } = require('../utils/errors');
const {
  SAFE_WORKSPACE,
  SAFE_ACTOR,
  hasCanonicalSeparator,
} = require('../contracts/kdoSystemTestingMcp');
const {
  KdoMcpRateLimitUnavailable,
  consumeKdoMcpCall,
} = require('./kdoMcpRateLimit');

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

function writeMcpError(res, status, code, message) {
  return res.status(status).json({ error: { code, message } });
}

/**
 * Reject any caller-supplied identity or authority material. Actor, tenant,
 * role, scopes and backend credentials are never read from the request.
 */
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

function buildRequireMcpSession(minRole, roleMessage) {
  return function requireMcpSession(req, _res, next) {
    try {
      const user = req.user;
      if (!user || !user.sub) throw new ForbiddenError('An authenticated MCP session is required');
      if (!roleAtLeast(user.role, minRole)) throw new ForbiddenError(roleMessage);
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
  };
}

// The bridge itself is read-only and available to any workspace viewer with
// control.read. The operator smoke test is deliberately narrower because it is
// an operator/admin diagnostic. `roleAtLeast` excludes machine/species roles.
const requireReadOnlyMcpSession = buildRequireMcpSession('viewer', 'A workspace role is required');
const requireOperatorMcpSession = buildRequireMcpSession(
  'operator',
  'The KDO MCP smoke test requires an operator or admin workspace role'
);

function requireBridgeReady(req, res, next) {
  if (!config.kdoMcp.enabled) {
    return writeMcpError(res, 503, 'KDO_MCP_NOT_ACTIVATED', 'The KDO MCP bridge is not activated');
  }
  if (!config.kdoMcp.ready || config.kdoMcp.configError) {
    logger.error('kdo_mcp_configuration_invalid', {
      requestId: req.requestId,
      configError: config.kdoMcp.configError,
    });
    return writeMcpError(res, 503, 'KDO_MCP_NOT_CONFIGURED', 'The KDO MCP bridge is not configured');
  }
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
      return writeMcpError(res, 429, 'KDO_MCP_RATE_LIMITED', 'KDO MCP bridge rate limit exceeded');
    }
    return next();
  } catch (err) {
    if (err instanceof KdoMcpRateLimitUnavailable) {
      logger.warn('kdo_mcp_rate_limiter_unavailable', { requestId: req.requestId, reason: err.reason });
      return writeMcpError(res, 503, 'KDO_MCP_RATE_LIMITER_UNAVAILABLE', 'KDO MCP bridge rate limiter is unavailable');
    }
    return next(err);
  }
}

/**
 * Resolve the trusted tenant from operator-owned configuration only. Caller
 * data can never influence the tenant.
 */
function lookupTrustedTenant(workspaceId) {
  const tenantMap = config.kdoMcp.tenantMap;
  return Object.prototype.hasOwnProperty.call(tenantMap, workspaceId)
    ? tenantMap[workspaceId]
    : null;
}

function resolveTrustedTenant(req, res, next) {
  const tenantId = lookupTrustedTenant(req.kdoMcpWorkspaceId);
  if (!tenantId) {
    logger.warn('kdo_mcp_tenant_not_configured', {
      requestId: req.requestId,
      workspaceId: req.kdoMcpWorkspaceId,
    });
    return writeMcpError(res, 503, 'KDO_MCP_TENANT_NOT_CONFIGURED', 'No trusted tenant is configured for this workspace');
  }
  req.kdoMcpTenantId = tenantId;
  return next();
}

module.exports = {
  FORBIDDEN_HEADER_PREFIXES,
  FORBIDDEN_HEADER_NAMES,
  FORBIDDEN_IDENTITY_KEYS,
  writeMcpError,
  rejectCallerAuthority,
  requireReadOnlyMcpSession,
  requireOperatorMcpSession,
  requireBridgeReady,
  enforceKdoMcpRateLimit,
  lookupTrustedTenant,
  resolveTrustedTenant,
};
