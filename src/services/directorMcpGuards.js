'use strict';

const config = require('../config');
const logger = require('../utils/logger');
const { roleAtLeast, hasScopes } = require('../contracts/commands');
const { ForbiddenError, BadRequestError } = require('../utils/errors');
const {
  DIRECTOR_REQUIRED_SCOPE,
  SAFE_WORKSPACE,
  SAFE_ACTOR,
  hasCanonicalSeparator,
} = require('../contracts/kdoDirectorMcp');
const {
  DirectorMcpRateLimitUnavailable,
  consumeDirectorMcpCall,
} = require('./directorMcpRateLimit');

// Every header that could carry caller-chosen identity, tenant, workspace,
// role, scope or a backend credential. The gateway derives all of them from the
// verified session and operator configuration instead.
const FORBIDDEN_HEADER_PREFIXES = Object.freeze([
  'x-kcpg-',
  'x-kdo-',
  'x-director-',
  'x-user-',
  'x-tenant-',
]);
const FORBIDDEN_HEADER_NAMES = Object.freeze(new Set([
  'x-workspace-id',
  'x-api-key',
  'x-command-id',
  'authorization-backend',
]));
const FORBIDDEN_IDENTITY_KEYS = Object.freeze(new Set([
  'tenant',
  'tenant_id',
  'tenantId',
  'workspace',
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
 * role and backend credentials are never read from the request.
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

/**
 * The bridge is read-only and available to any workspace viewer with
 * control.read. Actor and workspace come from the verified session only.
 */
function requireDirectorMcpSession(req, _res, next) {
  try {
    const user = req.user;
    if (!user || !user.sub) throw new ForbiddenError('An authenticated Director MCP session is required');
    if (!roleAtLeast(user.role, 'viewer')) throw new ForbiddenError('A workspace role is required');
    if (!hasScopes(user, [DIRECTOR_REQUIRED_SCOPE])) {
      throw new ForbiddenError('The Director MCP bridge requires the control.read scope');
    }

    const workspaceId = String(req.workspaceId || '').trim();
    if (!workspaceId) throw new ForbiddenError('An active workspace is required');
    if (workspaceId === 'platform') throw new ForbiddenError('Platform scope is not exposed by the Director MCP bridge');
    if (!SAFE_WORKSPACE.test(workspaceId)) throw new ForbiddenError('The workspace identifier is invalid');

    const actorId = String(user.sub).trim();
    if (!SAFE_ACTOR.test(actorId) || hasCanonicalSeparator(actorId)) {
      throw new ForbiddenError('The authenticated actor identifier is invalid');
    }

    req.directorMcpActorId = actorId;
    req.directorMcpWorkspaceId = workspaceId;
    return next();
  } catch (err) {
    return next(err);
  }
}

function requireDirectorBridgeReady(req, res, next) {
  if (!config.directorMcp.enabled) {
    return writeMcpError(res, 503, 'KDO_DIRECTOR_MCP_NOT_ACTIVATED', 'The Director MCP bridge is not activated');
  }
  if (!config.directorMcp.ready || config.directorMcp.configError) {
    logger.error('director_mcp_configuration_invalid', {
      requestId: req.requestId,
      configError: config.directorMcp.configError,
    });
    return writeMcpError(res, 503, 'KDO_DIRECTOR_MCP_NOT_CONFIGURED', 'The Director MCP bridge is not configured');
  }
  return next();
}

async function enforceDirectorMcpRateLimit(req, res, next) {
  try {
    const result = await consumeDirectorMcpCall({
      principalId: req.directorMcpActorId,
      workspaceId: req.directorMcpWorkspaceId,
    });
    if (!result.allowed) {
      res.setHeader('Retry-After', String(result.retryAfter));
      return writeMcpError(res, 429, 'KDO_DIRECTOR_MCP_RATE_LIMITED', 'Director MCP bridge rate limit exceeded');
    }
    return next();
  } catch (err) {
    if (err instanceof DirectorMcpRateLimitUnavailable) {
      logger.warn('director_mcp_rate_limiter_unavailable', { requestId: req.requestId, reason: err.reason });
      return writeMcpError(
        res,
        503,
        'KDO_DIRECTOR_MCP_RATE_LIMITER_UNAVAILABLE',
        'Director MCP bridge rate limiter is unavailable'
      );
    }
    return next(err);
  }
}

/**
 * Resolve the tenant from the operator-owned workspace map only. Caller data
 * can never influence the tenant, and an unmapped workspace fails closed. The
 * backend resolves the tenant from its own allowlist; this map must match it.
 */
function lookupTrustedTenant(workspaceId) {
  const map = config.directorMcp.workspaceTenants;
  return Object.prototype.hasOwnProperty.call(map, workspaceId) ? map[workspaceId] : null;
}

function resolveTrustedDirectorTenant(req, res, next) {
  const tenantId = lookupTrustedTenant(req.directorMcpWorkspaceId);
  if (!tenantId) {
    logger.warn('director_mcp_workspace_not_allowed', {
      requestId: req.requestId,
      workspaceId: req.directorMcpWorkspaceId,
    });
    return writeMcpError(
      res,
      503,
      'KDO_DIRECTOR_MCP_TENANT_NOT_CONFIGURED',
      'No trusted tenant is configured for this workspace'
    );
  }
  req.directorMcpTenantId = tenantId;
  return next();
}

module.exports = {
  FORBIDDEN_HEADER_PREFIXES,
  FORBIDDEN_HEADER_NAMES,
  FORBIDDEN_IDENTITY_KEYS,
  writeMcpError,
  rejectCallerAuthority,
  requireDirectorMcpSession,
  requireDirectorBridgeReady,
  enforceDirectorMcpRateLimit,
  lookupTrustedTenant,
  resolveTrustedDirectorTenant,
};
