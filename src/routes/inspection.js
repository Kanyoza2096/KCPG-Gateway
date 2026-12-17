'use strict';

const express = require('express');
const config = require('../config');
const { requireAuth } = require('../middleware/auth');
const { hasScopes } = require('../contracts/commands');
const pythonClient = require('../services/pythonClient');
const logger = require('../utils/logger');
const { AppError, BadRequestError, ForbiddenError } = require('../utils/errors');
const {
  InspectionRateLimitUnavailable,
  consumeInspectionRead,
} = require('../services/inspectionRateLimit');
const {
  COLLECTION_NAMES,
  DEFAULT_LIMIT,
  MAX_LIMIT,
  MAX_OFFSET,
  InspectionContractError,
  validateCollectionPayload,
  validateSourcesPayload,
} = require('../contracts/workspaceInspection');

const router = express.Router();

const UPSTREAM_PREFIX = '/api/v1/inspection/workspace';
// The backend contract is on an unmerged PR. The adapter stays explicitly
// marked and activation remains a deliberate operator action.
const INTEGRATION_STATUS = 'stage1-pending-backend-merge';
const HUMAN_WORKSPACE_ROLES = new Set(['viewer', 'operator', 'admin', 'owner']);
const SAFE_WORKSPACE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const SAFE_HEADER_VALUE = /^[\x20-\x7E]{1,256}$/;

function rejectCallerIdentityHeaders(req) {
  for (const name of Object.keys(req.headers || {})) {
    const lower = name.toLowerCase();
    // These prefixes are gateway-owned. A browser/proxy must never supply them.
    if (
      lower.startsWith('x-kcpg-')
      || lower.startsWith('x-user-')
      || lower.startsWith('x-director-workload-')
      || lower === 'x-command-id'
    ) {
      throw new ForbiddenError('Caller-supplied identity or authority headers are not accepted');
    }
  }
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

function applyInspectionHeaders(res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('X-KCPG-Inspection-Integration', INTEGRATION_STATUS);
  appendVary(res, ['Authorization', 'Cookie']);
}

function inspectionError(res, status, code, message) {
  return res.status(status).json({ error: { code, message } });
}

// Applied before route matching so 401/403/405/404 inspection responses are
// also non-cacheable and carry the integration marker.
router.use((_req, res, next) => {
  applyInspectionHeaders(res);
  next();
});

// GET-only namespace. No router.all, no generic passthrough, no mutation verbs.
router.use((req, res, next) => {
  if (req.method === 'GET' || req.method === 'HEAD') return next();
  res.setHeader('Allow', 'GET, HEAD');
  return inspectionError(res, 405, 'INSPECTION_METHOD_NOT_ALLOWED', 'Inspection endpoints are GET-only');
});

function requireInspectionSession(req, _res, next) {
  try {
    const user = req.user;
    if (!user || user.principalType !== 'human' || !user.sub) {
      throw new ForbiddenError('A human inspection session is required');
    }
    if (!HUMAN_WORKSPACE_ROLES.has(String(user.role || ''))) {
      throw new ForbiddenError('A human workspace role is required');
    }
    if (!hasScopes(user, ['control.read'])) {
      throw new ForbiddenError('Inspection requires the control.read scope');
    }

    const activeWorkspace = String(user.workspaceId || '').trim();
    if (!activeWorkspace) throw new ForbiddenError('An active workspace is required');
    if (activeWorkspace === 'platform') throw new ForbiddenError('Platform scope is not exposed by inspection');

    const targetWorkspace = String(req.params.workspaceId || '').trim();
    if (!targetWorkspace) throw new BadRequestError('A workspace identifier is required');
    if (!SAFE_WORKSPACE.test(targetWorkspace)) throw new BadRequestError('The workspace identifier is invalid');
    if (targetWorkspace === 'platform') throw new ForbiddenError('Platform scope is not exposed by inspection');
    if (targetWorkspace !== activeWorkspace) throw new ForbiddenError('Workspace does not match the active session');

    rejectCallerIdentityHeaders(req);

    const suppliedHeaderWorkspace = req.get('x-workspace-id');
    if (suppliedHeaderWorkspace !== undefined && String(suppliedHeaderWorkspace).trim() !== targetWorkspace) {
      throw new ForbiddenError('Caller-supplied workspace does not match the active session');
    }
    if (req.query && Object.prototype.hasOwnProperty.call(req.query, 'workspace_id')) {
      throw new ForbiddenError('Caller-supplied workspace is not accepted');
    }
    if (req.body && typeof req.body === 'object' && Object.prototype.hasOwnProperty.call(req.body, 'workspace_id')) {
      throw new ForbiddenError('Caller-supplied workspace is not accepted');
    }

    req.inspectionWorkspaceId = targetWorkspace;
    return next();
  } catch (err) {
    return next(err);
  }
}

function requireInspectionActivated(_req, res, next) {
  if (!config.inspection.enabled) {
    return inspectionError(
      res,
      503,
      'INSPECTION_NOT_ACTIVATED',
      'The inspection adapter is not activated; the backend contract is pending merge',
    );
  }
  return next();
}

async function enforceInspectionRateLimit(req, res, next) {
  try {
    const result = await consumeInspectionRead({
      principalId: req.user.sub,
      workspaceId: req.inspectionWorkspaceId,
    });
    if (!result.allowed) {
      res.setHeader('Retry-After', String(result.retryAfter));
      return inspectionError(res, 429, 'INSPECTION_RATE_LIMITED', 'Inspection read rate limit exceeded');
    }
    return next();
  } catch (err) {
    if (err instanceof InspectionRateLimitUnavailable) {
      logger.warn('inspection_rate_limiter_unavailable', { requestId: req.requestId, reason: err.reason });
      return inspectionError(res, 503, 'INSPECTION_RATE_LIMITER_UNAVAILABLE', 'Inspection rate limiter is unavailable');
    }
    return next(err);
  }
}

function parseBoundedInteger(raw, fallback, min, max, field) {
  if (raw === undefined) return fallback;
  if (typeof raw !== 'string' || !/^\d{1,6}$/.test(raw)) {
    throw new BadRequestError(`${field} must be an integer between ${min} and ${max}`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new BadRequestError(`${field} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function parsePagination(req, { allowQuery = true } = {}) {
  const keys = Object.keys(req.query || {});
  if (!allowQuery && keys.length) throw new BadRequestError('This inspection endpoint does not accept query parameters');
  for (const key of keys) {
    if (key !== 'limit' && key !== 'offset') throw new BadRequestError(`Unsupported query parameter: ${key}`);
  }
  return {
    limit: parseBoundedInteger(req.query.limit, DEFAULT_LIMIT, 1, MAX_LIMIT, 'limit'),
    offset: parseBoundedInteger(req.query.offset, 0, 0, MAX_OFFSET, 'offset'),
  };
}

function safeProvenanceHeader(headers, name) {
  const raw = headers?.[name];
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  return SAFE_HEADER_VALUE.test(value) ? value : null;
}

function applyUpstreamProvenance(req, res, headers) {
  const correlation = safeProvenanceHeader(headers, 'x-correlation-id');
  if (correlation) res.setHeader('X-Correlation-ID', correlation);
  const stage = safeProvenanceHeader(headers, 'x-inspection-stage');
  if (stage === 'stage1_read_only') res.setHeader('X-Inspection-Stage', 'stage1_read_only');
}

function mapUpstreamFailure(err) {
  const cause = String(err?.details?.cause || err?.cause || '').toLowerCase();
  if (cause.includes('maxcontentlength') || cause.includes('maxbodylength')) {
    return new AppError('Inspection upstream response exceeded the gateway size limit', {
      status: 502,
      code: 'INSPECTION_UPSTREAM_TOO_LARGE',
    });
  }
  if (cause.includes('timeout') || cause.includes('econnaborted') || cause.includes('etimedout') || cause.includes('socket hang up')) {
    return new AppError('Inspection upstream timed out', { status: 504, code: 'INSPECTION_UPSTREAM_TIMEOUT' });
  }

  const upstreamStatus = Number(err?.details?.status);
  if (upstreamStatus === 503) {
    return new AppError('Inspection backend is unavailable', { status: 503, code: 'INSPECTION_BACKEND_UNAVAILABLE' });
  }
  if (Number.isInteger(upstreamStatus) && upstreamStatus >= 500) {
    return new AppError('Inspection upstream failed', { status: 502, code: 'INSPECTION_UPSTREAM_ERROR' });
  }
  return new AppError('Inspection upstream is unavailable', { status: 502, code: 'INSPECTION_UPSTREAM_UNAVAILABLE' });
}

function respondUpstreamStatus(req, res, result) {
  const status = Number(result.status);
  if (status === 429) {
    const upstreamRetryAfter = safeProvenanceHeader(result.headers, 'retry-after');
    res.setHeader('Retry-After', /^\d{1,4}$/.test(upstreamRetryAfter || '') ? upstreamRetryAfter : '60');
    return inspectionError(res, 429, 'INSPECTION_RATE_LIMITED', 'Inspection upstream rate limit exceeded');
  }
  if (status === 404) {
    // The backend route may not be mounted yet while its PR is unmerged.
    return inspectionError(res, 503, 'INSPECTION_BACKEND_UNAVAILABLE', 'Inspection backend is unavailable');
  }
  if (status === 401 || status === 403) {
    logger.warn('inspection_upstream_identity_rejected', { requestId: req.requestId, status });
    return inspectionError(res, 502, 'INSPECTION_UPSTREAM_AUTH_FAILED', 'Inspection upstream rejected the gateway identity context');
  }
  if (status === 400) {
    return inspectionError(res, 502, 'INSPECTION_UPSTREAM_REJECTED', 'Inspection upstream rejected the gateway request');
  }
  return inspectionError(res, 502, 'INSPECTION_UPSTREAM_ERROR', 'Inspection upstream failed');
}

async function forwardInspection(req, res, next, { collection, query }) {
  const workspaceId = req.inspectionWorkspaceId;
  const upstreamPath = `${UPSTREAM_PREFIX}/${encodeURIComponent(workspaceId)}/${collection}`;
  const logPath = `${UPSTREAM_PREFIX}/{workspace_id}/${collection}`;

  let result;
  try {
    result = await pythonClient.callPython({
      method: 'GET',
      path: upstreamPath,
      logPath,
      query,
      requestId: req.requestId,
      timeout: config.inspection.upstreamTimeoutMs,
      maxContentLength: config.inspection.maxResponseBytes,
      maxBodyLength: 1024,
      // A trusted backend should not redirect. Refuse redirects so the signed
      // human context can never be replayed to a different host.
      maxRedirects: 0,
      traceparent: req.trace?.traceparent,
      // Workspace selection is gateway-owned. Identity travels only in the
      // signed human-context envelope below, never as trusted X-User-* headers.
      user: { __requestWorkspaceId: workspaceId },
      gatewayContext: {
        actorId: req.user.sub,
        actorRole: req.user.role,
        workspaceId,
        requestId: req.requestId,
      },
    });
  } catch (err) {
    return next(mapUpstreamFailure(err));
  }

  applyUpstreamProvenance(req, res, result.headers);

  if (Number(result.status) !== 200) return respondUpstreamStatus(req, res, result);

  const contentType = String(result.headers?.['content-type'] || '').toLowerCase();
  if (!contentType.includes('application/json')) {
    logger.warn('inspection_upstream_contract_rejected', { requestId: req.requestId, collection, reason: 'content_type' });
    return next(new AppError('Inspection upstream response did not match the contract', {
      status: 502,
      code: 'INSPECTION_UPSTREAM_SCHEMA_INVALID',
    }));
  }

  let payload;
  try {
    payload = collection === 'sources'
      ? validateSourcesPayload(result.data, { workspaceId })
      : validateCollectionPayload(result.data, {
        collection,
        workspaceId,
        limit: query.limit,
        offset: query.offset,
      });
  } catch (err) {
    if (err instanceof InspectionContractError) {
      logger.warn('inspection_upstream_contract_rejected', {
        requestId: req.requestId,
        collection,
        reason: err.reason,
      });
      return next(new AppError('Inspection upstream response did not match the contract', {
        status: 502,
        code: 'INSPECTION_UPSTREAM_SCHEMA_INVALID',
      }));
    }
    return next(err);
  }

  const serialized = JSON.stringify(payload);
  if (Buffer.byteLength(serialized, 'utf8') > config.inspection.maxResponseBytes) {
    logger.warn('inspection_upstream_response_too_large', { requestId: req.requestId, collection });
    return next(new AppError('Inspection upstream response exceeded the gateway size limit', {
      status: 502,
      code: 'INSPECTION_UPSTREAM_TOO_LARGE',
    }));
  }

  if (!res.getHeader('X-Correlation-ID') && req.requestId) res.setHeader('X-Correlation-ID', req.requestId);
  return res.status(200).type('application/json').send(serialized);
}

const readGuards = [
  requireAuth,
  requireInspectionSession,
  requireInspectionActivated,
  enforceInspectionRateLimit,
];

function collectionHandler(collection) {
  return (req, res, next) => {
    try {
      const { limit, offset } = parsePagination(req);
      return forwardInspection(req, res, next, { collection, query: { limit, offset } });
    } catch (err) {
      return next(err);
    }
  };
}

router.get('/workspace/:workspaceId/sources', ...readGuards, (req, res, next) => {
  try {
    parsePagination(req, { allowQuery: false });
    return forwardInspection(req, res, next, { collection: 'sources', query: {} });
  } catch (err) {
    return next(err);
  }
});

// Exact Stage 1 collection allowlist. Every route is written explicitly so a
// static review can confirm the surface. Unknown collections fall through to
// the gateway 404; no catch-all proxy exists.
router.get('/workspace/:workspaceId/decisions', ...readGuards, collectionHandler('decisions'));
router.get('/workspace/:workspaceId/executions', ...readGuards, collectionHandler('executions'));
router.get('/workspace/:workspaceId/action-intents', ...readGuards, collectionHandler('action-intents'));
router.get('/workspace/:workspaceId/agents', ...readGuards, collectionHandler('agents'));
router.get('/workspace/:workspaceId/runs', ...readGuards, collectionHandler('runs'));

// Close the namespace. An unmatched inspection path is a 404 and must never
// fall through to the generic BFF or any other broader proxy.
router.use((_req, res) => inspectionError(res, 404, 'INSPECTION_ROUTE_NOT_FOUND', 'Inspection route not found'));

module.exports = router;
