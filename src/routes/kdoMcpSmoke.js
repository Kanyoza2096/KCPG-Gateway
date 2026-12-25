'use strict';

const express = require('express');
const { requireAuth, requireWorkspace } = require('../middleware/auth');
const logger = require('../utils/logger');
const {
  rejectCallerAuthority,
  requireOperatorMcpSession,
  requireBridgeReady,
  enforceKdoMcpRateLimit,
  resolveTrustedTenant,
  writeMcpError,
} = require('../services/kdoMcpGuards');
const { runKdoMcpSmoke } = require('../services/kdoMcpSmokeTest');

const router = express.Router();

const BRIDGE_MARKER = 'read-only-v1';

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

function applySmokeHeaders(res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('X-KCPG-KDO-MCP-Bridge', BRIDGE_MARKER);
  appendVary(res, ['Authorization', 'Cookie']);
}

function hasSuppliedBody(req) {
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > 0) return true;

  // A chunked request has no Content-Length and, for non-JSON content types,
  // express.json() leaves req.body as an empty object. Any Transfer-Encoding is
  // therefore treated as a supplied body: this endpoint accepts no bytes.
  if (req.headers['transfer-encoding'] !== undefined) return true;

  const body = req.body;
  if (body === undefined || body === null) return false;
  // Any parsed array (including []), primitive or non-empty object is a
  // supplied body. A bodyless request is represented as an empty plain object.
  if (Array.isArray(body)) return true;
  if (typeof body !== 'object') return true;
  return Object.keys(body).length > 0;
}

function rejectRequestBody(req, res, next) {
  if (hasSuppliedBody(req)) {
    return writeMcpError(res, 400, 'KDO_MCP_SMOKE_BODY_NOT_ACCEPTED', 'The KDO MCP smoke test does not accept a request body');
  }
  return next();
}

router.use((_req, res, next) => {
  applySmokeHeaders(res);
  next();
});

// POST-only, operator-triggered diagnostic. It never runs on startup, deploy
// or a schedule.
router.use((req, res, next) => {
  if (req.method === 'POST') return next();
  res.setHeader('Allow', 'POST');
  return writeMcpError(res, 405, 'KDO_MCP_SMOKE_METHOD_NOT_ALLOWED', 'The KDO MCP smoke test is POST-only');
});

router.use(rejectCallerAuthority);
router.use(requireAuth);
router.use(requireWorkspace);
router.use(requireOperatorMcpSession);
router.use(requireBridgeReady);
router.use(enforceKdoMcpRateLimit);
router.use(resolveTrustedTenant);
router.use(rejectRequestBody);

router.post('/', async (req, res) => {
  const requestId = req.requestId || null;
  const workspaceId = req.kdoMcpWorkspaceId;
  const actorId = req.kdoMcpActorId;

  logger.info('kdo_mcp_smoke_started', { requestId, actorId, workspaceId });

  let report;
  try {
    report = await runKdoMcpSmoke({
      tenantId: req.kdoMcpTenantId,
      workspaceId,
      actorId,
      requestId,
    });
  } catch (err) {
    logger.error('kdo_mcp_smoke_failed', {
      requestId,
      workspaceId,
      errorType: err?.name || 'Error',
    });
    return writeMcpError(res, 502, 'KDO_MCP_SMOKE_FAILED', 'The KDO MCP smoke test failed');
  }

  logger.info('kdo_mcp_smoke_completed', {
    requestId,
    actorId,
    workspaceId,
    ok: report.ok,
    transportOk: report.transportOk,
    protocolVersion: report.protocolVersion,
    toolCount: report.toolCount,
    initializeOk: report.steps.initialize.ok,
    toolsListOk: report.steps.toolsList.ok,
    healthOk: report.steps.health.ok,
    healthStatus: report.health.status,
    healthState: report.health.state,
    elapsedMs: report.elapsedMs,
  });

  return res.status(200).json({
    ok: report.ok,
    transportOk: report.transportOk,
    readOnly: true,
    workspaceId,
    protocolVersion: report.protocolVersion,
    expectedProtocolVersion: report.expectedProtocolVersion,
    toolCount: report.toolCount,
    tools: report.tools,
    health: report.health,
    steps: report.steps,
    elapsedMs: report.elapsedMs,
    requestId,
  });
});

// Close the namespace so an unmatched smoke path can never fall through to the
// system-testing BFF or a broader proxy.
router.use((_req, res) => writeMcpError(res, 404, 'KDO_MCP_SMOKE_ROUTE_NOT_FOUND', 'KDO MCP smoke route not found'));

module.exports = router;
