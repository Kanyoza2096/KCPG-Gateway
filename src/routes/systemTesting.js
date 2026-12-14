'use strict';

const express = require('express');
const axios = require('axios');
const crypto = require('crypto');
const config = require('../config');
const { requireAuth, requireWorkspace } = require('../middleware/auth');
const { roleAtLeast, hasScopes } = require('../contracts/commands');
const { ForbiddenError } = require('../utils/errors');
const logger = require('../utils/logger');

const router = express.Router();
router.use(requireAuth);
router.use(requireWorkspace);

// This BFF exposes read-only diagnostics plus one narrowly-scoped operator
// action: enqueue a read-only whole-KDO run. Execution, recovery, cancellation,
// certification and schedule mutation remain unavailable through the browser gateway.
const ALLOWED = new Map([
  ['GET /catalog', '/catalog'],
  ['GET /health', '/health'],
  ['POST /diagnostics', '/diagnostics'],
  ['POST /director/advisory', '/director/advisory'],
  ['GET /integrations', '/integrations'],
  ['POST /integrations/probe', '/integrations/probe'],
  ['GET /runs', '/runs'],
  ['GET /readiness', '/readiness'],
  ['GET /schedules', '/schedules'],
  ['GET /worker', '/worker'],
  ['POST /runs', '/runs'],
  ['GET /evidence', '/evidence'],
]);

router.all('/*', async (req, res, next) => {
  try {
    const targetPath = ALLOWED.get(`${req.method} ${req.path}`);
    if (!targetPath) {
      return res.status(404).json({
        error: { code: 'SYSTEM_TESTING_ROUTE_NOT_ALLOWLISTED', message: 'System testing route not allowlisted' },
      });
    }
    const isEnqueue = req.method === 'POST' && targetPath === '/runs';
    if (isEnqueue) {
      if (!roleAtLeast(req.user?.role, 'operator') || !hasScopes(req.user, ['control.write'])) {
        throw new ForbiddenError('Enqueueing a system test run requires operator role and control.write scope');
      }
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      if (body.suite !== 'whole_kdo' || body.mode !== 'read_only'
          || Object.keys(body).some((key) => !['suite', 'mode'].includes(key))) {
        return res.status(400).json({
          error: { code: 'SYSTEM_TESTING_RUN_REQUEST_INVALID', message: 'Only read-only whole-KDO runs can be enqueued from the command center' },
        });
      }
    } else if (!roleAtLeast(req.user?.role, 'viewer') || !hasScopes(req.user, ['control.read'])) {
      throw new ForbiddenError('System testing diagnostics require viewer role and control.read scope');
    }
    const pythonBaseUrl = config.python.baseUrl;
    const pythonServiceToken = config.python.serviceToken;
    const secret = config.python.contextSigningSecret;
    if (!pythonBaseUrl || !pythonServiceToken || !secret || secret.length < 32) {
      return res.status(503).json({
        error: { code: 'SYSTEM_TESTING_PROXY_NOT_CONFIGURED', message: 'Trusted backend context is not configured' },
      });
    }

    const actorId = String(req.user?.sub || '');
    const actorRole = String(req.user?.role || 'viewer').toLowerCase();
    const workspaceId = String(req.workspaceId || '');
    if (!actorId || !workspaceId || !['viewer', 'operator', 'admin', 'owner'].includes(actorRole)) {
      return res.status(403).json({
        error: { code: 'SYSTEM_TESTING_CONTEXT_INCOMPLETE', message: 'Authenticated human workspace context is required' },
      });
    }

    const timestamp = String(Date.now());
    const requestId = String(req.requestId || crypto.randomUUID());
    const platformRole = String(req.user?.platformRole || '').toLowerCase() === 'super_admin'
      ? 'super_admin'
      : '';
    const canonicalParts = [timestamp, requestId, workspaceId, actorId, actorRole];
    const canonical = (platformRole ? [...canonicalParts, platformRole] : canonicalParts).join('|');
    const headers = {
      Authorization: `Bearer ${pythonServiceToken}`,
      'Content-Type': 'application/json',
      'X-Request-Id': requestId,
      'X-Correlation-ID': requestId,
      'X-Workspace-ID': workspaceId,
      'X-KCPG-Context-Timestamp': timestamp,
      'X-KCPG-Context-Request-ID': requestId,
      'X-KCPG-Context-Workspace-ID': workspaceId,
      'X-KCPG-Context-Actor-ID': actorId,
      'X-KCPG-Context-Actor-Role': actorRole,
      'X-KCPG-Context-Platform-Role': platformRole,
      'X-KCPG-Context-Signature': crypto.createHmac('sha256', secret).update(canonical).digest('hex'),
    };

    const response = await axios({
      method: req.method,
      url: `${pythonBaseUrl}/api/v1/kdo/system-testing${targetPath}`,
      params: req.query,
      data: isEnqueue ? {
        suite: 'whole_kdo',
        mode: 'read_only',
        max_attempts: 3,
        idempotency_key: `command-center:${requestId}`,
      } : (req.method === 'POST' ? {} : undefined),
      headers,
      validateStatus: () => true,
      timeout: 10_000,
      maxContentLength: 64 * 1024,
      maxBodyLength: 1024,
    });
    res.status(response.status);
    return res.json(response.data);
  } catch (err) {
    if (err instanceof ForbiddenError) return next(err);
    logger.error('system_testing_proxy_failed', {
      message: err.message,
      path: req.originalUrl,
      requestId: req.requestId || null,
    });
    return next(err);
  }
});

module.exports = router;
