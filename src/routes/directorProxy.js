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

/**
 * Director Proxy — forwards /director/* to Python backend.
 * Python mounts Director at /director/*.
 *
 * Authorization (defense-in-depth):
 *   - All methods: requireAuth + requireWorkspace
 *   - Reads (GET/HEAD): min role viewer + control.read (or *)
 *   - Mutations (POST/PUT/PATCH/DELETE): min role operator + control.write (or *)
 */
router.use(requireAuth);
router.use(requireWorkspace);

function assertDirectorAccess(req) {
  const mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method);
  const supervisorReconciliationRoute = req.method === 'POST'
    && /^\/supervision\/cycles\/[^/]+\/reconcile$/.test(req.path);
  const strategicPlanRevisionRoute = req.method === 'PATCH'
    && /^\/strategic-plans\/[^/]+\/revise$/.test(req.path);
  const cognitionAuthorityReadRoute = req.method === 'GET'
    && req.path === '/platform/cognition/authority';
  const cognitionAuthorityModeRoute = req.method === 'POST'
    && req.path === '/platform/cognition/authority/mode';
  const cognitionAuthorityRoute = cognitionAuthorityReadRoute || cognitionAuthorityModeRoute;
  const workspaceAdmissionPolicyRoute = req.path === '/workspace/admission-policy';
  const workloadIdentityProvisionRoute = req.method === 'POST' && req.path === '/workload/identities/director';
  const workloadSwarmAuthorityRoute = req.method === 'POST' && req.path === '/workload/identities/director/swarm-authority';
  const engineeringWorkerIdentityProvisionRoute = req.method === 'POST' && req.path === '/workload/identities/engineering-worker';
  const engineeringWorkerIdentityActivationRoute = req.method === 'POST'
    && /^\/workload\/identities\/engineering-worker\/[^/]+\/activate$/.test(req.path);
  const workloadKeyEnrollmentRoute = req.method === 'POST' && req.path === '/workload/keys';
  const runtimeKeyEnrollmentRoute = req.method === 'POST' && req.path === '/workload/runtime-key/enroll-and-verify';
  const workloadSessionRenewalRoute = req.method === 'POST' && req.path === '/workload/sessions/renew';
  const workloadAdminMutationRoute = workloadIdentityProvisionRoute
    || workloadSwarmAuthorityRoute
    || engineeringWorkerIdentityProvisionRoute
    || engineeringWorkerIdentityActivationRoute
    || workloadKeyEnrollmentRoute
    || runtimeKeyEnrollmentRoute
    || workloadSessionRenewalRoute;
  const workloadNonceRoute = req.method === 'POST' && req.path === '/workload/nonce';
  const isPlatformSuperAdmin = req.user?.principalType === 'human'
    && req.user?.platformRole === 'super_admin';
  if ((supervisorReconciliationRoute || strategicPlanRevisionRoute || cognitionAuthorityRoute) && !isPlatformSuperAdmin) {
    throw new ForbiddenError(
      strategicPlanRevisionRoute
        ? 'Director strategic plan revision requires a human platform Super Admin'
        : cognitionAuthorityRoute
          ? 'Director cognition authority requires a human platform Super Admin'
          : 'Persistent Director reconciliation requires a human platform Super Admin'
    );
  }
  const minRole = mutating ? ((workspaceAdmissionPolicyRoute || workloadAdminMutationRoute || workloadNonceRoute) ? 'admin' : 'operator') : 'viewer';
  const runtimeRoute = req.path.startsWith('/missions/') && req.path.includes('/orchestration/');
  const workspaceMissionIndexRoute = req.path === '/missions';
  const missionReadRoute = runtimeRoute || workspaceMissionIndexRoute;
  const requiredScopes = missionReadRoute
    ? (mutating ? ['control.write', 'director.write'] : ['control.read', 'director.read'])
    : (mutating ? ['control.write'] : ['control.read']);

  if (!isPlatformSuperAdmin && !roleAtLeast(req.user?.role, minRole)) {
    throw new ForbiddenError(
      `Director ${mutating ? 'mutation' : 'read'} requires role >= ${minRole}`
    );
  }
  if (!hasScopes(req.user, requiredScopes)) {
    throw new ForbiddenError(
      `Director ${mutating ? 'mutation' : 'read'} requires scope ${requiredScopes.join(' or ')}`
    );
  }
}

router.all('/*', async (req, res, next) => {
  try {
    assertDirectorAccess(req);
    const runtimeRoute = req.path.startsWith('/missions/') && req.path.includes('/orchestration/');
    const workspaceMissionIndexRoute = req.path === '/missions';
    const supervisorReconciliationRoute = req.method === 'POST'
      && /^\/supervision\/cycles\/[^/]+\/reconcile$/.test(req.path);
    const strategicPlanRevisionRoute = req.method === 'PATCH'
      && /^\/strategic-plans\/[^/]+\/revise$/.test(req.path);
    const cognitionAuthorityReadRoute = req.method === 'GET'
      && req.path === '/platform/cognition/authority';
    const cognitionAuthorityModeRoute = req.method === 'POST'
      && req.path === '/platform/cognition/authority/mode';
    const cognitionAuthorityRoute = cognitionAuthorityReadRoute || cognitionAuthorityModeRoute;
    const workspaceAdmissionPolicyRoute = req.path === '/workspace/admission-policy';
    const workloadIdentityProvisionRoute = req.method === 'POST' && req.path === '/workload/identities/director';
    const workloadSwarmAuthorityRoute = req.method === 'POST' && req.path === '/workload/identities/director/swarm-authority';
    const engineeringWorkerIdentityProvisionRoute = req.method === 'POST' && req.path === '/workload/identities/engineering-worker';
    const engineeringWorkerIdentityActivationRoute = req.method === 'POST'
      && /^\/workload\/identities\/engineering-worker\/[^/]+\/activate$/.test(req.path);
    const workloadKeyEnrollmentRoute = req.method === 'POST' && req.path === '/workload/keys';
    const runtimeKeyEnrollmentRoute = req.method === 'POST' && req.path === '/workload/runtime-key/enroll-and-verify';
    const workloadSessionRenewalRoute = req.method === 'POST' && req.path === '/workload/sessions/renew';
    const workloadNonceRoute = req.method === 'POST' && req.path === '/workload/nonce';
    const governedTaskDecisionRoute = req.path.startsWith('/tasks/') && (req.path.endsWith('/approve') || req.path.endsWith('/reject')) && req.path.split('/').length === 4;
    if (
      ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)
      && (runtimeRoute || governedTaskDecisionRoute)
    ) {
      return res.status(409).json({
        error: {
          code: 'DIRECTOR_RUNTIME_COMMAND_GATEWAY_REQUIRED',
          message: 'Mission assignment, execution, approval, and rejection must use durable KCPG command transactions',
        },
      });
    }

    const targetPath = `/director${req.originalUrl.replace(/^\/director/, '')}`;
    const pythonBaseUrl = config.python.baseUrl;
    const pythonServiceToken = config.python.serviceToken;

    if (!pythonBaseUrl || !pythonServiceToken) {
      return res.status(500).json({
        error: {
          code: 'DIRECTOR_PROXY_NOT_CONFIGURED',
          message: 'Python backend not configured',
        },
      });
    }

    const headers = {
      Authorization: `Bearer ${pythonServiceToken}`,
      'Content-Type': 'application/json',
      'X-Request-Id': req.requestId || '',
      'X-Correlation-ID': req.requestId || '',
    };

    if (req.user?.sub) headers['X-User-Id'] = String(req.user.sub);
    if (req.user?.role) headers['X-User-Role'] = String(req.user.role);
    if (req.workspaceId) headers['X-Workspace-ID'] = String(req.workspaceId);
    // /workload/nonce is the initial key-possession challenge. It must be
    // reachable before a workload token exists; the backend binds the nonce
    // to an already-enrolled key/session and the signed human workspace.
    // Mission runtime and protected identity/admission routes require a signed
    // human actor envelope. The Python service token authenticates KCPG as a
    // machine; this HMAC binds the authenticated actor and platform role.
    if (runtimeRoute || workspaceMissionIndexRoute || supervisorReconciliationRoute || strategicPlanRevisionRoute || cognitionAuthorityRoute || workspaceAdmissionPolicyRoute || workloadIdentityProvisionRoute || workloadSwarmAuthorityRoute || engineeringWorkerIdentityProvisionRoute || engineeringWorkerIdentityActivationRoute || workloadKeyEnrollmentRoute || runtimeKeyEnrollmentRoute || workloadNonceRoute || workloadSessionRenewalRoute) {
      const secret = config.python.contextSigningSecret;
      if (!secret || secret.length < 32) {
        return res.status(503).json({
          error: {
            code: 'DIRECTOR_CONTEXT_SIGNING_NOT_CONFIGURED',
            message: 'Signed KCPG actor context is required for this protected Director route',
          },
        });
      }
      const timestamp = String(Date.now());
      const actorId = String(req.user?.sub || '');
      const actorRole = String(req.user?.role || 'viewer').toLowerCase();
      const requestedPlatformRole = String(req.user?.platformRole || '').toLowerCase();
      // Python accepts only the explicit super_admin platform claim. Preserve
      // the legacy five-field signature for ordinary workspace/mission actors,
      // including platform operators, so existing mission authorization is unchanged.
      const platformRole = requestedPlatformRole === 'super_admin' ? 'super_admin' : '';
      const workspaceId = String(req.workspaceId || '');
      const contextRequestId = String(req.requestId || crypto.randomUUID());
      if (!actorId || !workspaceId || !['viewer', 'operator', 'admin', 'owner'].includes(actorRole)
        || ((supervisorReconciliationRoute || strategicPlanRevisionRoute || cognitionAuthorityRoute) && platformRole !== 'super_admin')) {
        return res.status(403).json({ error: { code: 'DIRECTOR_CONTEXT_INCOMPLETE', message: 'A valid signed human platform operator context is required' } });
      }
      const canonicalParts = [timestamp, contextRequestId, workspaceId, actorId, actorRole];
      const canonical = (platformRole ? [...canonicalParts, platformRole] : canonicalParts).join('|');
      headers['X-KCPG-Context-Timestamp'] = timestamp;
      headers['X-KCPG-Context-Request-ID'] = contextRequestId;
      headers['X-KCPG-Context-Workspace-ID'] = workspaceId;
      headers['X-KCPG-Context-Actor-ID'] = actorId;
      headers['X-KCPG-Context-Actor-Role'] = actorRole;
      if (platformRole) headers['X-KCPG-Context-Platform-Role'] = platformRole;
      headers['X-KCPG-Context-Signature'] = crypto.createHmac('sha256', secret).update(canonical).digest('hex');
      headers['X-Correlation-ID'] = contextRequestId;
    }

    const response = await axios({
      method: req.method,
      url: `${pythonBaseUrl}${targetPath}`,
      params: req.query,
      data: ['POST', 'PUT', 'PATCH'].includes(req.method) ? req.body : undefined,
      headers,
      validateStatus: () => true,
      timeout: 30_000,
    });

    // An upstream 401 is not sufficient evidence that the KCPG service
    // credential was rejected. Workload endpoints also return 401 for
    // caller-specific failures (for example, an invalid/expired workload
    // session or key-possession proof). Preserve the Director's structured
    // error so the client can distinguish those cases. Never log credentials
    // or proof material here.
    if (response.status === 401) {
      const upstreamErrorCode = typeof response.data?.error?.code === 'string'
        ? response.data.error.code.slice(0, 120)
        : null;
      logger.warn('director_upstream_unauthorized', {
        path: req.originalUrl,
        requestId: req.requestId || null,
        upstreamErrorCode,
      });
    }

    res.status(response.status);
    if (response.headers['content-type']?.includes('application/json')) {
      res.json(response.data);
    } else {
      res.send(response.data);
    }
  } catch (err) {
    if (err instanceof ForbiddenError) return next(err);
    logger.error('director_proxy_failed', { message: err.message, path: req.originalUrl });
    next(err);
  }
});

module.exports = router;
