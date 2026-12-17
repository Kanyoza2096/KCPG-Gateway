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
 *   - Workspace mission reads (GET/HEAD): min role viewer + control.read and director.read
 *   - Mutations (POST/PUT/PATCH/DELETE): min role operator + control.write (or *)
 */
// The Director's self-renewal client is a server-to-server caller. Its two
// exact renewal endpoints authenticate the KCPG service credential and verify
// the registered public key/one-time DPoP proof in the Python backend. Do not
// require or synthesize a browser identity for this transport.
function isDirectorSessionRenewalTransport(req) {
  const path = normalizeClassificationPath(req.path);
  return req.method === 'POST' && (
    path === '/workload/session-renewal-nonce'
    || path === '/workload/session-renewal'
  );
}

router.use((req, res, next) => (
  isDirectorSessionRenewalTransport(req) ? next() : requireAuth(req, res, next)
));
router.use((req, res, next) => (
  isDirectorSessionRenewalTransport(req) ? next() : requireWorkspace(req, res, next)
));

// Backend workspace-scoped mission reads. Keep this list exact: an unknown
// mission subpath must not inherit the privileged signed workspace identity.
// Source: services/director/api.py and the backend Director workload identity
// route authority map.
const SAFE_RESOURCE_ID = '[A-Za-z0-9_-]{1,128}';
const WORKSPACE_MISSION_READ_PATTERNS = Object.freeze([
  /^\/missions$/,
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/control$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/health$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/timeline$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/partial-result$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/recovery$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/cost$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/scope-audit$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/worker-waves$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/worker-waves/${SAFE_RESOURCE_ID}$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/tasks/${SAFE_RESOURCE_ID}/evidence$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/collaboration$`),
]);

function isWorkspaceMissionReadPath(path) {
  return WORKSPACE_MISSION_READ_PATTERNS.some((pattern) => pattern.test(path));
}

function normalizeClassificationPath(path) {
  // Express preserves percent-encoded separators in req.path while the Python
  // ASGI router decodes them. Classify the decoded form so an encoded slash
  // cannot evade a route-specific authorization or mutation gate.
  return path.replace(/%2f/ig, '/').replace(/%5c/ig, '/');
}

function classifyDirectorRoute(req) {
  const path = normalizeClassificationPath(req.path);
  const mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method);
  const readMethod = req.method === 'GET' || req.method === 'HEAD';
  const supervisorReconciliation = req.method === 'POST'
    && /^\/supervision\/cycles\/[^/]+\/reconcile$/.test(path);
  const strategicPlanRevision = req.method === 'PATCH'
    && /^\/strategic-plans\/[^/]+\/revise$/.test(path);
  const cognitionAuthorityRead = req.method === 'GET'
    && path === '/platform/cognition/authority';
  const cognitionAuthorityMode = req.method === 'POST'
    && path === '/platform/cognition/authority/mode';
  const cognitionAuthority = cognitionAuthorityRead || cognitionAuthorityMode;
  const workspaceAdmissionPolicy = path === '/workspace/admission-policy';
  const workloadIdentityProvision = req.method === 'POST' && path === '/workload/identities/director';
  const workloadSwarmAuthority = req.method === 'POST' && path === '/workload/identities/director/swarm-authority';
  const workloadPublishHandoffAuthority = req.method === 'POST' && path === '/workload/identities/director/publish-handoff-authority';
  const engineeringWorkerIdentityProvision = req.method === 'POST' && path === '/workload/identities/engineering-worker';
  const engineeringWorkerIdentityActivation = req.method === 'POST'
    && /^\/workload\/identities\/engineering-worker\/[^/]+\/activate$/.test(path);
  const workloadKeyEnrollment = req.method === 'POST' && path === '/workload/keys';
  const runtimeKeyEnrollment = req.method === 'POST' && path === '/workload/runtime-key/enroll-and-verify';
  const workloadSessionRenewal = req.method === 'POST' && path === '/workload/sessions/renew';
  // Operator-only renewal health check. The backend gates it on
  // _human_workspace_operator, so it needs the same verified admin envelope as
  // /workload/sessions/renew; an unsigned forward looks like a machine caller.
  const workloadSessionProbe = req.method === 'POST' && path === '/workload/session-renewal-probe';
  const workloadSessionTransport = req.method === 'POST' && (
    path === '/workload/session-renewal-nonce'
    || path === '/workload/session-renewal'
  );
  const workloadAdminMutation = workloadIdentityProvision
    || workloadSwarmAuthority
    || workloadPublishHandoffAuthority
    || engineeringWorkerIdentityProvision
    || engineeringWorkerIdentityActivation
    || workloadKeyEnrollment
    || runtimeKeyEnrollment
    || workloadSessionRenewal
    || workloadSessionProbe;
  const workloadNonce = req.method === 'POST' && path === '/workload/nonce';
  const governedTaskDecision = path.startsWith('/tasks/')
    && (path.endsWith('/approve') || path.endsWith('/reject'))
    && path.split('/').length === 4;
  // Mutation detection stays deliberately broad so an unrecognized mission
  // orchestration path cannot reach the backend and bypass the durable KCPG
  // command transaction boundary.
  const missionRuntimePath = path.startsWith('/missions/') && path.includes('/orchestration/');
  // Workforce design and preview are POST for structured request bodies, but
  // they are strictly advisory: neither endpoint mutates mission state,
  // dispatches agents, nor grants execution authority. Keep this allowlist
  // exact so other orchestration POSTs remain behind durable KCPG commands.
  const advisoryWorkforceAssessment = req.method === 'POST' && [
    new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/workforce/design'use strict';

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
 *   - Workspace mission reads (GET/HEAD): min role viewer + control.read and director.read
 *   - Mutations (POST/PUT/PATCH/DELETE): min role operator + control.write (or *)
 */
// The Director's self-renewal client is a server-to-server caller. Its two
// exact renewal endpoints authenticate the KCPG service credential and verify
// the registered public key/one-time DPoP proof in the Python backend. Do not
// require or synthesize a browser identity for this transport.
function isDirectorSessionRenewalTransport(req) {
  const path = normalizeClassificationPath(req.path);
  return req.method === 'POST' && (
    path === '/workload/session-renewal-nonce'
    || path === '/workload/session-renewal'
  );
}

router.use((req, res, next) => (
  isDirectorSessionRenewalTransport(req) ? next() : requireAuth(req, res, next)
));
router.use((req, res, next) => (
  isDirectorSessionRenewalTransport(req) ? next() : requireWorkspace(req, res, next)
));

// Backend workspace-scoped mission reads. Keep this list exact: an unknown
// mission subpath must not inherit the privileged signed workspace identity.
// Source: services/director/api.py and the backend Director workload identity
// route authority map.
const SAFE_RESOURCE_ID = '[A-Za-z0-9_-]{1,128}';
const WORKSPACE_MISSION_READ_PATTERNS = Object.freeze([
  /^\/missions$/,
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/control$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/health$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/timeline$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/partial-result$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/recovery$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/cost$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/scope-audit$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/worker-waves$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/worker-waves/${SAFE_RESOURCE_ID}$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/tasks/${SAFE_RESOURCE_ID}/evidence$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/collaboration$`),
]);

function isWorkspaceMissionReadPath(path) {
  return WORKSPACE_MISSION_READ_PATTERNS.some((pattern) => pattern.test(path));
}

function normalizeClassificationPath(path) {
  // Express preserves percent-encoded separators in req.path while the Python
  // ASGI router decodes them. Classify the decoded form so an encoded slash
  // cannot evade a route-specific authorization or mutation gate.
  return path.replace(/%2f/ig, '/').replace(/%5c/ig, '/');
}

function classifyDirectorRoute(req) {
  const path = normalizeClassificationPath(req.path);
  const mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method);
  const readMethod = req.method === 'GET' || req.method === 'HEAD';
  const supervisorReconciliation = req.method === 'POST'
    && /^\/supervision\/cycles\/[^/]+\/reconcile$/.test(path);
  const strategicPlanRevision = req.method === 'PATCH'
    && /^\/strategic-plans\/[^/]+\/revise$/.test(path);
  const cognitionAuthorityRead = req.method === 'GET'
    && path === '/platform/cognition/authority';
  const cognitionAuthorityMode = req.method === 'POST'
    && path === '/platform/cognition/authority/mode';
  const cognitionAuthority = cognitionAuthorityRead || cognitionAuthorityMode;
  const workspaceAdmissionPolicy = path === '/workspace/admission-policy';
  const workloadIdentityProvision = req.method === 'POST' && path === '/workload/identities/director';
  const workloadSwarmAuthority = req.method === 'POST' && path === '/workload/identities/director/swarm-authority';
  const workloadPublishHandoffAuthority = req.method === 'POST' && path === '/workload/identities/director/publish-handoff-authority';
  const engineeringWorkerIdentityProvision = req.method === 'POST' && path === '/workload/identities/engineering-worker';
  const engineeringWorkerIdentityActivation = req.method === 'POST'
    && /^\/workload\/identities\/engineering-worker\/[^/]+\/activate$/.test(path);
  const workloadKeyEnrollment = req.method === 'POST' && path === '/workload/keys';
  const runtimeKeyEnrollment = req.method === 'POST' && path === '/workload/runtime-key/enroll-and-verify';
  const workloadSessionRenewal = req.method === 'POST' && path === '/workload/sessions/renew';
  // Operator-only renewal health check. The backend gates it on
  // _human_workspace_operator, so it needs the same verified admin envelope as
  // /workload/sessions/renew; an unsigned forward looks like a machine caller.
  const workloadSessionProbe = req.method === 'POST' && path === '/workload/session-renewal-probe';
  const workloadSessionTransport = req.method === 'POST' && (
    path === '/workload/session-renewal-nonce'
    || path === '/workload/session-renewal'
  );
  const workloadAdminMutation = workloadIdentityProvision
    || workloadSwarmAuthority
    || workloadPublishHandoffAuthority
    || engineeringWorkerIdentityProvision
    || engineeringWorkerIdentityActivation
    || workloadKeyEnrollment
    || runtimeKeyEnrollment
    || workloadSessionRenewal
    || workloadSessionProbe;
  const workloadNonce = req.method === 'POST' && path === '/workload/nonce';
  const governedTaskDecision = path.startsWith('/tasks/')
    && (path.endsWith('/approve') || path.endsWith('/reject'))
    && path.split('/').length === 4;
  // Mutation detection stays deliberately broad so an unrecognized mission
  // orchestration path cannot reach the backend and bypass the durable KCPG
  // command transaction boundary.
),
    new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/workforce/preview'use strict';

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
 *   - Workspace mission reads (GET/HEAD): min role viewer + control.read and director.read
 *   - Mutations (POST/PUT/PATCH/DELETE): min role operator + control.write (or *)
 */
// The Director's self-renewal client is a server-to-server caller. Its two
// exact renewal endpoints authenticate the KCPG service credential and verify
// the registered public key/one-time DPoP proof in the Python backend. Do not
// require or synthesize a browser identity for this transport.
function isDirectorSessionRenewalTransport(req) {
  const path = normalizeClassificationPath(req.path);
  return req.method === 'POST' && (
    path === '/workload/session-renewal-nonce'
    || path === '/workload/session-renewal'
  );
}

router.use((req, res, next) => (
  isDirectorSessionRenewalTransport(req) ? next() : requireAuth(req, res, next)
));
router.use((req, res, next) => (
  isDirectorSessionRenewalTransport(req) ? next() : requireWorkspace(req, res, next)
));

// Backend workspace-scoped mission reads. Keep this list exact: an unknown
// mission subpath must not inherit the privileged signed workspace identity.
// Source: services/director/api.py and the backend Director workload identity
// route authority map.
const SAFE_RESOURCE_ID = '[A-Za-z0-9_-]{1,128}';
const WORKSPACE_MISSION_READ_PATTERNS = Object.freeze([
  /^\/missions$/,
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/control$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/health$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/timeline$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/partial-result$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/recovery$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/cost$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/scope-audit$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/worker-waves$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/worker-waves/${SAFE_RESOURCE_ID}$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/tasks/${SAFE_RESOURCE_ID}/evidence$`),
  new RegExp(`^/missions/${SAFE_RESOURCE_ID}/orchestration/collaboration$`),
]);

function isWorkspaceMissionReadPath(path) {
  return WORKSPACE_MISSION_READ_PATTERNS.some((pattern) => pattern.test(path));
}

function normalizeClassificationPath(path) {
  // Express preserves percent-encoded separators in req.path while the Python
  // ASGI router decodes them. Classify the decoded form so an encoded slash
  // cannot evade a route-specific authorization or mutation gate.
  return path.replace(/%2f/ig, '/').replace(/%5c/ig, '/');
}

function classifyDirectorRoute(req) {
  const path = normalizeClassificationPath(req.path);
  const mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method);
  const readMethod = req.method === 'GET' || req.method === 'HEAD';
  const supervisorReconciliation = req.method === 'POST'
    && /^\/supervision\/cycles\/[^/]+\/reconcile$/.test(path);
  const strategicPlanRevision = req.method === 'PATCH'
    && /^\/strategic-plans\/[^/]+\/revise$/.test(path);
  const cognitionAuthorityRead = req.method === 'GET'
    && path === '/platform/cognition/authority';
  const cognitionAuthorityMode = req.method === 'POST'
    && path === '/platform/cognition/authority/mode';
  const cognitionAuthority = cognitionAuthorityRead || cognitionAuthorityMode;
  const workspaceAdmissionPolicy = path === '/workspace/admission-policy';
  const workloadIdentityProvision = req.method === 'POST' && path === '/workload/identities/director';
  const workloadSwarmAuthority = req.method === 'POST' && path === '/workload/identities/director/swarm-authority';
  const workloadPublishHandoffAuthority = req.method === 'POST' && path === '/workload/identities/director/publish-handoff-authority';
  const engineeringWorkerIdentityProvision = req.method === 'POST' && path === '/workload/identities/engineering-worker';
  const engineeringWorkerIdentityActivation = req.method === 'POST'
    && /^\/workload\/identities\/engineering-worker\/[^/]+\/activate$/.test(path);
  const workloadKeyEnrollment = req.method === 'POST' && path === '/workload/keys';
  const runtimeKeyEnrollment = req.method === 'POST' && path === '/workload/runtime-key/enroll-and-verify';
  const workloadSessionRenewal = req.method === 'POST' && path === '/workload/sessions/renew';
  // Operator-only renewal health check. The backend gates it on
  // _human_workspace_operator, so it needs the same verified admin envelope as
  // /workload/sessions/renew; an unsigned forward looks like a machine caller.
  const workloadSessionProbe = req.method === 'POST' && path === '/workload/session-renewal-probe';
  const workloadSessionTransport = req.method === 'POST' && (
    path === '/workload/session-renewal-nonce'
    || path === '/workload/session-renewal'
  );
  const workloadAdminMutation = workloadIdentityProvision
    || workloadSwarmAuthority
    || workloadPublishHandoffAuthority
    || engineeringWorkerIdentityProvision
    || engineeringWorkerIdentityActivation
    || workloadKeyEnrollment
    || runtimeKeyEnrollment
    || workloadSessionRenewal
    || workloadSessionProbe;
  const workloadNonce = req.method === 'POST' && path === '/workload/nonce';
  const governedTaskDecision = path.startsWith('/tasks/')
    && (path.endsWith('/approve') || path.endsWith('/reject'))
    && path.split('/').length === 4;
  // Mutation detection stays deliberately broad so an unrecognized mission
  // orchestration path cannot reach the backend and bypass the durable KCPG
  // command transaction boundary.
),
  ].some((pattern) => pattern.test(path));
  const workspaceMissionRead = readMethod && isWorkspaceMissionReadPath(path);
  const missionRuntimeMutation = mutating && missionRuntimePath && !advisoryWorkforceAssessment;
  const missionScoped = workspaceMissionRead || missionRuntimeMutation || advisoryWorkforceAssessment;

  return {
    mutating,
    advisoryWorkforceAssessment,
    supervisorReconciliation,
    strategicPlanRevision,
    cognitionAuthority,
    workspaceAdmissionPolicy,
    workloadAdminMutation,
    workloadSessionProbe,
    workloadSessionTransport,
    workloadNonce,
    governedTaskDecision,
    missionRuntimePath,
    missionScoped,
    isPlatformSuperAdmin: req.user?.principalType === 'human'
      && req.user?.platformRole === 'super_admin',
  };
}

function assertDirectorAccess(req) {
  const route = classifyDirectorRoute(req);
  // Only the two exact POST renewal transport endpoints may use the
  // service-to-service path; their backend handlers enforce registered-key
  // and DPoP checks. All browser-facing Director routes remain authenticated.
  if (route.workloadSessionTransport) return;
  if (route.workloadSessionProbe && req.user?.principalType !== 'human') {
    throw new ForbiddenError('Director workload session probe requires a verified human workspace operator');
  }
  if ((route.supervisorReconciliation || route.strategicPlanRevision || route.cognitionAuthority)
    && !route.isPlatformSuperAdmin) {
    throw new ForbiddenError(
      route.strategicPlanRevision
        ? 'Director strategic plan revision requires a human platform Super Admin'
        : route.cognitionAuthority
          ? 'Director cognition authority requires a human platform Super Admin'
          : 'Persistent Director reconciliation requires a human platform Super Admin'
    );
  }
  const authorityMutation = route.mutating && !route.advisoryWorkforceAssessment;
  const minRole = authorityMutation
    ? ((route.workspaceAdmissionPolicy || route.workloadAdminMutation || route.workloadNonce) ? 'admin' : 'operator')
    : 'viewer';
  const requiredScopes = route.missionScoped
    ? (authorityMutation ? ['control.write', 'director.write'] : ['control.read', 'director.read'])
    : (authorityMutation ? ['control.write'] : ['control.read']);

  if (!route.isPlatformSuperAdmin && !roleAtLeast(req.user?.role, minRole)) {
    throw new ForbiddenError(
      `Director ${route.mutating ? 'mutation' : 'read'} requires role >= ${minRole}`
    );
  }
  if (!hasScopes(req.user, requiredScopes)) {
    throw new ForbiddenError(
      `Director ${route.mutating ? 'mutation' : 'read'} requires scope ${requiredScopes.join(' or ')}`
    );
  }
}

router.all('/*', async (req, res, next) => {
  try {
    assertDirectorAccess(req);
    const route = classifyDirectorRoute(req);
    if (
      route.mutating
      && !route.advisoryWorkforceAssessment
      && (route.missionRuntimePath || route.governedTaskDecision)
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
    // Preserve only the DPoP proof header on the exact machine renewal
    // transport routes. Never accept a caller Authorization header: KCPG
    // always supplies its own Python service credential above.
    if (route.workloadSessionTransport && req.headers.dpop) {
      headers.DPoP = String(req.headers.dpop);
    }
    // /workload/nonce is the initial key-possession challenge. It must be
    // reachable before a workload token exists; the backend binds the nonce
    // to an already-enrolled key/session and the signed human workspace.
    // Mission runtime and protected identity/admission routes require a signed
    // human actor envelope. The Python service token authenticates KCPG as a
    // machine; this HMAC binds the authenticated actor and platform role.
    // /workload/session-renewal-probe resolves its operator through the same
    // signed envelope: the backend rejects a bare service-credential caller.
    if (route.missionScoped || route.supervisorReconciliation || route.strategicPlanRevision || route.cognitionAuthority || route.workspaceAdmissionPolicy || route.workloadAdminMutation || route.workloadNonce) {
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
        || ((route.supervisorReconciliation || route.strategicPlanRevision || route.cognitionAuthority) && platformRole !== 'super_admin')) {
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
