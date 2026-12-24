'use strict';

const express = require('express');
const { requireAuth } = require('../middleware/auth');
const pythonClient = require('../services/pythonClient');
const { ForbiddenError } = require('../utils/errors');
const { roleAtLeast, hasScopes } = require('../contracts/commands');
const logger = require('../utils/logger');

const router = express.Router();

// Browser-facing Control Plane BFF surface.
// No principal bypasses the explicit route allowlist. Platform grants extend workspace and mutation authority only within that allowlist.

const READ_PREFIXES = [
  '/health',
  '/api/health',
  '/posts', '/messages', '/analytics', '/bot', '/jobs', '/brands', '/guardian',
  '/schedule', '/metabolism', '/metrics', '/traces', '/ai', '/image', '/persona', '/workspaces',
  '/users', '/knowledge', '/keys', '/workflow', '/business-automation', '/plugins', '/dashboard',
  '/integrations', '/outbox', '/decisions', '/connectors', '/sector-packs', '/ai-control-plane', '/failure-recovery', '/social-accounts', '/tenants', '/audit-logs', '/logs', '/monitoring', '/organism', '/condition', '/security', '/reflexes', '/heartbeat', '/dreams', '/content',
  '/predictions', '/quality', '/competitors', '/applications', '/repos', '/services',
  '/topology', '/alerts', '/rules', '/events', '/website-integrations', '/circulation', '/pulse', '/meta', '/github',
  '/council', '/autonomy', '/owner', '/rate-limits', '/system', '/slo', '/timeline',
  '/status', '/features', '/notifications', '/schedule', '/ai/brain',
  '/director', '/switch', '/models', '/diagnostics', '/commands', '/website-integrations', '/admin/knowledge',
  '/runtime', '/command-center', '/onboarding', '/intelligence/brain', '/business-activation', '/website-integrations',
  '/admin/knowledge',
];

const OWNER_MUTATION_PREFIXES = [
  '/keys', '/owner', '/workspaces', '/users', '/social-accounts', '/meta/heal',
  '/meta/resolve', '/council/vote', '/workflow', '/guardian', '/circulation/heal',
  '/switch/scram',
];

const SENSITIVE_READ_PREFIXES = [
  '/keys', '/owner', '/users', '/audit-logs', '/logs', '/integrations', '/github',
  '/outbox', '/decisions', '/connectors', '/sector-packs', '/ai-control-plane', '/failure-recovery', '/social-accounts', '/tenants', '/applications', '/plugins', '/workspaces', '/secrets', '/business-activation', '/admin/knowledge', '/intelligence/brain',
];

const GLOBAL_READ_PREFIXES = ['/status', '/features'];

// Safe onboarding computations: authenticated workspace users may request a
// business understanding/plan without operator mutation authority. These
// endpoints do not provision state or execute external side effects.
const SAFE_ONBOARDING_POSTS = ['/onboarding/understand', '/onboarding/plan'];
const SAFE_SENSITIVE_READ_POSTS = ['/business-activation/knowledge/read', '/admin/knowledge/lightweight-review'];

const MUTATION_PREFIXES = [
  '/posts', '/messages', '/guardian', '/schedule', '/ai', '/image', '/persona',
  '/workspaces', '/users', '/knowledge', '/keys', '/workflow', '/business-automation', '/plugins',
  '/condition', '/quality', '/council', '/circulation', '/meta', '/autonomy', '/pulse', '/security', '/dreams', '/content',
  '/owner', '/rules', '/bot', '/social-accounts', '/brands', '/applications', '/business-activation',
  '/director', '/switch', '/models', '/diagnostics', '/commands', '/website-integrations',
  '/runtime', '/command-center', '/onboarding', '/website-integrations', '/admin/knowledge/lightweight-review/apply',
];

// Platform Super Admin authority is explicit and separate from workspace scopes.
function isPlatformSuperAdmin(user) {
  return Boolean(user && user.principalType === 'human' && user.platformRole === 'super_admin');
}

function matches(pathname, prefixes) {
  return prefixes.some((p) => pathname === p || pathname.startsWith(`${p}/`));
}

function validateWorkspace(req) {
  const userWorkspace = req.user?.workspaceId ? String(req.user.workspaceId) : '';
  const allowedWorkspaces = new Set((req.user?.workspaceIds || []).map(String));
  if (userWorkspace) allowedWorkspaces.add(userWorkspace);
  const headerWorkspace = req.get('X-Workspace-ID');
  const queryWorkspace = typeof req.query.workspace_id === 'string' ? req.query.workspace_id : '';
  const bodyWorkspace = req.body && typeof req.body.workspace_id === 'string' ? req.body.workspace_id : '';
  const supplied = [headerWorkspace, queryWorkspace, bodyWorkspace].filter(Boolean).map(String);

  const unique = [...new Set(supplied)];
  if (unique.length > 1) throw new ForbiddenError('Conflicting workspace context supplied');
  if (unique.length && !allowedWorkspaces.has(unique[0]) && !isPlatformSuperAdmin(req.user)) {
    throw new ForbiddenError('Workspace access denied');
  }
  if (unique.length) return unique[0];
  if (userWorkspace) return userWorkspace;
  return '';
}

function mutationAllowed(req) {
  if (!matches(req.path, MUTATION_PREFIXES)) return false;
  if (isPlatformSuperAdmin(req.user)) return true;
  if (!roleAtLeast(req.user?.role, 'operator')) return false;
  if (req.user?.scopes?.includes('*')) return true;
  return hasScopes(req.user, ['control.write']);
}

router.use(requireAuth);
router.all('/*', async (req, res, next) => {
  try {
    const targetPath = `/${req.params[0] || ''}`.replace(/\/+/g, '/');

    // All principals, including Platform Super Admin, use the explicit BFF route allowlist.
    if (targetPath.includes('..') || !matches(targetPath, READ_PREFIXES)) {
      throw new ForbiddenError('Control Plane endpoint is not exposed by the gateway');
    }

    const mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method);
    const safeOnboardingPost = req.method === 'POST' && SAFE_ONBOARDING_POSTS.includes(targetPath);
    const safeSensitiveReadPost = req.method === 'POST' && SAFE_SENSITIVE_READ_POSTS.includes(targetPath);
    if (mutating && !safeOnboardingPost && !safeSensitiveReadPost && !mutationAllowed(req)) {
      throw new ForbiddenError('Mutation requires operator control.write scope');
    }
    if (mutating && matches(targetPath, OWNER_MUTATION_PREFIXES) && !isPlatformSuperAdmin(req.user) && !roleAtLeast(req.user?.role, 'owner')) {
      throw new ForbiddenError('Owner authorization required for this mutation');
    }

    const workspaceId = validateWorkspace(req);
    const globalRead = !mutating && matches(targetPath, GLOBAL_READ_PREFIXES);
    if (!globalRead && !workspaceId) throw new ForbiddenError('Workspace context required');
    if ((safeSensitiveReadPost || (!mutating && matches(targetPath, SENSITIVE_READ_PREFIXES))) && !hasScopes(req.user, ['control.read'])) {
      throw new ForbiddenError('Sensitive read requires control.read scope');
    }
    const isWebsiteIntegrationRoute = targetPath.startsWith('/website-integrations');
    // These writes create/decide/promote reusable evidence records. The Python
    // service authenticates with a machine credential, so preserve the
    // gateway-verified human actor in a signed envelope for backend audit.
    const isKnowledgeEvidenceReviewMutation = req.method === 'POST' && (
      /^\/brands\/[^/]+\/knowledge\/[^/]+\/evidence-review$/.test(targetPath) ||
      /^\/brands\/[^/]+\/knowledge-evidence-reviews\/[^/]+\/(decision|promote)$/.test(targetPath)
    );
    // This POST runs a read-only inventory, but backend authorization still
    // requires the signed identity of a human workspace administrator.
    const isAdminKnowledgeReview = req.method === 'POST'
      && (targetPath === '/admin/knowledge/lightweight-review'
        || targetPath === '/admin/knowledge/lightweight-review/apply');
    // The dedicated worker credential route requires the signed human actor;
    // an authenticated machine/service context alone must never issue it.
    const isEngineeringWorkerCredentialMutation = req.method === 'POST'
      && targetPath === '/keys/engineering-worker';
    // This read-only registry diagnostic requires the authenticated human
    // workspace identity, not merely the Gateway's machine credential.
    const isRegistryReadDiagnostic = req.method === 'GET'
      && /^\/runtime\/convergence\/workspace\/[^/]+\/registry-read-check$/.test(targetPath);
    // This synthetic AI diagnostic is read-only, but its backend gate requires
    // a verified human workspace-admin context rather than the Gateway service identity.
    const isAIProviderVerification = req.method === 'POST'
      && targetPath === '/ai/provider-verification/run';
    const query = { ...req.query };
    delete query.token;
    delete query.secret;
    delete query.api_key;
    delete query.apikey;
    delete query.authorization;
    delete query.access_token;
    if (workspaceId) query.workspace_id = workspaceId;

    let body = undefined;
    if (['POST', 'PUT', 'PATCH'].includes(req.method)) {
      body = req.body && typeof req.body === 'object' ? { ...req.body } : {};
      delete body.token;
      delete body.secret;
      // Website integration request models forbid extra fields. Workspace authority
      // is already bound by the signed context and X-Workspace-ID header; do not
      // inject workspace_id into this strict registration payload.
      if (workspaceId && !isWebsiteIntegrationRoute) body.workspace_id = workspaceId;
    }

    const hasHumanPrincipal = req.user?.principalType === 'human';
    const hasActorSubject = Boolean(req.user?.sub);
    const hasSelectedWorkspace = Boolean(workspaceId);
    const gatewayContext = (isWebsiteIntegrationRoute || isKnowledgeEvidenceReviewMutation || isAdminKnowledgeReview || isEngineeringWorkerCredentialMutation || isRegistryReadDiagnostic || isAIProviderVerification) && hasHumanPrincipal && hasActorSubject && hasSelectedWorkspace ? {
      actorId: req.user.sub,
      actorRole: req.user.role,
      ...(isEngineeringWorkerCredentialMutation ? { platformRole: req.user?.platformRole || '' } : {}),
      workspaceId,
      requestId: req.requestId,
    } : undefined;

    if (isWebsiteIntegrationRoute) {
      // Diagnostic metadata only: never log JWTs, cookies, signatures, actor IDs, or workspace IDs.
      logger.info('website_integration_gateway_authority', {
        method: req.method,
        principalType: req.user?.principalType || 'missing',
        hasActorSubject,
        hasSelectedWorkspace,
        actorRole: req.user?.role || 'missing',
        signedContextEligible: Boolean(gatewayContext),
      });
    }

    const result = await pythonClient.callPython({
      // Provider verification has a bounded 52-second backend deadline; allow
      // transport overhead without changing the default 30-second budget for
      // every other BFF route.
      timeout: isAIProviderVerification ? 60_000 : undefined,
      method: req.method,
      path: `/api/v1${targetPath}`,
      body,
      query,
      requestId: req.requestId,
      traceparent: req.trace?.traceparent,
      user: { ...req.user, __requestWorkspaceId: workspaceId || undefined },
      // Bind the Gateway-verified human actor to the service-authenticated backend call.
      // The backend accepts this identity only when the HMAC envelope verifies.
      gatewayContext,
    });

    res.status(result.status).json(result.data ?? null);
  } catch (err) {
    const failedPath = '/' + String(req.params[0] || '').split('/').filter(Boolean).join('/');
    if (failedPath.startsWith('/website-integrations')) {
      // Record only the rejection class; never log raw error messages or identity material.
      logger.warn('website_integration_gateway_rejection', {
        method: req.method,
        status: Number.isInteger(err.status) ? err.status : 500,
        errorCode: typeof err.code === 'string' ? err.code.slice(0, 64) : 'UNCLASSIFIED',
      });
    }
    next(err);
  }
});

module.exports = router;
