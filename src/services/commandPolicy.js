'use strict';

const { getCommand, roleAtLeast, hasScopes } = require('../contracts/commands');
const { ForbiddenError, NotFoundError, BadRequestError } = require('../utils/errors');
const pythonClient = require('./pythonClient');
const logger = require('../utils/logger');
const commandTransactions = require('./commandTransaction');
const authorityGuard = require('./authorityGuard');

async function executeCommand({ commandId, body = {}, user, requestId, traceparent, idempotencyKey, workloadAuth }) {
  const cmd = getCommand(commandId);
  if (!cmd) throw new NotFoundError(`Unknown command: ${commandId}`);
  if (!user) throw new ForbiddenError('Authentication required');
  if (!user.sub) throw new ForbiddenError('Authenticated principal is missing subject');
  // Director native mission task commands represent explicit human governance decisions.
  // Machine/service principals must not be upgraded to a human actor by the signed Gateway context.
  if (commandId.startsWith('director.mission.runtime.task.') && user.principalType !== 'human') {
    throw new ForbiddenError('Human principal required for Director mission task commands');
  }
  if (
    commandId.startsWith('director.mission.runtime.swarm.')
    && user.principalType !== 'human'
  ) {
    throw new ForbiddenError('Human principal required for Director advisory swarm commands');
  }
  const workloadCommandIds = new Set([
    'director.mission.runtime.swarm.assess',
    'director.mission.runtime.swarm.worker-wave',
  ]);
  if (workloadAuth) {
    if (!workloadCommandIds.has(commandId) || user.principalType !== 'human') {
      throw new ForbiddenError('Workload credentials are not permitted for this command principal or command');
    }
    if (
      typeof workloadAuth.token !== 'string' || !workloadAuth.token
      || typeof workloadAuth.proof !== 'string' || !workloadAuth.proof
      || typeof workloadAuth.htu !== 'string'
    ) {
      throw new BadRequestError('Incomplete Director workload credential envelope');
    }
    let workloadTarget;
    try { workloadTarget = new URL(workloadAuth.htu); } catch {
      throw new BadRequestError('Invalid Director workload target URI');
    }
    if (
      workloadTarget.protocol !== 'https:'
      || workloadTarget.username || workloadTarget.password
      || workloadTarget.search || workloadTarget.hash
      || workloadTarget.pathname !== `/api/v1/commands/${commandId}`
    ) {
      throw new ForbiddenError('Director workload target does not match the governed command');
    }
  }
  const isPlatformSuperAdmin = user.principalType === 'human' && user.platformRole === 'super_admin';
  if (cmd.platformOnly && !isPlatformSuperAdmin) throw new ForbiddenError('Platform super-admin identity required');
  if (!isPlatformSuperAdmin && !roleAtLeast(user.role, cmd.minRole)) throw new ForbiddenError(`Command requires role: ${cmd.minRole}`);
  if (!hasScopes(user, cmd.scopes)) throw new ForbiddenError('Command scope denied');


  const supplied = pickBody(body, cmd.bodyKeys);
  const requestedWorkspace = supplied.workspace_id != null ? String(supplied.workspace_id) : '';
  const allowedWorkspaces = new Set((user.workspaceIds || []).map(String));
  if (user.workspaceId) allowedWorkspaces.add(String(user.workspaceId));
  if (cmd.workspaceRequired && !requestedWorkspace && !user.workspaceId) throw new ForbiddenError('Workspace context required');
  if (requestedWorkspace && !allowedWorkspaces.has(requestedWorkspace) && !isPlatformSuperAdmin) {
    throw new ForbiddenError('Command workspace access denied');
  }
  // Platform transactions use a reserved non-tenant partition key. Never forward it as a workspace claim to Python.
  const selectedWorkspaceId = requestedWorkspace || (user.workspaceId ? String(user.workspaceId) : '');
  const requestWorkspaceId = cmd.platformWorkspaceContext ? selectedWorkspaceId : (cmd.platformOnly ? '' : selectedWorkspaceId);
  if (cmd.workspaceRequired && !requestWorkspaceId) throw new ForbiddenError('Workspace context required');
  // Platform transactions use a reserved non-tenant partition key. A narrowly
  // opted-in command may still carry a separately authorized workspace context
  // for tenant-scoped provenance checks; never conflate the two identifiers.
  const workspaceId = cmd.platformOnly ? '__platform__' : selectedWorkspaceId;

  const requestedAutonomy = String(body?.autonomy_level || body?.autonomyLevel || 'L1').toUpperCase();
  const authority = await authorityGuard.authorizeActuation({ user, workspaceId, risk: cmd.risk || 'medium', autonomyLevel: requestedAutonomy, body });
  if (!authority.allowed) throw new ForbiddenError(`Actuation blocked: ${authority.code}`);

  const key = normalizeIdempotencyKey(idempotencyKey || `${commandId}:${requestId}`);
  const existing = await commandTransactions.find({ actorId: user.sub, workspaceId, commandId, idempotencyKey: key });
  let created;
  if (existing) {
    const safelyRetryable = existing.phase === 'failed'
      && existing.retryable === true
      && existing.verification?.outcome === 'confirmed_no_side_effects';
    if (!safelyRetryable) {
      return { ok: existing.phase === 'completed', status: existing.phase === 'completed' ? 200 : 202, command: commandId, transaction: existing, replay: true, uncertain: existing.phase === 'uncertain' };
    }
    const claim = await commandTransactions.claimRetry(existing);
    if (!claim.claimed) {
      const current = claim.transaction || existing;
      return { ok: current.phase === 'completed', status: current.phase === 'completed' ? 200 : 202, command: commandId, transaction: current, replay: true, uncertain: current.phase === 'uncertain' };
    }
    created = { created: true, transaction: claim.transaction };
  } else {
    created = await commandTransactions.create({
      commandId, actorId: user.sub, workspaceId, intent: cmd.description || commandId,
      risk: cmd.risk || 'medium', autonomyLevel: authority.autonomyLevel, commandLeaseId: authority.lease?.leaseId || null, requestId, idempotencyKey: key,
      expectedEventTypes: cmd.expectedEventTypes || [], expectedResource: cmd.expectedResource || null,
      expectedResultState: cmd.expectedResultState || null, verificationMode: cmd.verificationMode || 'event',
    });
  }
  const tx = created.transaction;
  if (!tx) throw new Error('Unable to create command transaction');

  // Fence the lease against the current Guardian generation before any external side effect.
  // This closes the race where an operator locks the Guardian after authorization but before dispatch.
  if (authority.lease) {
    const fenced = await authorityGuard.fenceLease({
      leaseId: authority.lease.leaseId,
      actorId: user.sub,
      workspaceId,
      autonomyLevel: authority.autonomyLevel,
      transactionId: tx.transactionId,
    });
    if (!fenced.allowed) {
      const cancelled = await commandTransactions.transition(tx, 'cancelled', { failure: { code: fenced.code }, authority: { fencedAt: new Date().toISOString(), code: fenced.code } });
      return { ok: false, status: 409, command: commandId, transaction: cancelled, blocked: true, code: fenced.code };
    }
  }
  if (!created.created) {
    return { ok: tx.phase === 'completed', status: tx.phase === 'completed' ? 200 : 202, command: commandId, transaction: tx, replay: true, uncertain: tx.phase === 'uncertain' };
  }

  const payload = { ...(cmd.bodyDefaults || {}), ...supplied };
  if (cmd.workspaceRequired) payload.workspace_id = cmd.platformWorkspaceContext ? requestWorkspaceId : workspaceId;
  const expectedPayloadWorkspace = cmd.platformWorkspaceContext ? requestWorkspaceId : workspaceId;
  if (Object.prototype.hasOwnProperty.call(payload, 'workspace_id') && String(payload.workspace_id) !== expectedPayloadWorkspace) {
    await commandTransactions.transition(tx, 'failed', { failure: { code: 'WORKSPACE_MISMATCH' } });
    throw new ForbiddenError('Command workspace does not match authorized workspace');
  }

  logger.info('command_dispatch', { commandId, transactionId: tx.transactionId, user: user.sub, role: user.role, path: cmd.pythonPath || '/api/v1/control-plane/action-intents', requestId, workspaceId, autonomyLevel: authority.autonomyLevel, commandLeaseId: authority.lease?.leaseId || null, executionPlane: cmd.actionType ? 'action_kernel' : 'python_command' });
  const method = (cmd.method || 'POST').toUpperCase();
  const commandUser = cmd.platformOnly
    ? { ...user, workspaceId: undefined, __requestWorkspaceId: requestWorkspaceId || undefined }
    : { ...user, __requestWorkspaceId: workspaceId };
  const resolvedPythonPath = String(cmd.pythonPath || '').replace(/\{([^}]+)\}/g, (_m, key) => encodeURIComponent(String(payload[key] ?? '')));

  if (tx.cancelRequested) {
    const cancelled = await commandTransactions.cancelBeforeDispatch(tx, user.sub);
    return { ok: false, status: 409, command: commandId, transaction: cancelled, cancelled: true };
  }

  let current = await commandTransactions.transition(tx, 'executing');
  if (authority.lease) {
    const liveFence = await authorityGuard.verifyBoundLease({
      leaseId: authority.lease.leaseId,
      actorId: user.sub,
      workspaceId,
      autonomyLevel: authority.autonomyLevel,
      transactionId: tx.transactionId,
    });
    if (!liveFence.allowed) {
      const blocked = await commandTransactions.transition(current, 'cancelled', { failure: { code: liveFence.code }, authority: { fencedAt: new Date().toISOString(), code: liveFence.code } });
      return { ok: false, status: 409, command: commandId, transaction: blocked, blocked: true, code: liveFence.code };
    }
  }
  let result;
  try {
    if (cmd.actionType) {
      const actionPayload = {
        workspace_id: workspaceId,
        action_type: cmd.actionType,
        parameters: { ...payload, workspace_id: workspaceId },
        risk_level: cmd.risk || 'medium',
        correlation_id: tx.correlationId,
        idempotency_key: key,
        source: `kcpg:${commandId}`,
        approved: false,
      };
      result = await pythonClient.callPython({
        method: 'POST', path: '/api/v1/control-plane/action-intents', body: actionPayload,
        requestId, traceparent, user: commandUser, commandId: tx.transactionId,
      });
    } else {
      result = await pythonClient.callPython({
        method, path: resolvedPythonPath, body: ['GET', 'HEAD', 'DELETE'].includes(method) ? undefined : payload,
        requestId, traceparent, user: commandUser,
        commandId: tx.transactionId,
        timeout: Number(cmd.upstreamTimeoutMs) || undefined,
        workloadAuth,
        gatewayContext: commandId.startsWith('director.') && requestWorkspaceId ? {
          actorId: user.sub,
          actorRole: user.role,
          workspaceId: requestWorkspaceId || workspaceId,
          ...(cmd.platformOnly && isPlatformSuperAdmin ? { platformRole: 'super_admin' } : {}),
          ...(workloadAuth ? { workloadHtu: workloadAuth.htu } : {}),
          requestId: requestId || tx.correlationId,
        } : undefined,
      });
    }
  } catch (err) {
    current = await commandTransactions.findByTransactionId({ workspaceId, transactionId: tx.transactionId }) || current;
    const upstreamDetail = err?.details?.data?.detail;
    const confirmedNoSideEffects = isConfirmedNoSideEffects(err);
    if (confirmedNoSideEffects) {
      // The backend explicitly guarantees this retryable failure occurred
      // before persistence or other side effects. Do not leave the command
      // uncertain; record the authoritative no-effect outcome and permit a
      // safe retry with the same idempotency key.
      const failed = await commandTransactions.transition(current, 'failed', {
        failure: {
          code: String(upstreamDetail.code || 'UPSTREAM_RETRYABLE_NO_SIDE_EFFECTS').slice(0, 100),
          message: String(upstreamDetail.message || 'Upstream confirmed no side effects').slice(0, 200),
        },
        retryable: upstreamDetail.retryable === true,
        verification: {
          ...(current.verification || {}),
          outcome: 'confirmed_no_side_effects',
          verifiedAt: new Date().toISOString(),
          evidence: [...(current.verification?.evidence || []), 'upstream explicitly confirmed side_effects=false'],
        },
      });
      return {
        // This is a successfully reconciled command response, not a
        // successful plan creation. Keep the HTTP envelope 2xx so clients
        // receive the durable failed transaction and its no-effect evidence.
        ok: false,
        status: 200,
        upstreamStatus: Number(err?.details?.status || err?.status || 503),
        command: commandId,
        transaction: failed,
        retryable: upstreamDetail.retryable === true,
        sideEffects: false,
        error: { code: upstreamDetail.code || 'UPSTREAM_RETRYABLE_NO_SIDE_EFFECTS', message: upstreamDetail.message || 'Upstream confirmed no side effects' },
      };
    }
    if (hasSatisfiedEvidence(current, cmd)) {
      const completed = await commandTransactions.transition(current, 'completed', { verification: { ...(current.verification || {}), outcome: 'confirmed', verifiedAt: new Date().toISOString(), evidence: current.verification?.evidence || [] } });
      return { ok: true, status: 200, command: commandId, transaction: completed, verification: { required: true, status: 'confirmed_by_event' } };
    }
    const uncertain = await commandTransactions.transition(current, 'uncertain', {
      failure: { code: err.code || 'UPSTREAM_UNAVAILABLE', message: err.message },
      verification: { ...(current.verification || {}), outcome: 'unknown', verifiedAt: new Date().toISOString(), evidence: [...(current.verification?.evidence || []), 'dispatch transport failed'] },
    });
    return { ok: false, status: 202, command: commandId, transaction: uncertain, uncertain: true };
  }

  const acknowledged = result.status >= 200 && result.status < 300;
  current = await commandTransactions.findByTransactionId({ workspaceId, transactionId: tx.transactionId }) || current;
  if (hasSatisfiedEvidence(current, cmd)) {
    const completed = await commandTransactions.transition(current, 'completed', { verification: { ...(current.verification || {}), outcome: 'confirmed', verifiedAt: new Date().toISOString(), evidence: current.verification?.evidence || [] } });
    return { ok: true, status: 200, command: commandId, data: result.data, transaction: completed, verification: { required: true, status: 'confirmed_by_event' } };
  }

  if (!acknowledged) {
    const upstreamCode = safeUpstreamFailureCode(result.data);
    const failure = { code: 'UPSTREAM_REJECTED', status: result.status };
    if (upstreamCode) {
      // Persist only a bounded machine-readable error code, never the full
      // upstream response body or model-generated content.
      failure.upstreamCode = upstreamCode;
      failure.message = upstreamCode;
    }
    const failed = await commandTransactions.transition(current, 'failed', { failure });
    return { command: commandId, ok: false, status: result.status || 502, data: result.data, transaction: failed };
  }

  if (cmd.verificationMode === 'http_success') {
    const completed = await commandTransactions.transition(current, 'completed', {
      verification: { outcome: 'confirmed', verifiedAt: new Date().toISOString(), evidence: [`HTTP ${result.status}`] },
    });
    return { command: commandId, ok: true, status: result.status, data: result.data, transaction: completed, verification: { required: false, status: 'confirmed' } };
  }

  const verifying = await commandTransactions.transition(current, 'verifying', {
    verification: {
      ...(current.verification || {}), outcome: 'not_confirmed',
      actionIntentId: cmd.actionType ? (result.data?.intent_id || result.data?.intentId || null) : (current.verification?.actionIntentId || null),
      actionStatus: cmd.actionType ? (result.data?.status || null) : (current.verification?.actionStatus || null),
      evidence: [...(current.verification?.evidence || []), `HTTP ${result.status}`],
    },
  });

  return {
    command: commandId, ok: true, status: result.status, data: result.data,
    transaction: verifying,
    verification: { required: true, status: 'awaiting_correlated_event', expectedEventTypes: cmd.expectedEventTypes || [] },
  };
}

function isConfirmedNoSideEffects(err) {
  const detail = err?.details?.data?.detail;
  return Number(err?.details?.status || err?.status || 0) >= 500
    && detail && typeof detail === 'object'
    && detail.retryable === true
    && detail.side_effects === false;
}

function safeUpstreamFailureCode(data) {
  const detail = data && typeof data === 'object' ? data.detail : null;
  const candidate = typeof detail === 'string'
    ? detail.trim()
    : detail && typeof detail === 'object' && typeof detail.code === 'string'
      ? detail.code.trim()
      : '';
  return /^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$/.test(candidate)
    ? candidate
    : null;
}

function hasSatisfiedEvidence(tx, cmd) {
  if (!tx || !Array.isArray(tx.verification?.evidence)) return false;
  return tx.verification.evidence.some((e) => e && e.satisfied === true) || tx.phase === 'completed';
}

function normalizeIdempotencyKey(key) {
  const value = String(key || '').trim();
  if (!value || value.length > 256) throw new BadRequestError('Idempotency-Key must be 1-256 characters');
  return value;
}
function pickBody(body, keys) {
  if (!keys || !keys.length) return body && typeof body === 'object' ? { ...body } : {};
  if (!body || typeof body !== 'object') return {};
  const out = {}; for (const key of keys) if (body[key] !== undefined) out[key] = body[key]; return out;
}
module.exports = { executeCommand, isConfirmedNoSideEffects, safeUpstreamFailureCode };
