'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const pythonClient = require('../../src/services/pythonClient');
const commandTransactions = require('../../src/services/commandTransaction');
const authorityGuard = require('../../src/services/authorityGuard');
const { executeCommand } = require('../../src/services/commandPolicy');

it('signs the authenticated human workspace actor for Director command dispatch', async () => {
  const originals = {
    authorizeActuation: authorityGuard.authorizeActuation,
    find: commandTransactions.find,
    create: commandTransactions.create,
    transition: commandTransactions.transition,
    findByTransactionId: commandTransactions.findByTransactionId,
    callPython: pythonClient.callPython,
  };
  const tx = {
    transactionId: 'tx-director-context',
    phase: 'executing',
    verification: {},
    workspaceId: 'workspace-123',
  };
  let dispatched;
  try {
    authorityGuard.authorizeActuation = async () => ({
      allowed: true, autonomyLevel: 'L1', lease: null,
    });
    commandTransactions.find = async () => null;
    commandTransactions.create = async () => ({ created: true, transaction: tx });
    commandTransactions.transition = async (_current, phase, patch = {}) => {
      Object.assign(tx, patch, { phase });
      return tx;
    };
    commandTransactions.findByTransactionId = async () => tx;
    pythonClient.callPython = async (args) => {
      dispatched = args;
      return { status: 200, data: { accepted: true }, headers: {} };
    };

    const result = await executeCommand({
      commandId: 'director.mission.runtime.task.assign',
      body: {
        mission_id: 'mission-123',
        task_id: 'task-123',
        engine_id: 'content_intelligence',
        capability: 'research.analyze',
        idempotency_key: 'mission-assign-123',
        correlation_id: 'correlation-123',
      },
      user: {
        sub: 'human-operator-123',
        role: 'operator',
        scopes: ['control.write', 'director.write'],
        workspaceId: 'workspace-123',
        workspaceIds: ['workspace-123'],
        principalType: 'human',
      },
      requestId: 'request-123',
      idempotencyKey: 'command-idempotency-123',
    });

    assert.equal(result.ok, true);
    assert.equal(dispatched.method, 'POST');
    assert.equal(dispatched.path, '/director/missions/mission-123/orchestration/tasks/task-123/assign');
    assert.deepEqual(dispatched.gatewayContext, {
      actorId: 'human-operator-123',
      actorRole: 'operator',
      workspaceId: 'workspace-123',
      requestId: 'request-123',
    });
  } finally {
    authorityGuard.authorizeActuation = originals.authorizeActuation;
    commandTransactions.find = originals.find;
    commandTransactions.create = originals.create;
    commandTransactions.transition = originals.transition;
    commandTransactions.findByTransactionId = originals.findByTransactionId;
    pythonClient.callPython = originals.callPython;
  }
});


it('routes mission task approval and rejection through signed durable Director commands', async () => {
  const originals = {
    authorizeActuation: authorityGuard.authorizeActuation,
    find: commandTransactions.find,
    create: commandTransactions.create,
    transition: commandTransactions.transition,
    findByTransactionId: commandTransactions.findByTransactionId,
    callPython: pythonClient.callPython,
  };
  const tx = { transactionId: 'tx-director-task-decision', phase: 'executing', verification: {}, workspaceId: 'workspace-123' };
  const dispatched = [];
  try {
    authorityGuard.authorizeActuation = async () => ({ allowed: true, autonomyLevel: 'L1', lease: null });
    commandTransactions.find = async () => null;
    commandTransactions.create = async () => ({ created: true, transaction: { ...tx } });
    commandTransactions.transition = async (current, phase, patch = {}) => ({ ...current, ...patch, phase });
    commandTransactions.findByTransactionId = async () => null;
    pythonClient.callPython = async (args) => {
      dispatched.push(args);
      return { status: 200, data: { status: 'approved' }, headers: {} };
    };

    const user = {
      sub: 'human-operator-123', role: 'operator',
      scopes: ['control.write', 'director.write'],
      workspaceId: 'workspace-123', workspaceIds: ['workspace-123'],
      principalType: 'human',
    };
    for (const [commandId, body, expectedPath] of [
      ['director.task.approve', { task_id: 'task-123' }, '/director/tasks/task-123/approve'],
      ['director.task.reject', { task_id: 'task-456', reason: 'Evidence insufficient' }, '/director/tasks/task-456/reject'],
      ['director.mission.runtime.task.execute', {
        mission_id: 'mission-123', task_id: 'task-789', engine_id: 'content_intelligence',
        objective: 'Execute approved research', inputs: { topic: 'evidence' },
        idempotency_prefix: 'execution-123', correlation_id: 'correlation-123',
        estimated_tokens: 1800, timeout_seconds: 75, actor_id: 'spoofed-body-actor',
      }, '/director/missions/mission-123/orchestration/tasks/task-789/execute'],
      ['director.mission.runtime.task.recovery.review', {
        mission_id: 'mission-123', task_id: 'task-456', decision: 'hold',
        reason: 'Outcome remains unknown', idempotency_key: 'recovery-review-123',
        correlation_id: 'correlation-review-123', actor_id: 'spoofed-body-actor',
      }, '/director/missions/mission-123/orchestration/tasks/task-456/recovery-review'],
      ['director.mission.runtime.task.reconcile', {
        mission_id: 'mission-123', task_id: 'task-456',
        correlation_id: 'reconciliation-123', actor_id: 'spoofed-body-actor',
      }, '/director/missions/mission-123/orchestration/tasks/task-456/reconcile'],
    ]) {
      const result = await executeCommand({
        commandId, body, user, requestId: 'request-task-decision',
        idempotencyKey: 'idempotency-' + commandId,
      });
      assert.equal(result.ok, true);
      const call = dispatched.at(-1);
      assert.equal(call.method, 'POST');
      assert.equal(call.path, expectedPath);
      assert.equal(Object.prototype.hasOwnProperty.call(call.body || {}, 'actor_id'), false);
      assert.deepEqual(call.gatewayContext, {
        actorId: 'human-operator-123',
        actorRole: 'operator',
        workspaceId: 'workspace-123',
        requestId: 'request-task-decision',
      });
    }
  } finally {
    authorityGuard.authorizeActuation = originals.authorizeActuation;
    commandTransactions.find = originals.find;
    commandTransactions.create = originals.create;
    commandTransactions.transition = originals.transition;
    commandTransactions.findByTransactionId = originals.findByTransactionId;
    pythonClient.callPython = originals.callPython;
  }
});


it('rejects machine principals before dispatching Director mission task governance commands', async () => {
  let dispatched = false;
  const originalCallPython = pythonClient.callPython;
  try {
    pythonClient.callPython = async () => {
      dispatched = true;
      return { status: 200, data: { accepted: true }, headers: {} };
    };

    await assert.rejects(
      executeCommand({
        commandId: 'director.mission.runtime.task.recovery.review',
        body: {
          mission_id: 'mission-123', task_id: 'task-456', decision: 'hold',
          reason: 'Outcome remains unknown', idempotency_key: 'machine-review-123',
          correlation_id: 'machine-correlation-123',
        },
        user: {
          sub: 'machine-principal-123', role: 'operator',
          scopes: ['control.write', 'director.write'],
          workspaceId: 'workspace-123', workspaceIds: ['workspace-123'],
          principalType: 'machine',
        },
        requestId: 'machine-request-123',
        idempotencyKey: 'machine-command-123',
      }),
      /Human principal required for Director mission task commands/,
    );
    assert.equal(dispatched, false);
  } finally {
    pythonClient.callPython = originalCallPython;
  }
});


it('forwards DPoP credentials only with a signed human advisory swarm command context', async () => {
  const originals = {
    authorizeActuation: authorityGuard.authorizeActuation,
    find: commandTransactions.find,
    create: commandTransactions.create,
    transition: commandTransactions.transition,
    findByTransactionId: commandTransactions.findByTransactionId,
    callPython: pythonClient.callPython,
  };
  const tx = {
    transactionId: 'tx-director-swarm-assess',
    phase: 'executing',
    verification: {},
    workspaceId: 'workspace-123',
  };
  let dispatched;
  const workloadAuth = {
    token: 'signed-workload-token',
    proof: 'signed-dpop-proof',
    htu: 'https://gateway.example/api/v1/commands/director.mission.runtime.swarm.assess',
  };
  try {
    authorityGuard.authorizeActuation = async () => ({ allowed: true, autonomyLevel: 'L1', lease: null });
    commandTransactions.find = async () => null;
    commandTransactions.create = async () => ({ created: true, transaction: tx });
    commandTransactions.transition = async (_current, phase, patch = {}) => {
      Object.assign(tx, patch, { phase });
      return tx;
    };
    commandTransactions.findByTransactionId = async () => tx;
    pythonClient.callPython = async (args) => {
      dispatched = args;
      return { status: 200, data: { accepted: true, spawned_agents: [] }, headers: {} };
    };

    const result = await executeCommand({
      commandId: 'director.mission.runtime.swarm.assess',
      body: {
        mission_id: 'mission-123',
        task_ids: ['task-123'],
        idempotency_prefix: 'swarm-assess-123',
        correlation_id: 'correlation-123',
      },
      user: {
        sub: 'human-operator-123',
        role: 'operator',
        scopes: ['control.write', 'director.write'],
        workspaceId: 'workspace-123',
        workspaceIds: ['workspace-123'],
        principalType: 'human',
      },
      requestId: 'request-swarm-123',
      idempotencyKey: 'command-swarm-idempotency-123',
      workloadAuth,
    });

    assert.equal(result.ok, true);
    assert.equal(dispatched.path, '/director/missions/mission-123/orchestration/swarm/assess');
    assert.deepEqual(dispatched.workloadAuth, workloadAuth);
    assert.equal(dispatched.gatewayContext.workloadHtu, workloadAuth.htu);
    assert.equal(dispatched.gatewayContext.actorId, 'human-operator-123');
  } finally {
    authorityGuard.authorizeActuation = originals.authorizeActuation;
    commandTransactions.find = originals.find;
    commandTransactions.create = originals.create;
    commandTransactions.transition = originals.transition;
    commandTransactions.findByTransactionId = originals.findByTransactionId;
    pythonClient.callPython = originals.callPython;
  }
});

it('rejects workload credentials for non-swarm commands before dispatch', async () => {
  let dispatched = false;
  const original = pythonClient.callPython;
  try {
    pythonClient.callPython = async () => {
      dispatched = true;
      return { status: 200, data: {}, headers: {} };
    };
    await assert.rejects(executeCommand({
      commandId: 'director.mission.runtime.task.assign',
      body: {
        mission_id: 'mission-123', task_id: 'task-123',
        engine_id: 'content_intelligence', capability: 'research.analyze',
        idempotency_key: 'assign-123', correlation_id: 'correlation-123',
      },
      user: {
        sub: 'human-operator-123', role: 'operator',
        scopes: ['control.write', 'director.write'],
        workspaceId: 'workspace-123', workspaceIds: ['workspace-123'],
        principalType: 'human',
      },
      requestId: 'request-workload-denied',
      idempotencyKey: 'workload-denied-123',
      workloadAuth: {
        token: 'token', proof: 'proof',
        htu: 'https://gateway.example/api/v1/commands/director.mission.runtime.task.assign',
      },
    }), /Workload credentials are not permitted/);
    assert.equal(dispatched, false);
  } finally {
    pythonClient.callPython = original;
  }
});

it('creates strategic plans only for platform super-admins while preserving the source workspace context', async () => {
  const originals = {
    authorizeActuation: authorityGuard.authorizeActuation,
    find: commandTransactions.find,
    create: commandTransactions.create,
    transition: commandTransactions.transition,
    findByTransactionId: commandTransactions.findByTransactionId,
    callPython: pythonClient.callPython,
  };
  const tx = { transactionId: 'tx-strategic-plan', phase: 'executing', verification: {}, workspaceId: '__platform__' };
  let dispatched;
  try {
    authorityGuard.authorizeActuation = async () => ({ allowed: true, autonomyLevel: 'L1', lease: null });
    commandTransactions.find = async () => null;
    commandTransactions.create = async (args) => {
      assert.equal(args.workspaceId, '__platform__');
      return { created: true, transaction: tx };
    };
    commandTransactions.transition = async (_current, phase, patch = {}) => ({ ...tx, ...patch, phase });
    commandTransactions.findByTransactionId = async () => tx;
    pythonClient.callPython = async (args) => { dispatched = args; return { status: 200, data: { plan_id: 'plan-test' }, headers: {} }; };
    const result = await executeCommand({
      commandId: 'director.strategic_plan.create',
      body: {
        title: 'Staging swarm mission',
        description: 'Advisory only',
        source_collaboration_run_id: 'run-123',
        intent_context: {
          schemaVersion: 'kdo.director.intent.v1',
          objective: 'Advisory only',
          title: 'Staging swarm mission',
          scope: 'repository: Kanyoza2096/AI-Automation-Platform',
          acceptanceCriteria: ['A reviewed plan is returned.'],
          constraints: ['Do not execute tasks.'],
          riskFlags: ['security-sensitive'],
          interpretation: {
            method: 'deterministic-ui-classification',
            modelValidated: false,
            capabilityValidated: false,
            missionGraphCompiled: false,
          },
        },
      },
      user: { sub: 'platform-admin-1', role: 'operator', scopes: ['control.write', 'director.write', '*'], workspaceId: 'workspace-123', workspaceIds: ['workspace-123'], principalType: 'human', platformRole: 'super_admin' },
      requestId: 'request-plan-123', idempotencyKey: 'plan-idem-123',
    });
    assert.equal(result.ok, true);
    assert.equal(dispatched.body.workspace_id, 'workspace-123');
    assert.equal(dispatched.body.intent_context.schemaVersion, 'kdo.director.intent.v1');
    assert.deepEqual(dispatched.body.intent_context.riskFlags, ['security-sensitive']);
    assert.equal(dispatched.user.__requestWorkspaceId, 'workspace-123');
    assert.deepEqual(dispatched.gatewayContext, { actorId: 'platform-admin-1', actorRole: 'operator', workspaceId: 'workspace-123', platformRole: 'super_admin', requestId: 'request-plan-123' });
  } finally {
    authorityGuard.authorizeActuation = originals.authorizeActuation;
    commandTransactions.find = originals.find;
    commandTransactions.create = originals.create;
    commandTransactions.transition = originals.transition;
    commandTransactions.findByTransactionId = originals.findByTransactionId;
    pythonClient.callPython = originals.callPython;
  }
});

it('rejects workspace-only operators from strategic-plan creation before dispatch', async () => {
  let dispatched = false;
  const original = pythonClient.callPython;
  try {
    pythonClient.callPython = async () => { dispatched = true; return { status: 200, data: {}, headers: {} }; };
    await assert.rejects(executeCommand({
      commandId: 'director.strategic_plan.create', body: { title: 'Should be blocked' },
      user: { sub: 'workspace-owner-1', role: 'owner', scopes: ['control.write', 'director.write'], workspaceId: 'workspace-123', workspaceIds: ['workspace-123'], principalType: 'human', platformRole: '' },
      requestId: 'request-plan-denied', idempotencyKey: 'plan-denied-1',
    }), /Platform super-admin identity required/);
    assert.equal(dispatched, false);
  } finally { pythonClient.callPython = original; }
});
