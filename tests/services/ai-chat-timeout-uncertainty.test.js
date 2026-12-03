'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const pythonClient = require('../../src/services/pythonClient');
const commandTransactions = require('../../src/services/commandTransaction');
const authorityGuard = require('../../src/services/authorityGuard');
const { executeCommand } = require('../../src/services/commandPolicy');

it('keeps a timed-out AI chat uncertain and never replays provider work automatically', async () => {
  const originals = {
    authorizeActuation: authorityGuard.authorizeActuation,
    find: commandTransactions.find,
    create: commandTransactions.create,
    transition: commandTransactions.transition,
    findByTransactionId: commandTransactions.findByTransactionId,
    callPython: pythonClient.callPython,
  };

  let transaction = null;
  const dispatches = [];
  try {
    authorityGuard.authorizeActuation = async () => ({
      allowed: true,
      autonomyLevel: 'L1',
      lease: null,
    });

    commandTransactions.find = async () => transaction;
    commandTransactions.create = async (args) => {
      transaction = {
        commandId: args.commandId,
        transactionId: 'tx-ai-chat-timeout',
        actorId: args.actorId,
        workspaceId: args.workspaceId,
        idempotencyKey: args.idempotencyKey,
        phase: 'queued',
        verification: { outcome: 'not_started', evidence: [] },
        version: 1,
      };
      return { created: true, transaction };
    };
    commandTransactions.transition = async (current, phase, patch = {}) => {
      transaction = {
        ...current,
        ...patch,
        phase,
        version: Number(current.version || 0) + 1,
      };
      return transaction;
    };
    commandTransactions.findByTransactionId = async () => transaction;

    pythonClient.callPython = async (args) => {
      dispatches.push(args);
      const error = new Error('Python upstream request timed out');
      error.code = 'ECONNABORTED';
      throw error;
    };

    const command = {
      commandId: 'ai.chat',
      body: {
        message: 'Analyse the supplied fictional grocery-shop scenario.',
        context: { advisory_only: true },
        workspace_id: 'workspace-ai-chat-timeout',
      },
      user: {
        sub: 'operator-ai-chat-timeout',
        role: 'operator',
        scopes: ['control.write', 'ai.write'],
        workspaceId: 'workspace-ai-chat-timeout',
        workspaceIds: ['workspace-ai-chat-timeout'],
      },
      requestId: 'request-ai-chat-timeout',
      idempotencyKey: 'idem-ai-chat-timeout',
    };

    const first = await executeCommand(command);

    assert.equal(dispatches.length, 1);
    assert.equal(dispatches[0].method, 'POST');
    assert.equal(dispatches[0].path, '/api/v1/ai/chat');
    assert.equal(dispatches[0].timeout, 90_000);
    assert.equal(first.ok, false);
    assert.equal(first.status, 202);
    assert.equal(first.uncertain, true);
    assert.equal(first.transaction.phase, 'uncertain');
    assert.equal(first.transaction.verification.outcome, 'unknown');
    assert.equal(first.transaction.failure.code, 'ECONNABORTED');

    // Repeating the same idempotency key after an ambiguous transport outcome
    // returns the durable uncertainty; it must not invoke the provider again.
    const replay = await executeCommand(command);

    assert.equal(replay.ok, false);
    assert.equal(replay.status, 202);
    assert.equal(replay.uncertain, true);
    assert.equal(replay.replay, true);
    assert.equal(replay.transaction.phase, 'uncertain');
    assert.equal(dispatches.length, 1);
  } finally {
    authorityGuard.authorizeActuation = originals.authorizeActuation;
    commandTransactions.find = originals.find;
    commandTransactions.create = originals.create;
    commandTransactions.transition = originals.transition;
    commandTransactions.findByTransactionId = originals.findByTransactionId;
    pythonClient.callPython = originals.callPython;
  }
});
