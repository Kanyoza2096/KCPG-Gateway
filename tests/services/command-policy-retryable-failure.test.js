'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { isConfirmedNoSideEffects, safeUpstreamFailureCode } = require('../../src/services/commandPolicy');

describe('retry-safe upstream failure reconciliation', () => {
  it('recognizes an explicit retryable 503 with no side effects', () => {
    const err = {
      status: 502,
      details: {
        status: 503,
        data: {
          detail: {
            code: 'STRATEGIC_PLANNER_UNAVAILABLE',
            message: 'provider quota exhausted',
            retryable: true,
            side_effects: false,
          },
        },
      },
    };
    assert.equal(isConfirmedNoSideEffects(err), true);
  });

  it('does not classify a generic upstream 503 as safe to retry', () => {
    assert.equal(isConfirmedNoSideEffects({
      status: 502,
      details: { status: 503, data: { detail: 'service unavailable' } },
    }), false);
  });

  it('does not classify a response with possible side effects as safe to retry', () => {
    assert.equal(isConfirmedNoSideEffects({
      status: 502,
      details: {
        status: 503,
        data: { detail: { retryable: true, side_effects: true } },
      },
    }), false);
  });
});


describe('safe upstream failure diagnostics', () => {
  it('preserves a bounded machine-readable detail code', () => {
    assert.equal(
      safeUpstreamFailureCode({ detail: 'plan_step_count_invalid' }),
      'plan_step_count_invalid',
    );
    assert.equal(
      safeUpstreamFailureCode({ detail: { code: 'STRATEGIC_PLANNER_UNAVAILABLE', message: 'provider timeout' } }),
      'STRATEGIC_PLANNER_UNAVAILABLE',
    );
  });

  it('does not persist arbitrary upstream response text', () => {
    assert.equal(
      safeUpstreamFailureCode({ detail: 'Provider error: sensitive response content' }),
      null,
    );
    assert.equal(
      safeUpstreamFailureCode({ detail: { message: 'sensitive response content' } }),
      null,
    );
  });
});
