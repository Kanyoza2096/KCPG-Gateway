'use strict';

const config = require('../config');
const {
  READ_ONLY_TOOL_SET,
  filterToolsListResult,
} = require('../contracts/kdoSystemTestingMcp');
const { forwardSignedMcpRequest } = require('./kdoMcpForwarder');

const HEALTH_TOOL = 'kdo_testing_health';
const MCP_PROTOCOL_VERSION = '2025-06-18';
// Only short, token-style scalars are projected from backend results. Free-form
// text, URLs and anything with spaces or punctuation outside this set is
// dropped so a backend reason can never become a sensitive payload echo.
const SAFE_TOKEN = /^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,119}$/;

const SMOKE_CLIENT = Object.freeze({
  name: 'kcpg-kdo-mcp-smoke',
  version: config.version,
});

// Classify recognized health statuses into an explicit state so a tool-call
// success is never confused with a healthy backend. Step-level `ok` means the
// call completed and returned a recognized status; `state`/`healthy` describe
// the reported health.
const HEALTH_STATUS_CLASSES = Object.freeze(new Map([
  ['ok', 'healthy'],
  ['healthy', 'healthy'],
  ['up', 'healthy'],
  ['pass', 'healthy'],
  ['passing', 'healthy'],
  ['ready', 'healthy'],
  ['degraded', 'degraded'],
  ['warn', 'degraded'],
  ['warning', 'degraded'],
  ['starting', 'degraded'],
  ['initializing', 'degraded'],
  ['unknown', 'degraded'],
  ['error', 'unhealthy'],
  ['failed', 'unhealthy'],
  ['fail', 'unhealthy'],
  ['down', 'unhealthy'],
  ['unavailable', 'unhealthy'],
  ['unhealthy', 'unhealthy'],
  ['critical', 'unhealthy'],
  ['not_ready', 'unhealthy'],
  ['notready', 'unhealthy'],
]));

// Stable, non-sensitive failure reasons. The gateway never echoes upstream
// messages, bodies, headers or identifiers other than these codes.
const REASON = Object.freeze({
  UPSTREAM_AUTH_REJECTED: 'upstream_auth_rejected',
  BACKEND_UNAVAILABLE: 'backend_unavailable',
  UPSTREAM_RATE_LIMITED: 'upstream_rate_limited',
  UPSTREAM_SCHEMA_INVALID: 'upstream_schema_invalid',
  UPSTREAM_UNEXPECTED_STATUS: 'upstream_unexpected_status',
  JSONRPC_ERROR: 'jsonrpc_error',
  INVALID_RESULT: 'invalid_result',
  TOOL_REPORTED_ERROR: 'tool_reported_error',
  PROTOCOL_VERSION_MISSING: 'protocol_version_missing',
  PROTOCOL_VERSION_MISMATCH: 'protocol_version_mismatch',
  HEALTH_TOOL_NOT_ADVERTISED: 'health_tool_not_advertised',
  HEALTH_STATUS_MISSING: 'health_status_missing',
  HEALTH_STATUS_UNRECOGNIZED: 'health_status_unrecognized',
});

function safeText(value, max = 120) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > max) return null;
  return SAFE_TOKEN.test(trimmed) ? trimmed : null;
}

function firstScalar(source, keys, max) {
  if (!source || typeof source !== 'object') return null;
  for (const key of keys) {
    if (!Object.prototype.hasOwnProperty.call(source, key)) continue;
    const value = source[key];
    if (typeof value === 'number' && Number.isFinite(value)) return value;
    if (typeof value === 'boolean') return value;
    const text = safeText(value, max);
    if (text !== null) return text;
  }
  return null;
}

function classifyOutcome(outcome) {
  if (outcome.kind === 'transport_error') {
    return { ok: false, reason: outcome.mapped.code, errorCode: null, payload: null };
  }

  const { status, payload } = outcome;
  if (status === 401 || status === 403) {
    return { ok: false, reason: REASON.UPSTREAM_AUTH_REJECTED, errorCode: null, payload: null };
  }
  if (status === 404) {
    return { ok: false, reason: REASON.BACKEND_UNAVAILABLE, errorCode: null, payload: null };
  }
  if (status === 429) {
    return { ok: false, reason: REASON.UPSTREAM_RATE_LIMITED, errorCode: null, payload: null };
  }
  if (!payload || typeof payload !== 'object') {
    return { ok: false, reason: REASON.UPSTREAM_SCHEMA_INVALID, errorCode: null, payload: null };
  }
  if (payload.error) {
    const code = Number(payload.error.code);
    return {
      ok: false,
      reason: REASON.JSONRPC_ERROR,
      errorCode: Number.isInteger(code) ? code : null,
      payload: null,
    };
  }
  if (status !== 200) {
    return { ok: false, reason: REASON.UPSTREAM_UNEXPECTED_STATUS, errorCode: null, payload: null };
  }
  return { ok: true, reason: null, errorCode: null, payload };
}

function requestContext(context) {
  return {
    tenantId: context.tenantId,
    workspaceId: context.workspaceId,
    actorId: context.actorId,
    requestId: context.requestId,
  };
}

async function runInitialize(context) {
  const started = Date.now();
  const outcome = await forwardSignedMcpRequest({
    ...requestContext(context),
    body: {
      jsonrpc: '2.0',
      id: 'kcpg-mcp-smoke-initialize',
      method: 'initialize',
      params: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: SMOKE_CLIENT,
      },
    },
  });
  const classified = classifyOutcome(outcome);
  const latencyMs = Date.now() - started;
  if (!classified.ok) {
    return {
      ok: false,
      reason: classified.reason,
      errorCode: classified.errorCode,
      latencyMs,
      protocolVersion: null,
      expectedProtocolVersion: MCP_PROTOCOL_VERSION,
    };
  }
  const result = classified.payload.result;
  if (!result || typeof result !== 'object') {
    return {
      ok: false,
      reason: REASON.INVALID_RESULT,
      errorCode: null,
      latencyMs,
      protocolVersion: null,
      expectedProtocolVersion: MCP_PROTOCOL_VERSION,
    };
  }

  const observed = safeText(result.protocolVersion, 64);
  if (!observed) {
    return {
      ok: false,
      reason: REASON.PROTOCOL_VERSION_MISSING,
      errorCode: null,
      latencyMs,
      protocolVersion: null,
      expectedProtocolVersion: MCP_PROTOCOL_VERSION,
    };
  }
  if (observed !== MCP_PROTOCOL_VERSION) {
    return {
      ok: false,
      reason: REASON.PROTOCOL_VERSION_MISMATCH,
      errorCode: null,
      latencyMs,
      protocolVersion: observed,
      expectedProtocolVersion: MCP_PROTOCOL_VERSION,
    };
  }

  return {
    ok: true,
    reason: null,
    errorCode: null,
    latencyMs,
    protocolVersion: observed,
    expectedProtocolVersion: MCP_PROTOCOL_VERSION,
  };
}

async function runToolsList(context) {
  const started = Date.now();
  const outcome = await forwardSignedMcpRequest({
    ...requestContext(context),
    body: {
      jsonrpc: '2.0',
      id: 'kcpg-mcp-smoke-tools',
      method: 'tools/list',
    },
  });
  const classified = classifyOutcome(outcome);
  const latencyMs = Date.now() - started;
  if (!classified.ok) {
    return { ok: false, reason: classified.reason, errorCode: classified.errorCode, latencyMs, toolCount: 0, tools: [], excludedFiltered: 0 };
  }
  const result = classified.payload.result;
  if (!result || !Array.isArray(result.tools)) {
    return { ok: false, reason: REASON.INVALID_RESULT, errorCode: null, latencyMs, toolCount: 0, tools: [], excludedFiltered: 0 };
  }

  const advertised = result.tools
    .map((tool) => (tool && typeof tool.name === 'string' ? tool.name : null))
    .filter(Boolean);
  const filtered = filterToolsListResult(classified.payload);
  const tools = filtered.payload.result.tools
    .map((tool) => tool && tool.name)
    .filter((name) => typeof name === 'string' && READ_ONLY_TOOL_SET.has(name));
  const excludedFiltered = advertised.filter((name) => !READ_ONLY_TOOL_SET.has(name)).length;

  if (!tools.includes(HEALTH_TOOL)) {
    return {
      ok: false,
      reason: REASON.HEALTH_TOOL_NOT_ADVERTISED,
      errorCode: null,
      latencyMs,
      toolCount: tools.length,
      tools,
      excludedFiltered,
    };
  }

  return {
    ok: true,
    reason: null,
    errorCode: null,
    latencyMs,
    toolCount: tools.length,
    tools,
    excludedFiltered,
  };
}

function extractHealth(result) {
  let source = result.structuredContent;
  if ((!source || typeof source !== 'object') && Array.isArray(result.content)) {
    const textPart = result.content.find((part) => (
      part && part.type === 'text' && typeof part.text === 'string' && part.text.length <= 512
    ));
    if (textPart) {
      try {
        const parsed = JSON.parse(textPart.text);
        if (parsed && typeof parsed === 'object') source = parsed;
      } catch {
        source = null;
      }
    }
  }
  return {
    status: firstScalar(source, ['status', 'health', 'state'], 64),
    reason: firstScalar(source, ['reason', 'status_reason', 'health_reason'], 120),
  };
}

async function runHealthCall(context) {
  const started = Date.now();
  const outcome = await forwardSignedMcpRequest({
    ...requestContext(context),
    body: {
      jsonrpc: '2.0',
      id: 'kcpg-mcp-smoke-health',
      method: 'tools/call',
      params: { name: HEALTH_TOOL, arguments: {} },
    },
  });
  const classified = classifyOutcome(outcome);
  const latencyMs = Date.now() - started;
  if (!classified.ok) {
    return {
      ok: false,
      reason: classified.reason,
      errorCode: classified.errorCode,
      latencyMs,
      status: null,
      state: null,
      healthy: false,
      reasonDetail: null,
    };
  }
  const result = classified.payload.result;
  if (!result || typeof result !== 'object') {
    return {
      ok: false,
      reason: REASON.INVALID_RESULT,
      errorCode: null,
      latencyMs,
      status: null,
      state: null,
      healthy: false,
      reasonDetail: null,
    };
  }
  if (result.isError === true) {
    return {
      ok: false,
      reason: REASON.TOOL_REPORTED_ERROR,
      errorCode: null,
      latencyMs,
      status: null,
      state: null,
      healthy: false,
      reasonDetail: null,
    };
  }
  const health = extractHealth(result);
  const observedStatus = typeof health.status === 'string'
    ? health.status.trim().toLowerCase()
    : null;
  if (!observedStatus) {
    return {
      ok: false,
      reason: REASON.HEALTH_STATUS_MISSING,
      errorCode: null,
      latencyMs,
      status: null,
      state: null,
      healthy: false,
      reasonDetail: health.reason,
    };
  }
  const state = HEALTH_STATUS_CLASSES.get(observedStatus) || null;
  if (!state) {
    return {
      ok: false,
      reason: REASON.HEALTH_STATUS_UNRECOGNIZED,
      errorCode: null,
      latencyMs,
      status: observedStatus,
      state: null,
      healthy: false,
      reasonDetail: health.reason,
    };
  }
  // The call succeeded and the status is recognized. `ok` is transport/tool
  // success; `healthy`/`state` carry the reported health and drive the overall
  // smoke result.
  return {
    ok: true,
    reason: null,
    errorCode: null,
    latencyMs,
    status: observedStatus,
    state,
    healthy: state === 'healthy',
    reasonDetail: health.reason,
  };
}

/**
 * Exercise the live gateway->backend read-only MCP path with three JSON-RPC
 * calls over the exact signing/forwarding path used by the production bridge.
 * Returns a sanitized report only; never credentials, signatures, nonces,
 * upstream headers or raw payloads.
 */
async function runKdoMcpSmoke({ tenantId, workspaceId, actorId, requestId }) {
  const started = Date.now();
  const context = { tenantId, workspaceId, actorId, requestId };

  const initialize = await runInitialize(context);
  const toolsList = await runToolsList(context);
  const health = await runHealthCall(context);

  const transportOk = initialize.ok && toolsList.ok && health.ok;
  const healthy = transportOk && health.healthy === true;

  return {
    ok: healthy,
    transportOk,
    protocolVersion: initialize.ok ? initialize.protocolVersion : null,
    expectedProtocolVersion: MCP_PROTOCOL_VERSION,
    toolCount: toolsList.toolCount,
    tools: toolsList.tools,
    health: {
      status: health.status,
      state: health.state,
      healthy: health.healthy,
      reason: health.reasonDetail,
    },
    steps: { initialize, toolsList, health },
    elapsedMs: Date.now() - started,
  };
}

module.exports = {
  HEALTH_TOOL,
  MCP_PROTOCOL_VERSION,
  REASON,
  runKdoMcpSmoke,
};
