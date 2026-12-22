'use strict';

const crypto = require('crypto');

const JSON_RPC_VERSION = '2.0';
const MCP_ROLE = 'viewer';
const MCP_READ_SCOPE = 'kdo.testing.read';

// Conservative read-only bridge allowlist. The backend currently exposes 17
// tools; only these 12 are read-only and bounded. integration_probes is
// deliberately excluded because it performs outbound HTTP probes
// (openWorldHint=true) even though it is annotated readOnlyHint=true.
const READ_ONLY_TOOLS = Object.freeze([
  'kdo_testing_catalog',
  'kdo_testing_diagnostics',
  'kdo_testing_health',
  'kdo_testing_run_status',
  'kdo_testing_list_runs',
  'kdo_testing_evidence',
  'kdo_testing_registry',
  'kdo_testing_verify_run',
  'kdo_testing_certification_gate',
  'kdo_testing_director_advisory',
  'kdo_testing_worker_state',
  'kdo_testing_schedules',
]);

const READ_ONLY_TOOL_SET = new Set(READ_ONLY_TOOLS);

// Explicitly documented exclusions. Every mutation tool and every tool that
// reaches the open world must remain outside the bridge.
const EXCLUDED_TOOLS = Object.freeze([
  'kdo_testing_enqueue_run',
  'kdo_testing_execute_run',
  'kdo_testing_recover',
  'kdo_testing_certify',
  'kdo_testing_integration_probes',
]);

const ALLOWED_METHODS = Object.freeze(['initialize', 'ping', 'tools/list', 'tools/call']);

const SAFE_WORKSPACE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const SAFE_TENANT = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$/;
const SAFE_ACTOR = /^[\x21-\x7E]{1,256}$/;

function hasCanonicalSeparator(value) {
  return String(value || '').includes('|');
}

function isNotificationMethod(method) {
  return typeof method === 'string' && method.startsWith('notifications/');
}

function jsonRpcError(id, code, message, data) {
  const error = { code, message };
  if (data && typeof data === 'object') error.data = data;
  return { jsonrpc: JSON_RPC_VERSION, id: id ?? null, error };
}

function validateRequestEnvelope(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { ok: false, error: jsonRpcError(null, -32600, 'invalid_request') };
  }

  const id = Object.prototype.hasOwnProperty.call(payload, 'id') ? payload.id : null;
  if (payload.jsonrpc !== JSON_RPC_VERSION) {
    return { ok: false, error: jsonRpcError(id, -32600, 'invalid_jsonrpc_version') };
  }
  if (typeof payload.method !== 'string' || !payload.method) {
    return { ok: false, error: jsonRpcError(id, -32600, 'invalid_method') };
  }

  const method = payload.method;
  if (isNotificationMethod(method)) {
    return { ok: true, notification: true, method, id };
  }
  if (!ALLOWED_METHODS.includes(method)) {
    return { ok: false, error: jsonRpcError(id, -32601, 'method_not_found', { method }) };
  }
  if (method === 'tools/call') {
    const params = payload.params;
    if (!params || typeof params !== 'object' || Array.isArray(params)) {
      return { ok: false, error: jsonRpcError(id, -32602, 'params_must_be_object') };
    }
    if (typeof params.name !== 'string' || !params.name) {
      return { ok: false, error: jsonRpcError(id, -32602, 'tool_name_required') };
    }
    if (!READ_ONLY_TOOL_SET.has(params.name)) {
      return { ok: false, error: jsonRpcError(id, -32601, 'tool_not_allowed', { tool: params.name }) };
    }
    return { ok: true, method, id, tool: params.name };
  }
  return { ok: true, method, id };
}

function filterToolsListResult(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { payload, filtered: false };
  }
  const result = payload.result;
  if (!result || typeof result !== 'object' || !Array.isArray(result.tools)) {
    return { payload, filtered: false };
  }
  const tools = result.tools.filter((tool) => (
    tool && typeof tool === 'object' && READ_ONLY_TOOL_SET.has(tool.name)
  ));
  return {
    payload: { ...payload, result: { ...result, tools } },
    filtered: true,
  };
}

function buildCanonicalString({ tenantId, workspaceId, actorId, role, scopes, timestamp, nonce }) {
  return [tenantId, workspaceId, actorId, role, scopes, timestamp, nonce].join('|');
}

function signCanonicalString(secret, canonical) {
  return crypto.createHmac('sha256', secret).update(canonical).digest('hex');
}

function generateNonce() {
  return crypto.randomBytes(32).toString('hex');
}

module.exports = {
  JSON_RPC_VERSION,
  MCP_ROLE,
  MCP_READ_SCOPE,
  READ_ONLY_TOOLS,
  READ_ONLY_TOOL_SET,
  EXCLUDED_TOOLS,
  ALLOWED_METHODS,
  SAFE_WORKSPACE,
  SAFE_TENANT,
  SAFE_ACTOR,
  hasCanonicalSeparator,
  isNotificationMethod,
  jsonRpcError,
  validateRequestEnvelope,
  filterToolsListResult,
  buildCanonicalString,
  signCanonicalString,
  generateNonce,
};
