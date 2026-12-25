'use strict';

const crypto = require('crypto');

const JSON_RPC_VERSION = '2.0';

// The gateway always presents the backend read-only workspace role. A caller
// with operator/admin/owner authority never widens Director MCP authority.
const DIRECTOR_MCP_ROLE = 'viewer';

// Gateway-side authority requirement for the KCPG session. It is a local check
// only and is never forwarded to the backend.
const DIRECTOR_REQUIRED_SCOPE = 'control.read';

// The complete read-only Director projection surface. Every name mirrors one
// backend tool that delegates to an existing workspace-scoped Director GET
// route. The list is exact: an unlisted name is rejected at the gateway.
const DIRECTOR_READ_TOOLS = Object.freeze([
  'director_list_missions',
  'director_mission_health',
  'director_task_status',
  'director_task_evidence',
  'director_list_proposals',
]);

const DIRECTOR_READ_TOOL_SET = new Set(DIRECTOR_READ_TOOLS);

// Documented non-surface. The backend exposes no such tool today; these names
// pin the guarantee that any future dispatch/mutation/administrative tool is
// still rejected by the allowlist above.
const EXCLUDED_TOOLS = Object.freeze([
  'director_status',
  'director_platform_state',
  'director_dispatch_task',
  'director_execute_mission',
  'director_admit_mission',
  'director_approve_proposal',
  'director_reject_proposal',
  'director_publish_handoff',
  'director_certify',
  'director_deploy',
  'director_recover',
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
    if (!DIRECTOR_READ_TOOL_SET.has(params.name)) {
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
    tool && typeof tool === 'object' && DIRECTOR_READ_TOOL_SET.has(tool.name)
  ));
  return {
    payload: { ...payload, result: { ...result, tools } },
    filtered: true,
  };
}

/**
 * Backend canonical string for the KCPG signed actor envelope. The backend
 * verifies exactly this five-field form when no platform role is present; the
 * gateway never forwards a platform role, so it never signs the six-field form.
 */
function buildContextCanonicalString({ timestamp, requestId, workspaceId, actorId, actorRole }) {
  return [timestamp, requestId, workspaceId, actorId, actorRole].join('|');
}

function signContextString(secret, canonical) {
  return crypto.createHmac('sha256', secret).update(canonical).digest('hex');
}

/**
 * Fresh server-side envelope request id. The backend rejects a replayed
 * (actor, request_id) pair, so the gateway must never reuse a client-supplied
 * value for the signed envelope.
 */
function generateRequestId() {
  return crypto.randomUUID();
}

module.exports = {
  JSON_RPC_VERSION,
  DIRECTOR_MCP_ROLE,
  DIRECTOR_REQUIRED_SCOPE,
  DIRECTOR_READ_TOOLS,
  DIRECTOR_READ_TOOL_SET,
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
  buildContextCanonicalString,
  signContextString,
  generateRequestId,
};
