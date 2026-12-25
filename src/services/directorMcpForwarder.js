'use strict';

const axios = require('axios');
const config = require('../config');
const {
  DIRECTOR_MCP_ROLE,
  buildContextCanonicalString,
  signContextString,
  generateRequestId,
} = require('../contracts/kdoDirectorMcp');

const SAFE_PROVENANCE = /^[\x20-\x7E]{1,256}$/;

function safeProvenanceHeader(headers, name) {
  const raw = headers?.[name];
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  return SAFE_PROVENANCE.test(value) ? value : null;
}

function mapForwardFailure(err) {
  const code = String(err?.code || '').toUpperCase();
  const message = String(err?.message || '').toLowerCase();
  if (code.includes('MAX_CONTENT_LENGTH') || code.includes('MAX_BODY_LENGTH')
    || message.includes('maxcontentlength') || message.includes('maxbodylength')) {
    return {
      status: 502,
      code: 'KDO_DIRECTOR_MCP_UPSTREAM_TOO_LARGE',
      message: 'The Director MCP backend response exceeded the bridge limit',
    };
  }
  if (code === 'ECONNABORTED' || code === 'ETIMEDOUT' || code === 'ECONNRESET'
    || message.includes('timeout') || message.includes('socket hang up')) {
    return { status: 504, code: 'KDO_DIRECTOR_MCP_UPSTREAM_TIMEOUT', message: 'The Director MCP backend timed out' };
  }
  return {
    status: 502,
    code: 'KDO_DIRECTOR_MCP_UPSTREAM_UNAVAILABLE',
    message: 'The Director MCP backend is unavailable',
  };
}

function parseUpstreamPayload(response) {
  const contentType = String(response.headers?.['content-type'] || '').toLowerCase();
  if (!contentType.includes('application/json')) return null;
  if (typeof response.data === 'string') {
    if (!response.data) return null;
    try {
      return JSON.parse(response.data);
    } catch {
      return null;
    }
  }
  if (response.data && typeof response.data === 'object') return response.data;
  return null;
}

/**
 * Single signed forwarding path for the read-only Director MCP bridge.
 *
 * The gateway signs the backend's exact five-field KCPG context envelope
 * (timestamp|request_id|workspace_id|actor_id|actor_role) with the shared
 * KCPG_CONTEXT_SIGNING_SECRET, and never forwards a platform role or a workload
 * dispatch target. The envelope request id is generated here for every call, so
 * the backend's per-(actor, request_id) replay store never sees a client-chosen
 * value and two client retries cannot collide.
 *
 * Returns a normalized outcome that never contains credentials or raw headers:
 *   { kind: 'transport_error', mapped: { status, code, message } }
 *   { kind: 'upstream', status, correlationId, retryAfter, payload }
 */
async function forwardSignedDirectorMcpRequest({ workspaceId, actorId, body }) {
  const timestamp = String(Date.now());
  const requestId = generateRequestId();
  const canonical = buildContextCanonicalString({
    timestamp,
    requestId,
    workspaceId,
    actorId,
    actorRole: DIRECTOR_MCP_ROLE,
  });
  const signature = signContextString(config.directorMcp.contextSigningSecret, canonical);

  let response;
  try {
    response = await axios({
      method: 'POST',
      url: `${config.python.baseUrl}${config.directorMcp.upstreamPath}`,
      data: JSON.stringify(body),
      headers: {
        Authorization: `Bearer ${config.directorMcp.token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'Accept-Encoding': 'identity',
        'User-Agent': `kcpg/${config.version}`,
        'X-Request-Id': requestId,
        'X-Correlation-ID': requestId,
        'X-KCPG-Context-Timestamp': timestamp,
        'X-KCPG-Context-Request-Id': requestId,
        'X-KCPG-Context-Workspace-Id': workspaceId,
        'X-KCPG-Context-Actor-Id': actorId,
        'X-KCPG-Context-Actor-Role': DIRECTOR_MCP_ROLE,
        'X-KCPG-Context-Signature': signature,
      },
      timeout: config.directorMcp.upstreamTimeoutMs,
      maxContentLength: config.directorMcp.maxResponseBytes,
      maxBodyLength: config.directorMcp.maxRequestBytes,
      maxRedirects: 0,
      validateStatus: () => true,
      decompress: false,
      responseType: 'text',
      transformResponse: [(data) => data],
    });
  } catch (err) {
    return { kind: 'transport_error', mapped: mapForwardFailure(err) };
  }

  return {
    kind: 'upstream',
    status: Number(response.status),
    correlationId: safeProvenanceHeader(response.headers, 'x-correlation-id'),
    retryAfter: safeProvenanceHeader(response.headers, 'retry-after'),
    payload: parseUpstreamPayload(response),
  };
}

module.exports = {
  forwardSignedDirectorMcpRequest,
  mapForwardFailure,
  parseUpstreamPayload,
};
