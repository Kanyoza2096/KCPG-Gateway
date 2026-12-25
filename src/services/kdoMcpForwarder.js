'use strict';

const axios = require('axios');
const config = require('../config');
const {
  MCP_ROLE,
  MCP_READ_SCOPE,
  buildCanonicalString,
  signCanonicalString,
  generateNonce,
} = require('../contracts/kdoSystemTestingMcp');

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
    return { status: 502, code: 'KDO_MCP_UPSTREAM_TOO_LARGE', message: 'The KDO MCP backend response exceeded the bridge limit' };
  }
  if (code === 'ECONNABORTED' || code === 'ETIMEDOUT' || code === 'ECONNRESET'
    || message.includes('timeout') || message.includes('socket hang up')) {
    return { status: 504, code: 'KDO_MCP_UPSTREAM_TIMEOUT', message: 'The KDO MCP backend timed out' };
  }
  return { status: 502, code: 'KDO_MCP_UPSTREAM_UNAVAILABLE', message: 'The KDO MCP backend is unavailable' };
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
 * Single signed forwarding path for the read-only KDO System Testing MCP
 * bridge. Both the production JSON-RPC route and the operator smoke test use
 * this function so identity construction, signing, header shape, timeouts and
 * transport limits can never diverge.
 *
 * Returns a normalized outcome that never contains credentials or raw headers:
 *   { kind: 'transport_error', mapped: { status, code, message } }
 *   { kind: 'upstream', status, correlationId, retryAfter, payload }
 */
async function forwardSignedMcpRequest({ tenantId, workspaceId, actorId, body, requestId }) {
  const timestamp = String(Date.now());
  const nonce = generateNonce();
  const canonical = buildCanonicalString({
    tenantId,
    workspaceId,
    actorId,
    role: MCP_ROLE,
    scopes: MCP_READ_SCOPE,
    timestamp,
    nonce,
  });
  const signature = signCanonicalString(config.kdoMcp.signingSecret, canonical);
  const requestIdValue = requestId || generateNonce();

  let response;
  try {
    response = await axios({
      method: 'POST',
      url: `${config.python.baseUrl}${config.kdoMcp.upstreamPath}`,
      data: JSON.stringify(body),
      headers: {
        Authorization: `Bearer ${config.kdoMcp.token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'Accept-Encoding': 'identity',
        'User-Agent': `kcpg/${config.version}`,
        'X-Request-Id': requestIdValue,
        'X-Correlation-ID': requestIdValue,
        'X-KDO-MCP-Tenant-Id': tenantId,
        'X-KDO-MCP-Workspace-Id': workspaceId,
        'X-KDO-MCP-Actor-Id': actorId,
        'X-KDO-MCP-Role': MCP_ROLE,
        'X-KDO-MCP-Scopes': MCP_READ_SCOPE,
        'X-KDO-MCP-Timestamp': timestamp,
        'X-KDO-MCP-Nonce': nonce,
        'X-KDO-MCP-Signature': signature,
      },
      timeout: config.kdoMcp.upstreamTimeoutMs,
      maxContentLength: config.kdoMcp.maxResponseBytes,
      maxBodyLength: config.kdoMcp.maxRequestBytes,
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
  forwardSignedMcpRequest,
  mapForwardFailure,
  parseUpstreamPayload,
};
