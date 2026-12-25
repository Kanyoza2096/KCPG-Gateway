'use strict';

const crypto = require('crypto');
const contract = require('../contracts/directorOAuth');
const store = require('./oauthStore');
const clientMetadata = require('./oauthClientMetadata');

// private_key_jwt client authentication (RFC 7523 §2.2 / OpenID Connect Core
// §9) for CIMD clients that publish a public JWKS. No shared secret exists in
// this model, so the assertion is the only client authentication this
// authorization server accepts besides public-client `none`.

const MAX_ASSERTION_LENGTH = 8_192;
const MAX_ASSERTION_LIFETIME_SECONDS = 300;
const CLOCK_SKEW_SECONDS = 60;
const ALGORITHMS = Object.freeze(['ES256', 'RS256']);

class ClientAssertionError extends Error {
  constructor(reason) {
    super('Client assertion is not acceptable');
    this.name = 'ClientAssertionError';
    this.code = 'invalid_client';
    this.reason = String(reason || 'invalid_client_assertion');
  }
}

function decodeSegment(segment) {
  return JSON.parse(Buffer.from(String(segment), 'base64url').toString('utf8'));
}

async function verifySignature({ alg, kid, jwksUri, signingInput, signature }) {
  const jwks = await clientMetadata.fetchJwks(jwksUri);
  const jwk = jwks.keys.find((key) => key && key.kid === kid);
  if (!jwk) throw new ClientAssertionError('client_assertion_unknown_kid');
  if (jwk.alg && jwk.alg !== alg) throw new ClientAssertionError('client_assertion_alg_mismatch');
  if (jwk.use && jwk.use !== 'sig') throw new ClientAssertionError('client_assertion_key_not_for_signing');
  if (jwk.key_ops && Array.isArray(jwk.key_ops) && !jwk.key_ops.includes('verify')) {
    throw new ClientAssertionError('client_assertion_key_not_for_verify');
  }

  let publicKey;
  try {
    publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  } catch {
    throw new ClientAssertionError('client_assertion_key_invalid');
  }

  let valid = false;
  try {
    if (alg === 'ES256') {
      valid = crypto.verify('sha256', signingInput, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature);
    } else {
      valid = crypto.verify('RSA-SHA256', signingInput, publicKey, signature);
    }
  } catch {
    valid = false;
  }
  if (!valid) throw new ClientAssertionError('client_assertion_signature_invalid');
}

/**
 * Verify a client assertion against the client's published JWKS and reject any
 * replayed jti. Returns the verified header for audit logging (never the token).
 */
async function verifyClientAssertion({ assertion, client, tokenEndpointUrl }) {
  if (typeof assertion !== 'string' || !assertion || assertion.length > MAX_ASSERTION_LENGTH) {
    throw new ClientAssertionError('client_assertion_malformed');
  }
  if (!client || !Array.isArray(client.auth_methods) || !client.auth_methods.includes('private_key_jwt')) {
    throw new ClientAssertionError('client_assertion_method_not_registered');
  }
  if (!client.jwks_uri) throw new ClientAssertionError('client_assertion_jwks_missing');

  const parts = assertion.split('.');
  if (parts.length !== 3) throw new ClientAssertionError('client_assertion_malformed');

  let header;
  let payload;
  try {
    header = decodeSegment(parts[0]);
    payload = decodeSegment(parts[1]);
  } catch {
    throw new ClientAssertionError('client_assertion_malformed');
  }
  if (!header || typeof header !== 'object' || typeof payload !== 'object') {
    throw new ClientAssertionError('client_assertion_malformed');
  }
  if (!ALGORITHMS.includes(header.alg)) throw new ClientAssertionError('client_assertion_alg_not_allowed');
  if (typeof header.kid !== 'string' || !header.kid || header.kid.length > 256) {
    throw new ClientAssertionError('client_assertion_kid_required');
  }
  if (header.typ && header.typ !== 'JWT') throw new ClientAssertionError('client_assertion_typ_invalid');

  if (payload.iss !== client.client_id || payload.sub !== client.client_id) {
    throw new ClientAssertionError('client_assertion_subject_mismatch');
  }
  const audience = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!audience.includes(tokenEndpointUrl)) {
    throw new ClientAssertionError('client_assertion_audience_mismatch');
  }

  const now = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(payload.exp) || !Number.isFinite(payload.iat)) {
    throw new ClientAssertionError('client_assertion_time_claims_required');
  }
  if (payload.exp <= now) throw new ClientAssertionError('client_assertion_expired');
  if (payload.exp - now > MAX_ASSERTION_LIFETIME_SECONDS + CLOCK_SKEW_SECONDS) {
    throw new ClientAssertionError('client_assertion_lifetime_too_long');
  }
  if (payload.iat > now + CLOCK_SKEW_SECONDS) throw new ClientAssertionError('client_assertion_issued_in_future');
  if (payload.exp <= payload.iat) throw new ClientAssertionError('client_assertion_lifetime_invalid');
  if (payload.nbf !== undefined && (!Number.isFinite(payload.nbf) || payload.nbf > now + CLOCK_SKEW_SECONDS)) {
    throw new ClientAssertionError('client_assertion_not_yet_valid');
  }
  if (typeof payload.jti !== 'string' || !/^[\x21-\x7E]{1,256}$/.test(payload.jti)) {
    throw new ClientAssertionError('client_assertion_jti_required');
  }

  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');
  const signature = Buffer.from(parts[2], 'base64url');
  if (!signature.length) throw new ClientAssertionError('client_assertion_signature_invalid');
  await verifySignature({
    alg: header.alg,
    kid: header.kid,
    jwksUri: client.jwks_uri,
    signingInput,
    signature,
  });

  const replayTtl = Math.max(1, Math.min(
    (payload.exp - now) + CLOCK_SKEW_SECONDS,
    MAX_ASSERTION_LIFETIME_SECONDS + CLOCK_SKEW_SECONDS
  ));
  const fresh = await store.rememberClientAssertion(
    contract.tokenHash(`${client.client_id}|${payload.jti}`),
    replayTtl
  );
  if (!fresh) throw new ClientAssertionError('client_assertion_replayed');

  return { alg: header.alg, kid: header.kid };
}

module.exports = {
  ClientAssertionError,
  ALGORITHMS,
  verifyClientAssertion,
};
