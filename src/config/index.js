'use strict';

const path = require('path');
require('dotenv').config({ path: path.resolve(process.cwd(), '.env') });

const { z } = require('zod');
const { SAFE_WORKSPACE, SAFE_TENANT } = require('../contracts/kdoSystemTestingMcp');

function parseKdoMcpTenantMap(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    return { map: {}, error: 'tenant_map_not_configured' };
  }

  let parsedMap;
  try {
    parsedMap = JSON.parse(String(raw));
  } catch {
    return { map: {}, error: 'tenant_map_invalid_json' };
  }
  if (!parsedMap || typeof parsedMap !== 'object' || Array.isArray(parsedMap)) {
    return { map: {}, error: 'tenant_map_invalid' };
  }

  const map = {};
  for (const [rawWorkspaceId, rawTenantId] of Object.entries(parsedMap)) {
    const workspaceId = String(rawWorkspaceId || '').trim();
    const tenantId = String(rawTenantId || '').trim();
    if (workspaceId === 'platform') return { map: {}, error: 'tenant_map_platform_not_allowed' };
    if (!SAFE_WORKSPACE.test(workspaceId) || !SAFE_TENANT.test(tenantId)) {
      return { map: {}, error: 'tenant_map_invalid_entry' };
    }
    map[workspaceId] = tenantId;
  }

  if (!Object.keys(map).length) return { map: {}, error: 'tenant_map_not_configured' };
  return { map, error: null };
}

// Same rules as the System Testing tenant map: explicit operator entries only,
// no `platform` scope, and no inherited object properties.
const parseDirectorMcpWorkspaceMap = parseKdoMcpTenantMap;

const {
  MCP_RESOURCE_PATH,
  OAUTH_BASE_PATH,
  AUTHORIZATION_ENDPOINT_PATH,
  DECISION_ENDPOINT_PATH,
  TOKEN_ENDPOINT_PATH,
  REVOCATION_ENDPOINT_PATH,
  PROTECTED_RESOURCE_METADATA_PATH,
  AUTHORIZATION_SERVER_METADATA_PATH,
  parseSecureUrl,
  isSafeHost,
} = require('../contracts/directorOAuth');

function parseAllowedClientHosts(raw) {
  const value = String(raw || '').trim();
  if (!value) return { hosts: [], error: null };
  const hosts = [];
  for (const entry of value.split(',')) {
    const host = entry.trim().toLowerCase();
    if (!host) continue;
    if (!isSafeHost(host)) return { hosts: [], error: 'allowed_hosts_invalid_entry' };
    hosts.push(host);
  }
  return { hosts: [...new Set(hosts)], error: null };
}

const schema = z.object({
  PORT: z.coerce.number().int().positive().default(3100),
  NODE_ENV: z.enum(['development', 'staging', 'production', 'test']).default('development'),
  LOG_LEVEL: z.enum(['debug', 'info', 'warn', 'error']).default('info'),

  PYTHON_CORE_BASE_URL: z.string().url().default('http://127.0.0.1:10000'),
  PYTHON_SERVICE_TOKEN: z.string().optional(),
  
  // ADDED: Master API Token for direct Python backend authentication
  MASTER_API_TOKEN: z.string().optional(),
  
  KCPG_CONTEXT_SIGNING_SECRET: z.string().optional(),
  KCPG_PUBLIC_ORIGIN: z.string().default(''),
  IDENTITY_EXCHANGE_ENABLED: z.string().transform((v) => v === 'true' || v === '1').default('false'), // Fail-closed: sessions are unavailable unless canonical exchange is enabled
  PROXY_ENABLED: z.string().transform((v) => v === 'true' || v === '1').default('false'),
  VERSION: z.string().default('0.6.0'),
  COOKIE_SAME_SITE: z.enum(['lax', 'strict', 'none']).default('lax'),
  TRUST_PROXY: z.coerce.number().int().min(0).max(2).default(0),

  REDIS_URL: z.string().default('redis://127.0.0.1:6379'),
  REDIS_EVENT_CHANNEL: z.string().default('kanyoza:events'),
  REDIS_REQUIRED: z
    .string()
    .transform((v) => v === 'true' || v === '1')
    .default('false'),

  JWT_SECRET: z.string().min(16).default('dev-jwt-secret-change-in-production'),
  JWT_ISSUER: z.string().optional().default(''),
  JWT_AUDIENCE: z.string().default('kcpg'),
  AUTH_DISABLED: z
    .string()
    .transform((v) => v === 'true' || v === '1')
    .default('false'),


  CORS_ORIGINS: z
    .string()
    .default('http://localhost:5173,http://localhost:3000')
    .transform((s) =>
      s
        .split(',')
        .map((o) => o.trim())
        .filter(Boolean)
    ),

  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(60_000),
  RATE_LIMIT_MAX: z.coerce.number().int().positive().default(120),

  OVERVIEW_CACHE_TTL_MS: z.coerce.number().int().positive().default(3_000),
  COMMAND_TRANSACTION_TTL_MS: z.coerce.number().int().positive().default(2_592_000_000),
  METRICS_SCRAPE_TOKEN: z.string().optional(),

  KCPG_EVENT_SIGNING_SECRET: z.string().optional(),
  PYTHON_EVENT_SIGNING_SECRET: z.string().optional(),

  EVENT_MAX_SKEW_MS: z.coerce.number().int().positive().default(300_000),
  REQUIRE_EVENT_SIGNATURE: z.string().transform((v) => v === 'true' || v === '1').default('false'),

  // Read-only workspace inspection adapter (Stage 1). Disabled until the
  // backend inspection contract is merged and an operator deliberately enables it.
  INSPECTION_ADAPTER_ENABLED: z.string().transform((v) => v === 'true' || v === '1').default('false'),
  INSPECTION_UPSTREAM_TIMEOUT_MS: z.coerce.number().int().min(100).max(30_000).default(8_000),
  INSPECTION_MAX_RESPONSE_BYTES: z.coerce.number().int().min(1_024).max(4_194_304).default(262_144),
  INSPECTION_RATE_LIMIT_MAX: z.coerce.number().int().min(1).max(600).default(60),
  INSPECTION_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1_000).max(3_600_000).default(60_000),

  // Read-only KDO System Testing MCP bridge. Disabled by default. The backend
  // MCP token and signing secret are distinct service credentials; never reuse
  // PYTHON_SERVICE_TOKEN, KCPG_CONTEXT_SIGNING_SECRET or event-signing secrets.
  KDO_SYSTEM_TESTING_MCP_ENABLED: z.string().transform((v) => v === 'true' || v === '1').default('false'),
  KDO_SYSTEM_TESTING_MCP_TOKEN: z.string().optional(),
  KDO_SYSTEM_TESTING_MCP_SIGNING_SECRET: z.string().optional(),
  // Trusted operator-owned workspace -> tenant map. Tenant is never inferred
  // from request data. Every enabled workspace must have an explicit entry that
  // matches the backend KDO_SYSTEM_TESTING_MCP_ACTOR_ROLES binding.
  KDO_SYSTEM_TESTING_MCP_TENANT_MAP: z.string().optional(),
  KDO_SYSTEM_TESTING_MCP_UPSTREAM_TIMEOUT_MS: z.coerce.number().int().min(100).max(30_000).default(10_000),
  KDO_SYSTEM_TESTING_MCP_MAX_REQUEST_BYTES: z.coerce.number().int().min(1_024).max(262_144).default(65_536),
  KDO_SYSTEM_TESTING_MCP_MAX_RESPONSE_BYTES: z.coerce.number().int().min(1_024).max(1_048_576).default(262_144),
  KDO_SYSTEM_TESTING_MCP_RATE_LIMIT_MAX: z.coerce.number().int().min(1).max(600).default(60),
  KDO_SYSTEM_TESTING_MCP_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1_000).max(3_600_000).default(60_000),

  // Read-only Director MCP bridge. Disabled by default. The transport bearer
  // token is a dedicated service credential shared only with the backend
  // adapter. The signed identity envelope reuses the existing
  // KCPG_CONTEXT_SIGNING_SECRET that the backend already verifies; this bridge
  // introduces no new signing key.
  KDO_DIRECTOR_MCP_ENABLED: z.string().transform((v) => v === 'true' || v === '1').default('false'),
  KDO_DIRECTOR_MCP_TOKEN: z.string().optional(),
  // Operator-owned workspace -> tenant allowlist. Tenant is never inferred from
  // request data, and it must match the backend KDO_DIRECTOR_MCP_WORKSPACES map.
  KDO_DIRECTOR_MCP_WORKSPACES: z.string().optional(),
  KDO_DIRECTOR_MCP_UPSTREAM_TIMEOUT_MS: z.coerce.number().int().min(100).max(30_000).default(15_000),
  KDO_DIRECTOR_MCP_MAX_REQUEST_BYTES: z.coerce.number().int().min(1_024).max(131_072).default(65_536),
  KDO_DIRECTOR_MCP_MAX_RESPONSE_BYTES: z.coerce.number().int().min(1_024).max(1_048_576).default(262_144),
  KDO_DIRECTOR_MCP_RATE_LIMIT_MAX: z.coerce.number().int().min(1).max(600).default(60),
  KDO_DIRECTOR_MCP_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1_000).max(3_600_000).default(60_000),

  // Dedicated OAuth 2.1 authorization layer for the read-only Director MCP
  // resource (authorization code + PKCE S256, CIMD public clients, refresh
  // rotation, revocation). Disabled by default and independent of the bridge
  // flag: enabling OAuth does not activate the Director MCP bridge.
  KDO_DIRECTOR_MCP_OAUTH_ENABLED: z.string().transform((v) => v === 'true' || v === '1').default('false'),
  KDO_DIRECTOR_MCP_OAUTH_ISSUER: z.string().optional(),
  KDO_DIRECTOR_MCP_OAUTH_RESOURCE: z.string().optional(),
  KDO_DIRECTOR_MCP_OAUTH_ACCESS_TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).max(3_600).default(900),
  KDO_DIRECTOR_MCP_OAUTH_REFRESH_TOKEN_TTL_SECONDS: z.coerce.number().int().min(3_600).max(7_776_000).default(1_209_600),
  KDO_DIRECTOR_MCP_OAUTH_CODE_TTL_SECONDS: z.coerce.number().int().min(60).max(600).default(300),
  KDO_DIRECTOR_MCP_OAUTH_CONSENT_TTL_SECONDS: z.coerce.number().int().min(60).max(1_800).default(600),
  KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_TTL_SECONDS: z.coerce.number().int().min(300).max(86_400).default(3_600),
  KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_ALLOWED_HOSTS: z.string().optional(),
  KDO_DIRECTOR_MCP_OAUTH_RATE_LIMIT_MAX: z.coerce.number().int().min(1).max(600).default(60),
  KDO_DIRECTOR_MCP_OAUTH_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1_000).max(3_600_000).default(60_000),
});

const parsed = schema.safeParse(process.env);

if (!parsed.success) {
  console.error('Invalid configuration:', parsed.error.flatten().fieldErrors);
  process.exit(1);
}

const env = parsed.data;

const kdoMcpToken = (env.KDO_SYSTEM_TESTING_MCP_TOKEN || '').trim();
const kdoMcpSigningSecret = (env.KDO_SYSTEM_TESTING_MCP_SIGNING_SECRET || '').trim();
const kdoMcpTenantMapResult = parseKdoMcpTenantMap(env.KDO_SYSTEM_TESTING_MCP_TENANT_MAP);
const kdoMcpConfigErrors = [];
if (env.KDO_SYSTEM_TESTING_MCP_ENABLED) {
  if (kdoMcpToken.length < 32) kdoMcpConfigErrors.push('KDO_SYSTEM_TESTING_MCP_TOKEN');
  if (Buffer.byteLength(kdoMcpSigningSecret, 'utf8') < 32) {
    kdoMcpConfigErrors.push('KDO_SYSTEM_TESTING_MCP_SIGNING_SECRET');
  }
  if (kdoMcpTenantMapResult.error) {
    kdoMcpConfigErrors.push(`KDO_SYSTEM_TESTING_MCP_TENANT_MAP (${kdoMcpTenantMapResult.error})`);
  }
}
const kdoMcpConfigError = kdoMcpConfigErrors.length
  ? `missing or invalid: ${kdoMcpConfigErrors.join(', ')}`
  : null;

const directorMcpToken = (env.KDO_DIRECTOR_MCP_TOKEN || '').trim();
const directorMcpWorkspaceMapResult = parseDirectorMcpWorkspaceMap(env.KDO_DIRECTOR_MCP_WORKSPACES);
const directorContextSigningSecret = (env.KCPG_CONTEXT_SIGNING_SECRET || '').trim();
const directorMcpConfigErrors = [];
if (env.KDO_DIRECTOR_MCP_ENABLED) {
  if (directorMcpToken.length < 32) directorMcpConfigErrors.push('KDO_DIRECTOR_MCP_TOKEN');
  if (Buffer.byteLength(directorContextSigningSecret, 'utf8') < 32) {
    directorMcpConfigErrors.push('KCPG_CONTEXT_SIGNING_SECRET');
  }
  if (directorMcpWorkspaceMapResult.error) {
    directorMcpConfigErrors.push(`KDO_DIRECTOR_MCP_WORKSPACES (${directorMcpWorkspaceMapResult.error})`);
  }
}
const directorMcpConfigError = directorMcpConfigErrors.length
  ? `missing or invalid: ${directorMcpConfigErrors.join(', ')}`
  : null;

const allowHttpLoopback = env.NODE_ENV !== 'production';
const oauthIssuerResult = parseSecureUrl(env.KDO_DIRECTOR_MCP_OAUTH_ISSUER, { allowHttpLoopback });
const explicitOauthResource = String(env.KDO_DIRECTOR_MCP_OAUTH_RESOURCE || '').trim();
const oauthResourceResult = explicitOauthResource
  ? parseSecureUrl(explicitOauthResource, { allowHttpLoopback })
  : {
      url: oauthIssuerResult.url ? `${oauthIssuerResult.url.replace(/\/+$/, '')}${MCP_RESOURCE_PATH}` : null,
      parsed: null,
      reason: oauthIssuerResult.url ? null : 'not_configured',
    };
const oauthAllowedHostsResult = parseAllowedClientHosts(env.KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_ALLOWED_HOSTS);
const oauthConfigErrors = [];
if (env.KDO_DIRECTOR_MCP_OAUTH_ENABLED) {
  if (oauthIssuerResult.reason) oauthConfigErrors.push(`KDO_DIRECTOR_MCP_OAUTH_ISSUER (${oauthIssuerResult.reason})`);
  if (oauthResourceResult.reason) oauthConfigErrors.push(`KDO_DIRECTOR_MCP_OAUTH_RESOURCE (${oauthResourceResult.reason})`);
  if (!oauthResourceResult.reason) {
    const parsedResource = new URL(oauthResourceResult.url);
    if (parsedResource.pathname.replace(/\/+$/, '') !== MCP_RESOURCE_PATH) {
      oauthConfigErrors.push(`KDO_DIRECTOR_MCP_OAUTH_RESOURCE (resource_path_must_be_${MCP_RESOURCE_PATH})`);
    }
  }
  if (oauthAllowedHostsResult.error) {
    oauthConfigErrors.push(`KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_ALLOWED_HOSTS (${oauthAllowedHostsResult.error})`);
  }
  if (oauthIssuerResult.url) {
    // The consent form is a same-origin POST to this gateway, which passes
    // through the global origin guard before reaching the OAuth route.
    const issuerOrigin = new URL(oauthIssuerResult.url).origin;
    const corsOrigins = env.CORS_ORIGINS.map((value) => String(value).trim().replace(/\/+$/, ''));
    if (!corsOrigins.includes(issuerOrigin)) {
      oauthConfigErrors.push('CORS_ORIGINS (issuer_origin_required)');
    }
  }
  if (env.NODE_ENV === 'production' && /^redis:\/\/(?:127\.0\.0\.1|localhost|\[::1\])/.test(env.REDIS_URL)) {
    oauthConfigErrors.push('REDIS_URL (shared_durable_store_required)');
  }
}
const oauthConfigError = oauthConfigErrors.length
  ? `missing or invalid: ${oauthConfigErrors.join(', ')}`
  : null;
const oauthIssuer = oauthIssuerResult.url ? oauthIssuerResult.url.replace(/\/+$/, '') : null;
const oauthResource = oauthResourceResult.url || null;

const serviceToken = (env.PYTHON_SERVICE_TOKEN || '').trim();
const masterToken = (env.MASTER_API_TOKEN || '').trim();

if (env.NODE_ENV === 'production') {
  if (!env.IDENTITY_EXCHANGE_ENABLED) {
    console.error('IDENTITY_EXCHANGE_ENABLED must be true in production; browser sessions require canonical backend identity validation');
    process.exit(1);
  }
  if (env.JWT_SECRET.includes('change') || env.JWT_SECRET.includes('dev-')) {
    console.error('JWT_SECRET must be set to a strong secret in production');
    process.exit(1);
  }
  // Browser identity exchange specifically requires the dedicated service credential.
  if (!serviceToken || serviceToken.length < 32) {
    console.error('PYTHON_SERVICE_TOKEN must be set to a strong credential for canonical identity exchange in production');
    process.exit(1);
  }
  if (!(env.KCPG_CONTEXT_SIGNING_SECRET || '').trim() || env.KCPG_CONTEXT_SIGNING_SECRET.trim().length < 32) {
    console.error('KCPG_CONTEXT_SIGNING_SECRET must be set to a strong shared context-signing secret in production');
    process.exit(1);
  }
  if (env.PROXY_ENABLED) {
    console.error('PROXY_ENABLED must remain false in production; use the explicit BFF/command routes');
    process.exit(1);
  }
  if (env.COOKIE_SAME_SITE !== 'none') {
    console.error('COOKIE_SAME_SITE must be none in production for cross-site control-plane deployments');
    process.exit(1);
  }
  if (!env.METRICS_SCRAPE_TOKEN || env.METRICS_SCRAPE_TOKEN.length < 32) {
    console.error('METRICS_SCRAPE_TOKEN must be set to a strong credential in production');
    process.exit(1);
  }

  const signingSecretProd = (env.KCPG_EVENT_SIGNING_SECRET || env.PYTHON_EVENT_SIGNING_SECRET || '').trim();
  if (!signingSecretProd || signingSecretProd.length < 32) {
    console.error('KCPG_EVENT_SIGNING_SECRET (or PYTHON_EVENT_SIGNING_SECRET) must be set to a strong credential in production');
    process.exit(1);
  }

  if (!env.REQUIRE_EVENT_SIGNATURE) {
    console.error('REQUIRE_EVENT_SIGNATURE must be true in production');
    process.exit(1);
  }
  if (env.AUTH_DISABLED) {
    console.error('AUTH_DISABLED cannot be true in production');
    process.exit(1);
  }
}

module.exports = {
  version: env.VERSION,
  port: env.PORT,
  nodeEnv: env.NODE_ENV,
  logLevel: env.LOG_LEVEL,
  isProd: env.NODE_ENV === 'production',
  isDev: env.NODE_ENV === 'development',

  python: {
    baseUrl: env.PYTHON_CORE_BASE_URL.replace(/\/$/, ''),
    serviceToken,
    masterToken, // ADDED
    contextSigningSecret: (env.KCPG_CONTEXT_SIGNING_SECRET || '').trim(),
    identityExchangeEnabled: env.IDENTITY_EXCHANGE_ENABLED,
  },

  publicOrigin: (env.KCPG_PUBLIC_ORIGIN || '').trim().replace(/\/$/, ''),

  redis: {
    url: env.REDIS_URL,
    eventChannel: env.REDIS_EVENT_CHANNEL,
    required: env.REDIS_REQUIRED,
  },

  auth: {
    jwtSecret: env.JWT_SECRET,
    issuer: env.JWT_ISSUER || undefined,
    audience: env.JWT_AUDIENCE,
    disabled: env.AUTH_DISABLED,
  },

  corsOrigins: env.CORS_ORIGINS,
  cookie: { sameSite: env.COOKIE_SAME_SITE },

  rateLimit: {
    windowMs: env.RATE_LIMIT_WINDOW_MS,
    max: env.RATE_LIMIT_MAX,
  },

  commandTransactionTtlMs: env.COMMAND_TRANSACTION_TTL_MS,

  cache: {
    overviewTtlMs: env.OVERVIEW_CACHE_TTL_MS,
    enabled: env.NODE_ENV !== 'production',
  },

  proxy: {
    enabled: env.PROXY_ENABLED,
  },

  trustProxy: env.TRUST_PROXY,

  metrics: {
    scrapeToken: (env.METRICS_SCRAPE_TOKEN || '').trim(),
  },

  events: {
    signingSecret: (env.KCPG_EVENT_SIGNING_SECRET || env.PYTHON_EVENT_SIGNING_SECRET || '').trim(),
    maxSkewMs: env.EVENT_MAX_SKEW_MS,
    requireSignature: env.REQUIRE_EVENT_SIGNATURE,
  },

  inspection: {
    enabled: env.INSPECTION_ADAPTER_ENABLED,
    upstreamTimeoutMs: env.INSPECTION_UPSTREAM_TIMEOUT_MS,
    maxResponseBytes: env.INSPECTION_MAX_RESPONSE_BYTES,
    rateLimitMax: env.INSPECTION_RATE_LIMIT_MAX,
    rateLimitWindowMs: env.INSPECTION_RATE_LIMIT_WINDOW_MS,
  },

  kdoMcp: {
    enabled: env.KDO_SYSTEM_TESTING_MCP_ENABLED,
    ready: env.KDO_SYSTEM_TESTING_MCP_ENABLED && !kdoMcpConfigError,
    configError: kdoMcpConfigError,
    token: kdoMcpToken,
    signingSecret: kdoMcpSigningSecret,
    tenantMap: Object.freeze({ ...kdoMcpTenantMapResult.map }),
    upstreamPath: '/api/v1/kdo/system-testing/mcp',
    upstreamTimeoutMs: env.KDO_SYSTEM_TESTING_MCP_UPSTREAM_TIMEOUT_MS,
    maxRequestBytes: env.KDO_SYSTEM_TESTING_MCP_MAX_REQUEST_BYTES,
    maxResponseBytes: env.KDO_SYSTEM_TESTING_MCP_MAX_RESPONSE_BYTES,
    rateLimitMax: env.KDO_SYSTEM_TESTING_MCP_RATE_LIMIT_MAX,
    rateLimitWindowMs: env.KDO_SYSTEM_TESTING_MCP_RATE_LIMIT_WINDOW_MS,
  },

  directorMcp: {
    enabled: env.KDO_DIRECTOR_MCP_ENABLED,
    ready: env.KDO_DIRECTOR_MCP_ENABLED && !directorMcpConfigError,
    configError: directorMcpConfigError,
    token: directorMcpToken,
    // Reuses the shared signed-context secret the backend already verifies.
    // This bridge adds no new signing key.
    contextSigningSecret: directorContextSigningSecret,
    workspaceTenants: Object.freeze({ ...directorMcpWorkspaceMapResult.map }),
    upstreamPath: '/director/mcp',
    upstreamTimeoutMs: env.KDO_DIRECTOR_MCP_UPSTREAM_TIMEOUT_MS,
    maxRequestBytes: env.KDO_DIRECTOR_MCP_MAX_REQUEST_BYTES,
    maxResponseBytes: env.KDO_DIRECTOR_MCP_MAX_RESPONSE_BYTES,
    rateLimitMax: env.KDO_DIRECTOR_MCP_RATE_LIMIT_MAX,
    rateLimitWindowMs: env.KDO_DIRECTOR_MCP_RATE_LIMIT_WINDOW_MS,
  },

  directorOAuth: {
    enabled: env.KDO_DIRECTOR_MCP_OAUTH_ENABLED,
    ready: env.KDO_DIRECTOR_MCP_OAUTH_ENABLED && !oauthConfigError,
    configError: oauthConfigError,
    issuer: oauthIssuer,
    resource: oauthResource,
    authorizationEndpoint: oauthIssuer ? `${oauthIssuer}${AUTHORIZATION_ENDPOINT_PATH}` : null,
    decisionEndpoint: oauthIssuer ? `${oauthIssuer}${DECISION_ENDPOINT_PATH}` : null,
    tokenEndpoint: oauthIssuer ? `${oauthIssuer}${TOKEN_ENDPOINT_PATH}` : null,
    revocationEndpoint: oauthIssuer ? `${oauthIssuer}${REVOCATION_ENDPOINT_PATH}` : null,
    protectedResourceMetadataUrl: oauthIssuer ? `${oauthIssuer}${PROTECTED_RESOURCE_METADATA_PATH}` : null,
    authorizationServerMetadataUrl: oauthIssuer ? `${oauthIssuer}${AUTHORIZATION_SERVER_METADATA_PATH}` : null,
    oauthBasePath: OAUTH_BASE_PATH,
    accessTokenTtlSeconds: env.KDO_DIRECTOR_MCP_OAUTH_ACCESS_TOKEN_TTL_SECONDS,
    refreshTokenTtlSeconds: env.KDO_DIRECTOR_MCP_OAUTH_REFRESH_TOKEN_TTL_SECONDS,
    codeTtlSeconds: env.KDO_DIRECTOR_MCP_OAUTH_CODE_TTL_SECONDS,
    consentTtlSeconds: env.KDO_DIRECTOR_MCP_OAUTH_CONSENT_TTL_SECONDS,
    clientMetadataTtlSeconds: env.KDO_DIRECTOR_MCP_OAUTH_CLIENT_METADATA_TTL_SECONDS,
    allowedClientMetadataHosts: Object.freeze([...oauthAllowedHostsResult.hosts]),
    rateLimitMax: env.KDO_DIRECTOR_MCP_OAUTH_RATE_LIMIT_MAX,
    rateLimitWindowMs: env.KDO_DIRECTOR_MCP_OAUTH_RATE_LIMIT_WINDOW_MS,
  },

  parseKdoMcpTenantMap,
  parseDirectorMcpWorkspaceMap,
  parseAllowedClientHosts,
};
