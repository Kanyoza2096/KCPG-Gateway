'use strict';

/**
 * Strict contract for the KDO Stage 1 read-only workspace inspection API.
 *
 * The gateway does not pass upstream JSON through. It validates the exact
 * top-level and nested shape, rejects unexpected fields, rejects nested or
 * sensitive item fields, bounds every value, and rebuilds a sanitized payload.
 * The backend already redacts; these checks are defense in depth so a contract
 * drift or a compromised upstream cannot turn the adapter into an arbitrary
 * data passthrough.
 */

const COLLECTION_NAMES = Object.freeze([
  'decisions',
  'executions',
  'action-intents',
  'agents',
  'runs',
]);
const COLLECTION_SET = new Set(COLLECTION_NAMES);
const SOURCES_COLLECTION = 'sources';

const SCHEMA_COLLECTION = 'KDO.WorkspaceInspection/v1';
const SCHEMA_SOURCES = 'KDO.WorkspaceInspectionSources/v1';
const STAGE = 'stage1_read_only';

const DEFAULT_LIMIT = 25;
const MAX_LIMIT = 100;
const MAX_OFFSET = 10_000;

const MAX_ITEM_KEYS = 32;
const MAX_ITEM_KEY_LENGTH = 64;
// The backend truncates projected strings at 2,000 characters and appends a
// short truncation marker. Allow the marker without opening an unbounded field.
const MAX_ITEM_STRING = 2_100;
const MAX_ITEMS = MAX_LIMIT;
const MAX_COVERAGE_NOTE = 2_000;
const MAX_SOURCE_FIELD = 512;
const MAX_DESCRIPTION = 512;
const MAX_CORRELATION = 256;
const MAX_IDENTIFIER = 128;

const COLLECTION_TOP_LEVEL_KEYS = Object.freeze([
  'schema',
  'stage',
  'collection',
  'workspace_id',
  'observed_at',
  'source',
  'pagination',
  'items',
  'coverage',
  'authority',
  'correlation_id',
  'request_id',
]);
const COLLECTION_REQUIRED_KEYS = Object.freeze([
  'schema',
  'stage',
  'collection',
  'workspace_id',
  'observed_at',
  'source',
  'pagination',
  'items',
  'coverage',
  'authority',
]);
const SOURCES_TOP_LEVEL_KEYS = Object.freeze([
  'schema',
  'stage',
  'workspace_id',
  'observed_at',
  'correlation_id',
  'collections',
  'coverage',
  'authority',
]);
const SOURCES_REQUIRED_KEYS = Object.freeze([
  'schema',
  'stage',
  'workspace_id',
  'observed_at',
  'collections',
  'coverage',
  'authority',
]);

// Any of these in a projected item means the upstream returned a field the
// Stage 1 projection must never expose. Reject the page rather than guess.
const SENSITIVE_ITEM_KEY = /(secret|token|password|passwd|authorization|credential|api[_-]?key|private[_-]?key|cookie|session[_-]?id|bearer|signing[_-]?key|e?mail|phone|mobile|address|ssn|passport|date[_-]?of[_-]?birth|dob|full[_-]?name|first[_-]?name|last[_-]?name|recipient|contact[_-]?email|idempotency[_-]?key|identity[_-]?fingerprint)/i;
const BEARER_VALUE = /\bBearer\s+[A-Za-z0-9._\-]+/gi;
const EMAIL_VALUE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const PRIVATE_KEY_MATERIAL = /-----BEGIN [A-Z ]*PRIVATE KEY-----/;

class InspectionContractError extends Error {
  constructor(reason) {
    super('Inspection upstream response rejected');
    this.name = 'InspectionContractError';
    this.code = 'INSPECTION_UPSTREAM_SCHEMA_INVALID';
    this.reason = String(reason || 'invalid');
  }
}

function fail(reason) {
  throw new InspectionContractError(reason);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function assertObject(value, reason) {
  if (!isPlainObject(value)) fail(reason);
  return value;
}

function assertExactKeys(object, allowed, reason) {
  const permitted = new Set(allowed);
  for (const key of Object.keys(object)) {
    if (!permitted.has(key)) fail(reason);
  }
}

function assertRequiredKeys(object, required, reason) {
  for (const key of required) {
    if (!Object.prototype.hasOwnProperty.call(object, key)) fail(reason);
  }
}

function assertString(value, { max, min = 1, reason }) {
  if (typeof value !== 'string' || value.length < min || value.length > max) fail(reason);
  return value;
}

function assertInteger(value, { min, max, reason }) {
  if (!Number.isSafeInteger(value) || value < min) fail(reason);
  if (max !== undefined && value > max) fail(reason);
  return value;
}

function assertNullableInteger(value, { min, max, reason }) {
  if (value === null) return null;
  return assertInteger(value, { min, max, reason });
}

function assertIsoTimestamp(value, reason) {
  assertString(value, { max: 64, reason });
  if (Number.isNaN(Date.parse(value))) fail(reason);
  return value;
}

function assertNullableString(value, max, reason) {
  if (value === null || value === undefined) return null;
  return assertString(value, { max, reason });
}

function sanitizeItemString(value) {
  if (PRIVATE_KEY_MATERIAL.test(value)) fail('private_key_material');
  return value.replace(BEARER_VALUE, '[redacted:bearer]').replace(EMAIL_VALUE, '[redacted:email]');
}

function sanitizeItem(item) {
  assertObject(item, 'item_not_object');
  const keys = Object.keys(item);
  if (keys.length > MAX_ITEM_KEYS) fail('item_too_many_keys');

  const sanitized = {};
  for (const key of keys) {
    if (typeof key !== 'string' || key.length === 0 || key.length > MAX_ITEM_KEY_LENGTH) fail('invalid_item_key');
    if (SENSITIVE_ITEM_KEY.test(key)) fail('sensitive_item_key');

    const value = item[key];
    if (value === null || typeof value === 'boolean') {
      sanitized[key] = value;
    } else if (typeof value === 'number') {
      if (!Number.isFinite(value)) fail('invalid_number');
      sanitized[key] = value;
    } else if (typeof value === 'string') {
      if (value.length > MAX_ITEM_STRING) fail('item_string_too_long');
      sanitized[key] = sanitizeItemString(value);
    } else {
      // Stage 1 projections are scalar-only. Nested objects/arrays are opaque
      // payloads and must not pass through the adapter.
      fail('nested_item_value');
    }
  }
  return sanitized;
}

function sanitizePagination(pagination, { limit, offset, returned }) {
  assertObject(pagination, 'pagination_not_object');
  assertExactKeys(pagination, ['limit', 'offset', 'returned', 'total', 'next_offset'], 'pagination_unexpected_field');
  assertRequiredKeys(pagination, ['limit', 'offset', 'returned', 'total', 'next_offset'], 'pagination_missing_field');

  if (pagination.limit !== limit) fail('pagination_limit_mismatch');
  if (pagination.offset !== offset) fail('pagination_offset_mismatch');
  assertInteger(pagination.returned, { min: 0, max: limit, reason: 'pagination_returned_invalid' });
  if (pagination.returned !== returned) fail('pagination_returned_mismatch');

  const total = assertNullableInteger(pagination.total, { min: 0, reason: 'pagination_total_invalid' });
  const nextOffset = assertNullableInteger(pagination.next_offset, { min: 0, reason: 'pagination_next_invalid' });
  if (nextOffset !== null && nextOffset !== offset + returned) fail('pagination_next_mismatch');

  return { limit, offset, returned, total, next_offset: nextOffset };
}

function sanitizeCoverage(coverage) {
  assertObject(coverage, 'coverage_not_object');
  assertExactKeys(coverage, ['complete', 'note'], 'coverage_unexpected_field');
  assertRequiredKeys(coverage, ['complete', 'note'], 'coverage_missing_field');
  if (coverage.complete !== false) fail('coverage_complete_not_false');
  const note = assertString(coverage.note, { max: MAX_COVERAGE_NOTE, reason: 'coverage_note_invalid' });
  return { complete: false, note };
}

function sanitizeAuthority(authority) {
  assertObject(authority, 'authority_not_object');
  assertExactKeys(authority, ['read_only', 'action_authority_granted', 'mutation_allowed', 'execution_allowed'], 'authority_unexpected_field');
  assertRequiredKeys(authority, ['read_only', 'action_authority_granted', 'mutation_allowed', 'execution_allowed'], 'authority_missing_field');
  if (authority.read_only !== true) fail('authority_read_only_not_true');
  if (authority.action_authority_granted !== false) fail('authority_action_not_false');
  if (authority.mutation_allowed !== false) fail('authority_mutation_not_false');
  if (authority.execution_allowed !== false) fail('authority_execution_not_false');
  return {
    read_only: true,
    action_authority_granted: false,
    mutation_allowed: false,
    execution_allowed: false,
  };
}

function sanitizeSource(source) {
  assertObject(source, 'source_not_object');
  assertExactKeys(source, ['kind', 'table', 'adapter', 'tenant_scope', 'migration', 'read_only'], 'source_unexpected_field');
  assertRequiredKeys(source, ['kind', 'table', 'adapter', 'tenant_scope', 'migration', 'read_only'], 'source_missing_field');
  if (source.kind !== 'durable_table') fail('source_kind_invalid');
  if (source.tenant_scope !== 'workspace_id') fail('source_tenant_scope_invalid');
  if (source.read_only !== true) fail('source_read_only_not_true');
  return {
    kind: 'durable_table',
    table: assertString(source.table, { max: MAX_IDENTIFIER, reason: 'source_table_invalid' }),
    adapter: assertString(source.adapter, { max: MAX_SOURCE_FIELD, reason: 'source_adapter_invalid' }),
    tenant_scope: 'workspace_id',
    migration: assertString(source.migration, { max: MAX_SOURCE_FIELD, reason: 'source_migration_invalid' }),
    read_only: true,
  };
}

function validateCollectionPayload(payload, { collection, workspaceId, limit, offset }) {
  if (!COLLECTION_SET.has(collection)) fail('unknown_collection');
  assertObject(payload, 'payload_not_object');
  assertExactKeys(payload, COLLECTION_TOP_LEVEL_KEYS, 'unexpected_top_level_field');
  assertRequiredKeys(payload, COLLECTION_REQUIRED_KEYS, 'missing_top_level_field');

  if (payload.schema !== SCHEMA_COLLECTION) fail('schema_mismatch');
  if (payload.stage !== STAGE) fail('stage_mismatch');
  if (payload.collection !== collection) fail('collection_mismatch');
  if (payload.workspace_id !== workspaceId) fail('workspace_mismatch');

  const observedAt = assertIsoTimestamp(payload.observed_at, 'observed_at_invalid');
  if (!Array.isArray(payload.items)) fail('items_not_array');
  if (payload.items.length > MAX_ITEMS || payload.items.length > limit) fail('items_exceed_limit');

  const items = payload.items.map(sanitizeItem);
  const source = sanitizeSource(payload.source);
  const pagination = sanitizePagination(payload.pagination, { limit, offset, returned: items.length });
  const coverage = sanitizeCoverage(payload.coverage);
  const authority = sanitizeAuthority(payload.authority);

  return {
    schema: SCHEMA_COLLECTION,
    stage: STAGE,
    collection,
    workspace_id: workspaceId,
    observed_at: observedAt,
    source,
    pagination,
    items,
    coverage,
    authority,
    correlation_id: assertNullableString(payload.correlation_id, MAX_CORRELATION, 'correlation_id_invalid'),
    request_id: assertNullableString(payload.request_id, MAX_CORRELATION, 'request_id_invalid'),
  };
}

function sanitizeCollectionDescriptor(descriptor, seen) {
  assertObject(descriptor, 'collection_descriptor_not_object');
  assertExactKeys(
    descriptor,
    ['name', 'table', 'description', 'migration', 'path', 'durable', 'tenant_scoped', 'read_only'],
    'collection_descriptor_unexpected_field',
  );
  assertRequiredKeys(
    descriptor,
    ['name', 'table', 'description', 'migration', 'path', 'durable', 'tenant_scoped', 'read_only'],
    'collection_descriptor_missing_field',
  );

  if (!COLLECTION_SET.has(descriptor.name)) fail('unknown_collection_descriptor');
  if (seen.has(descriptor.name)) fail('duplicate_collection_descriptor');
  seen.add(descriptor.name);

  if (descriptor.durable !== true) fail('collection_descriptor_not_durable');
  if (descriptor.tenant_scoped !== true) fail('collection_descriptor_not_tenant_scoped');
  if (descriptor.read_only !== true) fail('collection_descriptor_not_read_only');

  const path = assertString(descriptor.path, { max: 256, reason: 'collection_path_invalid' });
  if (path !== `/api/v1/inspection/workspace/{workspace_id}/${descriptor.name}`) fail('collection_path_mismatch');

  return {
    name: descriptor.name,
    table: assertString(descriptor.table, { max: MAX_IDENTIFIER, reason: 'collection_table_invalid' }),
    description: assertString(descriptor.description, { max: MAX_DESCRIPTION, reason: 'collection_description_invalid' }),
    migration: assertString(descriptor.migration, { max: MAX_SOURCE_FIELD, reason: 'collection_migration_invalid' }),
    path,
    durable: true,
    tenant_scoped: true,
    read_only: true,
  };
}

function validateSourcesPayload(payload, { workspaceId }) {
  assertObject(payload, 'payload_not_object');
  assertExactKeys(payload, SOURCES_TOP_LEVEL_KEYS, 'unexpected_top_level_field');
  assertRequiredKeys(payload, SOURCES_REQUIRED_KEYS, 'missing_top_level_field');

  if (payload.schema !== SCHEMA_SOURCES) fail('schema_mismatch');
  if (payload.stage !== STAGE) fail('stage_mismatch');
  if (payload.workspace_id !== workspaceId) fail('workspace_mismatch');

  const observedAt = assertIsoTimestamp(payload.observed_at, 'observed_at_invalid');
  if (!Array.isArray(payload.collections)) fail('collections_not_array');
  if (payload.collections.length !== COLLECTION_NAMES.length) fail('collections_count_mismatch');

  const seen = new Set();
  const collections = payload.collections.map((descriptor) => sanitizeCollectionDescriptor(descriptor, seen));
  for (const name of COLLECTION_NAMES) {
    if (!seen.has(name)) fail('collection_descriptor_missing');
  }

  return {
    schema: SCHEMA_SOURCES,
    stage: STAGE,
    workspace_id: workspaceId,
    observed_at: observedAt,
    collections,
    coverage: sanitizeCoverage(payload.coverage),
    authority: sanitizeAuthority(payload.authority),
    correlation_id: assertNullableString(payload.correlation_id, MAX_CORRELATION, 'correlation_id_invalid'),
  };
}

module.exports = {
  COLLECTION_NAMES,
  SOURCES_COLLECTION,
  DEFAULT_LIMIT,
  MAX_LIMIT,
  MAX_OFFSET,
  SCHEMA_COLLECTION,
  SCHEMA_SOURCES,
  STAGE,
  InspectionContractError,
  validateCollectionPayload,
  validateSourcesPayload,
  // Exposed for focused unit tests.
  sanitizeItem,
  sanitizePagination,
  sanitizeAuthority,
  sanitizeSource,
  sanitizeCoverage,
};
