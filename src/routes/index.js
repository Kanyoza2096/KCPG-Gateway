'use strict';

const express = require('express');
const health = require('./health');
const auth = require('./auth');
const session = require('./session');
const controlPlane = require('./controlPlane');
const commands = require('./commands');
const proxy = require('./proxy');
const bff = require('./bff');
const internalEvents = require('./internalEvents');
const directorProxy = require('./directorProxy');
const authority = require('./authority');
const commandCenter = require('./commandCenter');
const runtimeDiagnostics = require('./runtimeDiagnostics');
const engineeringConsole = require('./engineeringConsole');
const emailTriage = require('./emailTriage');
const systemTesting = require('./systemTesting');
const kdoSystemTestingMcp = require('./kdoSystemTestingMcp');
const kdoDirectorMcp = require('./kdoDirectorMcp');
const kdoDirectorOAuth = require('./kdoDirectorOAuth');
const kdoMcpSmoke = require('./kdoMcpSmoke');
const inspection = require('./inspection');

const router = express.Router();

router.use('/health', health);
router.use('/api/v1/auth', auth);
// FIXED: session routes now mount at /api/v1/auth (not /api/v1/auth/session)
router.use('/api/v1/auth', session);
router.use('/api/v1/control-plane', controlPlane);
router.use('/api/v1/control-plane/authority', authority);
router.use('/api/v1/command-center', commandCenter);
router.use('/api/v1/command-center', runtimeDiagnostics);
// Explicit, authenticated engineering-console BFF routes (no generic proxy).
router.use('/api/v1/engineering/console', engineeringConsole);
router.use('/api/v1/email-triage', emailTriage);
// Read-only MCP bridge. Mounted before the system-testing BFF so /mcp can
// never fall through to the broader browser allowlist. The operator smoke-test
// endpoint is mounted first; it is POST-only and never runs automatically.
router.use('/api/v1/system-testing/mcp-smoke', kdoMcpSmoke);
router.use('/api/v1/system-testing/mcp', kdoSystemTestingMcp);
// Read-only Director MCP bridge. A distinct MCP surface from System Testing.
// Mounted before the generic BFF and before the /director proxy so
// /api/v1/director/mcp can never fall through to a broader proxy.
// Dedicated OAuth 2.1 authorization layer for the same MCP resource. Mounted
// before the bridge so /api/v1/director/mcp/oauth never reaches the POST-only
// JSON-RPC namespace. Metadata stays inert (404) unless the OAuth flag is on.
router.use('/.well-known/oauth-protected-resource/api/v1/director/mcp', kdoDirectorOAuth.protectedResourceRouter);
router.use('/.well-known/oauth-protected-resource', kdoDirectorOAuth.protectedResourceRootRouter);
router.use('/.well-known/oauth-authorization-server', kdoDirectorOAuth.authorizationServerMetadataRouter);
router.use('/api/v1/director/mcp/oauth', kdoDirectorOAuth.oauthRouter);
router.use('/api/v1/director/mcp', kdoDirectorMcp);
router.use('/api/v1/system-testing', systemTesting);
// Read-only Stage 1 workspace inspection adapter. Mounted before the generic
// BFF so inspection paths can never fall through to a broader proxy surface.
router.use('/api/v1/inspection', inspection);
router.use('/api/v1/commands', commands);
router.use('/api/v1/internal/events', internalEvents);
router.use('/api/v1/proxy', proxy);
// Director Proxy — forwards /director/* to Python backend
router.use('/director', directorProxy);
// Canonical browser BFF: allowlisted CP endpoints, never an arbitrary proxy.
router.use('/api/v1', bff);

module.exports = router;
