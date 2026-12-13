'use strict';

const express = require('express');
const {
  requireAuth,
  requireRole,
  requireWorkspace,
  requirePlatformRole,
} = require('../middleware/auth');
const { hasScopes } = require('../contracts/commands');
const pythonClient = require('../services/pythonClient');
const { ForbiddenError } = require('../utils/errors');

const router = express.Router();
const UPSTREAM_PREFIX = '/api/v1/email-triage';

function requireScope(scope) {
  return (req, _res, next) => {
    if (!hasScopes(req.user, [scope])) return next(new ForbiddenError('Personal Email Triage requires ' + scope + ' scope'));
    return next();
  };
}

function forward(req, res, next, { method, path = '', body, query } = {}) {
  pythonClient.callPython({
    method: method || req.method,
    path: UPSTREAM_PREFIX + path,
    body,
    query,
    requestId: req.requestId,
    traceparent: req.trace?.traceparent,
    user: { ...req.user, __requestWorkspaceId: req.workspaceId },
    gatewayContext: {
      actorId: req.user?.sub,
      actorRole: req.user?.role,
      platformRole: req.user?.platformRole,
      workspaceId: req.workspaceId,
      requestId: req.requestId,
    },
  }).then((result) => {
    res.setHeader('Cache-Control', 'no-store');
    res.status(result.status).json(result.data ?? null);
  }).catch(next);
}

const ownerOnly = [
  requireAuth,
  requireRole('viewer'),
  requirePlatformRole('super_admin'),
  requireWorkspace,
];

router.get('/accounts', ...ownerOnly, requireScope('control.read'),
  (req, res, next) => forward(req, res, next, { path: '/accounts' }));

router.post('/oauth/start', ...ownerOnly, requireScope('control.write'),
  (req, res, next) => forward(req, res, next, { method: 'POST', path: '/oauth/start', body: {} }));

router.get('/entries', ...ownerOnly, requireScope('control.read'),
  (req, res, next) => {
    const query = {};
    if (typeof req.query.account_id === 'string' && req.query.account_id.length <= 64) {
      query.account_id = req.query.account_id;
    }
    if (req.query.limit !== undefined && /^\d{1,3}$/.test(String(req.query.limit))) {
      query.limit = Math.min(Math.max(Number(req.query.limit), 1), 100);
    }
    return forward(req, res, next, { path: '/entries', query });
  });

router.get('/entries/:entryId/message', ...ownerOnly, requireScope('control.read'),
  (req, res, next) => {
    const entryId = String(req.params.entryId || '');
    if (!/^[0-9a-f-]{36}$/i.test(entryId)) {
      const error = new Error('entryId must be a UUID');
      error.status = 400;
      error.code = 'BAD_REQUEST';
      return next(error);
    }
    return forward(req, res, next, {
      method: 'GET',
      path: '/entries/' + encodeURIComponent(entryId) + '/message',
    });
  });

router.post('/accounts/:accountId/triage', ...ownerOnly, requireScope('control.write'),
  (req, res, next) => {
    const accountId = String(req.params.accountId || '');
    if (!/^[0-9a-f-]{36}$/i.test(accountId)) {
      const error = new Error('accountId must be a UUID');
      error.status = 400;
      error.code = 'BAD_REQUEST';
      return next(error);
    }
    return forward(req, res, next, {
      method: 'POST',
      path: '/accounts/' + encodeURIComponent(accountId) + '/triage',
      body: {},
    });
  });


router.get('/cleanup-history', ...ownerOnly, requireScope('control.read'),
  (req, res, next) => {
    const query = {};
    if (typeof req.query.account_id === 'string' && /^[0-9a-f-]{36}$/i.test(req.query.account_id)) {
      query.account_id = req.query.account_id;
    }
    if (req.query.limit !== undefined && /^\d{1,3}$/.test(String(req.query.limit))) {
      query.limit = Math.min(Math.max(Number(req.query.limit), 1), 100);
    }
    return forward(req, res, next, { path: '/cleanup-history', query });
  });


router.post('/accounts/:accountId/manual-empty-inbox', ...ownerOnly, requireScope('control.write'),
  (req, res, next) => {
    const accountId = String(req.params.accountId || '');
    if (!/^[0-9a-f-]{36}$/i.test(accountId)) {
      const error = new Error('accountId must be a UUID');
      error.status = 400;
      error.code = 'BAD_REQUEST';
      return next(error);
    }
    const query = {};
    if (req.query.page_token !== undefined) {
      if (typeof req.query.page_token !== 'string' || req.query.page_token.length > 4096) {
        const error = new Error('page_token must be a string no longer than 4096 characters');
        error.status = 400;
        error.code = 'BAD_REQUEST';
        return next(error);
      }
      query.page_token = req.query.page_token;
    }
    // The backend owns the bounded pagination/batch loop. Forward only its
    // opaque continuation cursor; actor and workspace identity remain signed
    // gateway context and cannot be supplied by the browser.
    return forward(req, res, next, {
      method: 'POST',
      path: '/accounts/' + encodeURIComponent(accountId) + '/manual-empty-inbox',
      body: {},
      query,
    });
  });

router.post('/accounts/:accountId/cleanup-policy', ...ownerOnly, requireScope('control.write'),
  (req, res, next) => {
    const accountId = String(req.params.accountId || '');
    const enabled = req.query.enabled;
    if (!/^[0-9a-f-]{36}$/i.test(accountId) || !['true', 'false'].includes(String(enabled))) {
      const error = new Error('accountId must be a UUID and enabled must be true or false');
      error.status = 400;
      error.code = 'BAD_REQUEST';
      return next(error);
    }
    return forward(req, res, next, {
      method: 'POST',
      path: '/accounts/' + encodeURIComponent(accountId) + '/cleanup-policy',
      query: { enabled: String(enabled) },
      body: {},
    });
  });

router.post('/accounts/:accountId/cleanup/:messageId/restore', ...ownerOnly, requireScope('control.write'),
  (req, res, next) => {
    const accountId = String(req.params.accountId || '');
    const messageId = String(req.params.messageId || '');
    if (!/^[0-9a-f-]{36}$/i.test(accountId) || !/^[A-Za-z0-9_-]{1,256}$/.test(messageId)) {
      const error = new Error('accountId or messageId is invalid');
      error.status = 400;
      error.code = 'BAD_REQUEST';
      return next(error);
    }
    return forward(req, res, next, {
      method: 'POST',
      path: '/accounts/' + encodeURIComponent(accountId) + '/cleanup/' + encodeURIComponent(messageId) + '/restore',
      body: {},
    });
  });

module.exports = router;
