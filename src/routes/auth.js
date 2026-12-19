'use strict';
const express = require('express');
const { config, providers } = require('../config');
const google = require('../auth/google');
const github = require('../auth/github');
const { issueToken, roleFor } = require('../auth/jwt');
const { randomText } = require('../auth/oauth-utils');
const requireCsrf = require('../middleware/csrf');

const wrap = (handler) => (req, res, next) => handler(req, res, next).catch(next);

// The identity comes from the Auth0 session or from the Google/GitHub session.
function currentUser(req) {
  if (req.oidc && req.oidc.isAuthenticated()) {
    const claims = req.oidc.user;
    return {
      provider: 'auth0',
      id: claims.sub,
      name: claims.name || claims.nickname || 'Auth0 user',
      email: claims.email || '',
      picture: claims.picture || '',
      protocol: 'OpenID Connect delegated to Auth0',
    };
  }
  return req.session.user || null;
}

function authRoutes({ store }) {
  const router = express.Router();

  const whenConfigured = (name, handler) => wrap(async (req, res) => {
    if (!providers[name]) {
      return res.status(503).json({ status: 503, error: 'provider_not_configured', message: `Set the ${name} credentials in .env.` });
    }
    return handler(req, res);
  });
  router.get('/google', whenConfigured('google', google.start));
  router.get('/google/callback', whenConfigured('google', google.callback));
  router.get('/github', whenConfigured('github', github.start));
  router.get('/github/callback', whenConfigured('github', github.callback));

  router.get('/session', (req, res) => {
    if (!req.session.csrf) req.session.csrf = randomText();
    const user = currentUser(req);
    res.json({
      authenticated: Boolean(user),
      user: user && { ...user, role: roleFor(user) },
      providers,
      store: store.kind,
      csrf: req.session.csrf,
    });
  });

  // Exchanges a verified session for a short-lived JWT that the API accepts.
  async function sendToken(req, res, ttlSeconds) {
    const user = currentUser(req);
    if (!user) return res.status(401).json({ status: 401, error: 'session_required', message: 'Log in first.' });
    const { token, jti, exp } = await issueToken(user, ttlSeconds);
    const now = Math.floor(Date.now() / 1000);
    req.session.tokens = [...(req.session.tokens || []), { jti, exp }].filter((item) => item.exp > now);
    return res.json({ access_token: token, token_type: 'Bearer', expires_in: ttlSeconds });
  }
  router.post('/token', requireCsrf, wrap((req, res) => sendToken(req, res, config.jwt.ttlSeconds)));

  // Test helper: returns a correctly signed token that expired one minute ago.
  if (!config.production) {
    router.post('/token/expired', requireCsrf, wrap((req, res) => sendToken(req, res, -60)));
  }

  // Logout revokes the issued tokens, destroys the session and clears its cookie.
  router.post('/logout', requireCsrf, wrap(async (req, res) => {
    const auth0Session = Boolean(req.oidc && req.oidc.isAuthenticated());
    await Promise.all((req.session.tokens || []).map(({ jti, exp }) => store.revoke(jti, exp)));
    await new Promise((resolve, reject) => {
      req.session.destroy((error) => (error ? reject(error) : resolve()));
    });
    res.clearCookie('ticketrush.sid');
    // The Auth0 session must also end at the provider.
    res.json({ status: 200, message: 'Session closed.', next: auth0Session ? '/auth/auth0/logout' : '/' });
  }));

  return router;
}

module.exports = authRoutes;
