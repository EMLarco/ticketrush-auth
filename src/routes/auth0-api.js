'use strict';
const express = require('express');
const { decodeJwt, decodeProtectedHeader } = require('jose');
const { config } = require('../config');
const { requireAuth0Token, requireReadScope } = require('../auth/auth0');

const wrap = (handler) => (req, res, next) => handler(req, res, next).catch(next);

// API protected exclusively by access tokens that Auth0 issued for this audience.
function auth0Api({ store }) {
  const router = express.Router();
  router.use(requireAuth0Token());
  router.get('/profile', (req, res) => {
    const { sub, iss, aud, scope } = req.auth.payload;
    res.json({ message: 'Auth0 access token accepted', sub, iss, aud, scope });
  });
  router.get('/reservations', requireReadScope(), wrap(async (req, res) => {
    const owner = `auth0:${req.auth.payload.sub}`;
    const own = (await store.list()).filter((item) => item.owner === owner);
    res.json({ message: 'Scope read:reservations accepted', sub: req.auth.payload.sub, total: own.length, reservations: own });
  }));
  return router;
}

// Changes the payload but keeps the original signature.
function tamper(token) {
  const [header, , signature] = token.split('.');
  const payload = { ...decodeJwt(token), sub: 'auth0|attacker' };
  return [header, Buffer.from(JSON.stringify(payload)).toString('base64url'), signature].join('.');
}

// Calls the protected API with the token kept on the server, so the browser never receives it.
function auth0Checks() {
  const router = express.Router();
  router.use((req, res, next) => {
    if (req.oidc.isAuthenticated()) return next();
    return res.status(401).json({ status: 401, error: 'auth0_session_required', message: 'Log in with Auth0 first.' });
  });

  router.get('/claims', (req, res) => {
    const token = req.oidc.accessToken && req.oidc.accessToken.access_token;
    if (!token || token.split('.').length !== 3) {
      return res.status(409).json({ status: 409, error: 'no_api_token', message: 'Auth0 did not return a JWT. Check AUTH0_AUDIENCE.' });
    }
    return res.json({ header: decodeProtectedHeader(token), payload: decodeJwt(token), signature: '[hidden]' });
  });

  router.get('/call/:mode', wrap(async (req, res) => {
    const token = req.oidc.accessToken && req.oidc.accessToken.access_token;
    if (!token) return res.status(409).json({ status: 409, error: 'no_api_token', message: 'Check AUTH0_AUDIENCE and log in again.' });
    const headers = {
      valid: { Authorization: `Bearer ${token}` },
      tampered: { Authorization: `Bearer ${tamper(token)}` },
      missing: {},
    }[req.params.mode];
    if (!headers) return res.status(404).json({ status: 404, error: 'unknown_mode' });
    const response = await fetch(`http://127.0.0.1:${req.socket.localPort}/api/auth0/reservations`, { headers });
    return res.status(response.status).json(await response.json());
  }));
  return router;
}

module.exports = { auth0Api, auth0Checks };
