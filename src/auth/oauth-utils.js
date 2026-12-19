'use strict';
const { randomBytes, createHash, timingSafeEqual } = require('node:crypto');

const FLOW_LIFETIME_MS = 10 * 60 * 1000;

const randomText = () => randomBytes(32).toString('base64url');
const pkceChallenge = (verifier) => createHash('sha256').update(verifier).digest('base64url');

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

const saveSession = (req) => new Promise((resolve, reject) => {
  req.session.save((error) => (error ? reject(error) : resolve()));
});
const regenerateSession = (req) => new Promise((resolve, reject) => {
  req.session.regenerate((error) => (error ? reject(error) : resolve()));
});

function authError(status, code, message) {
  return Object.assign(new Error(message), { status, code, expose: true });
}

// Stores state (CSRF protection) and the PKCE verifier before leaving the application.
async function beginFlow(req, provider) {
  const flow = { provider, state: randomText(), nonce: randomText(), verifier: randomText(), startedAt: Date.now() };
  req.session.oauthFlow = flow;
  await saveSession(req);
  return flow;
}

// Validates the callback and consumes the flow, so the same response cannot be replayed.
function completeFlow(req, provider) {
  const flow = req.session.oauthFlow;
  delete req.session.oauthFlow;
  if (req.query.error) throw authError(400, 'authorization_denied', 'The provider denied the authorization request.');
  const valid = flow
    && flow.provider === provider
    && Date.now() - flow.startedAt < FLOW_LIFETIME_MS
    && safeEqual(req.query.state, flow.state)
    && typeof req.query.code === 'string';
  if (!valid) throw authError(400, 'invalid_callback', 'Missing code, or invalid or expired state. Start the login again.');
  return flow;
}

// A new session identifier after login prevents session fixation.
async function signIn(req, user) {
  await regenerateSession(req);
  req.session.user = user;
  req.session.csrf = randomText();
  await saveSession(req);
}

module.exports = { randomText, pkceChallenge, safeEqual, authError, beginFlow, completeFlow, signIn };
