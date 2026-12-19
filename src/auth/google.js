'use strict';
const { OAuth2Client } = require('google-auth-library');
const { config } = require('../config');
const { authError, beginFlow, completeFlow, pkceChallenge, safeEqual, signIn } = require('./oauth-utils');

const redirectUri = `${config.baseURL}/auth/google/callback`;
const client = new OAuth2Client(config.google.clientId, config.google.clientSecret, redirectUri);

async function start(req, res) {
  const flow = await beginFlow(req, 'google');
  res.redirect(client.generateAuthUrl({
    response_type: 'code',
    access_type: 'online',
    prompt: 'select_account',
    scope: ['openid', 'profile', 'email'], // "openid" turns this OAuth 2.0 request into OpenID Connect.
    state: flow.state,
    nonce: flow.nonce,
    code_challenge: pkceChallenge(flow.verifier),
    code_challenge_method: 'S256',
  }));
}

async function callback(req, res) {
  const flow = completeFlow(req, 'google');
  const { tokens } = await client.getToken({ code: req.query.code, codeVerifier: flow.verifier });
  if (!tokens.id_token) throw authError(401, 'missing_id_token', 'Google did not return an ID Token.');

  // Verifies the RS256 signature with Google's public keys, plus iss, aud and exp.
  const ticket = await client.verifyIdToken({ idToken: tokens.id_token, audience: config.google.clientId });
  const claims = ticket.getPayload();
  if (!safeEqual(claims.nonce, flow.nonce)) throw authError(401, 'invalid_nonce', 'The ID Token does not belong to this login.');
  if (!claims.email_verified) throw authError(401, 'unverified_email', 'The Google email address is not verified.');

  await signIn(req, {
    provider: 'google',
    id: claims.sub,
    name: claims.name || 'Google user',
    email: claims.email || '',
    picture: claims.picture || '',
    protocol: 'OpenID Connect (ID Token verified)',
  });
  res.redirect('/');
}

module.exports = { start, callback };
