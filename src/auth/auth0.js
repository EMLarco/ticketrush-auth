'use strict';
const { auth: openIdConnect } = require('express-openid-connect');
const { auth: verifyBearer, requiredScopes } = require('express-oauth2-jwt-bearer');
const { config } = require('../config');

const READ_SCOPE = 'read:reservations';

// Login side: Auth0 authenticates the user and returns an ID Token and an API access token.
const auth0Login = () => openIdConnect({
  issuerBaseURL: config.auth0.issuer,
  baseURL: config.baseURL,
  clientID: config.auth0.clientId,
  clientSecret: config.auth0.clientSecret,
  secret: config.auth0.cookieSecret,
  authRequired: false,
  auth0Logout: true,
  authorizationParams: {
    response_type: 'code',
    audience: config.auth0.audience,
    scope: `openid profile email ${READ_SCOPE}`,
  },
  routes: { login: '/auth/auth0/login', callback: '/auth/auth0/callback', logout: '/auth/auth0/logout' },
  session: { name: 'ticketrush.auth0' },
});

// API side: checks the RS256 signature with the JWKS published by Auth0, plus iss, aud and exp.
const requireAuth0Token = () => verifyBearer({
  issuerBaseURL: config.auth0.issuer,
  audience: config.auth0.audience,
  tokenSigningAlg: 'RS256',
});

module.exports = { auth0Login, requireAuth0Token, requireReadScope: () => requiredScopes(READ_SCOPE), READ_SCOPE };
