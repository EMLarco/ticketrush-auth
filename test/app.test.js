'use strict';
// The external providers are replaced by a local mock, so no real credentials are needed.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { SignJWT, generateKeyPair, exportJWK } = require('jose');

const APP_PORT = 34567;
const IDP_PORT = 34568;
const APP = `http://localhost:${APP_PORT}`;
const ISSUER = `http://localhost:${IDP_PORT}/`;
const AUDIENCE = 'https://ticketrush-api';

Object.assign(process.env, {
  NODE_ENV: 'test', BASE_URL: APP, INITIAL_SEATS: '3', RESERVE_CPU_MS: '5', JWT_TTL_SECONDS: '300',
  SESSION_SECRET: 's'.repeat(40), JWT_SECRET: 'j'.repeat(40), AUTH0_SECRET: 'a'.repeat(40),
  JWT_ISSUER: 'ticketrush-local', JWT_AUDIENCE: 'ticketrush-api',
  GOOGLE_CLIENT_ID: 'google-client', GOOGLE_CLIENT_SECRET: 'google-secret',
  GITHUB_CLIENT_ID: 'github-client', GITHUB_CLIENT_SECRET: 'github-secret',
  AUTH0_ISSUER_URL: ISSUER, AUTH0_DOMAIN: '', AUTH0_CLIENT_ID: 'auth0-client', AUTH0_CLIENT_SECRET: 'auth0-secret',
  AUTH0_AUDIENCE: AUDIENCE, ADMIN_IDS: 'github:1', REDIS_URL: process.env.TEST_REDIS_URL || '',
});

const { createApp } = require('../src/app');
const { issueToken } = require('../src/auth/jwt');
const customer = { provider: 'google', id: '100', name: 'Customer' };
const admin = { provider: 'github', id: '1', name: 'Admin' };

let app; let appServer; let idp; let keys; let nonce; let grantedScope;

const bearer = (token) => ({ headers: { Authorization: `Bearer ${token}` } });
const get = (path, options) => fetch(APP + path, options);
const post = (path, options) => fetch(APP + path, { method: 'POST', ...options });
const auth0Token = (claims = {}, { aud = AUDIENCE, exp = '5m', key = keys.privateKey } = {}) => new SignJWT(claims)
  .setProtectedHeader({ alg: 'RS256', kid: 'test', typ: 'JWT' })
  .setSubject('auth0|user').setIssuer(ISSUER).setAudience(aud).setIssuedAt().setExpirationTime(exp).sign(key);

// Minimal browser: follows redirects and keeps cookies.
function browser() {
  const jar = new Map();
  return async function visit(url, options = {}) {
    const headers = { ...options.headers, cookie: [...jar].map(([k, v]) => `${k}=${v}`).join('; ') };
    const response = await fetch(new URL(url, APP), { ...options, headers, redirect: 'manual' });
    for (const cookie of response.headers.getSetCookie()) {
      const [pair] = cookie.split(';');
      const index = pair.indexOf('=');
      const value = pair.slice(index + 1);
      if (value) jar.set(pair.slice(0, index), value); else jar.delete(pair.slice(0, index));
    }
    const location = response.headers.get('location');
    return location && options.follow !== false ? visit(new URL(location, url.startsWith('http') ? url : APP).href) : response;
  };
}

before(async () => {
  keys = await generateKeyPair('RS256');
  const jwk = { ...(await exportJWK(keys.publicKey)), kid: 'test', alg: 'RS256', use: 'sig' };
  idp = http.createServer(async (req, res) => {
    const url = new URL(req.url, ISSUER);
    const json = (body) => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(body)); };
    if (url.pathname.startsWith('/.well-known')) {
      return json({
        issuer: ISSUER, jwks_uri: `${ISSUER}jwks`, authorization_endpoint: `${ISSUER}authorize`, token_endpoint: `${ISSUER}token`,
        response_types_supported: ['code'], id_token_signing_alg_values_supported: ['RS256'], subject_types_supported: ['public'],
      });
    }
    if (url.pathname === '/jwks') return json({ keys: [jwk] });
    if (url.pathname === '/authorize') {
      nonce = url.searchParams.get('nonce');
      grantedScope = url.searchParams.get('scope');
      assert.equal(url.searchParams.get('audience'), AUDIENCE);
      res.writeHead(302, { Location: `${url.searchParams.get('redirect_uri')}?code=ok&state=${url.searchParams.get('state')}` });
      return res.end();
    }
    return json({
      access_token: await auth0Token({ scope: grantedScope }),
      id_token: await auth0Token({ nonce, name: 'Auth0 Tester', email: 'tester@example.com' }, { aud: 'auth0-client' }),
      token_type: 'Bearer', expires_in: 300,
    });
  });
  await new Promise((resolve) => { idp.listen(IDP_PORT, resolve); });
  app = await createApp();
  await new Promise((resolve) => { appServer = app.listen(APP_PORT, resolve); });
  assert.equal((await post('/reset', bearer((await issueToken(admin)).token))).status, 200);
});

after(async () => {
  appServer.close(); appServer.closeAllConnections();
  idp.close(); idp.closeAllConnections();
  await app.locals.close();
});

test('original public endpoints still work', async () => {
  assert.equal((await (await get('/ping')).json()).ok, true);
  assert.equal((await (await get('/status')).json()).seats, 3);
});

test('requests without a token receive 401', async () => {
  for (const [method, path] of [['POST', '/reserve'], ['GET', '/reservations'], ['POST', '/reset']]) {
    const response = await fetch(APP + path, { method });
    assert.equal(response.status, 401);
    assert.equal((await response.json()).error, 'token_required');
  }
});

test('modified, expired and foreign tokens receive 401 with the right reason', async () => {
  const { token } = await issueToken(customer);
  const [header, payload, signature] = token.split('.');
  const claims = JSON.parse(Buffer.from(payload, 'base64url'));
  const forged = Buffer.from(JSON.stringify({ ...claims, role: 'admin' })).toString('base64url');
  const sign = (changes) => new SignJWT({ ...claims, ...changes }).setProtectedHeader({ alg: 'HS256' })
    .sign(new TextEncoder().encode(process.env.JWT_SECRET));
  const none = `${Buffer.from('{"alg":"none"}').toString('base64url')}.${payload}.`;
  const cases = [
    [`${header}.${forged}.${signature}`, 'invalid_signature'],
    [(await issueToken(customer, -60)).token, 'token_expired'],
    [await sign({ iss: 'someone-else' }), 'invalid_claim'],
    [await sign({ aud: 'another-api' }), 'invalid_claim'],
    [none, 'invalid_token'],
    ['not-a-jwt', 'invalid_token'],
  ];
  for (const [value, reason] of cases) {
    const response = await get('/reservations', bearer(value));
    assert.equal(response.status, 401);
    assert.equal((await response.json()).error, reason);
  }
});

test('a customer can reserve but cannot reset; an administrator can', async () => {
  const { token } = await issueToken(customer);
  assert.equal((await post('/reserve', bearer(token))).status, 200);
  assert.equal((await (await get('/reservations', bearer(token))).json()).total, 1);
  const other = (await issueToken({ ...customer, id: '200' })).token;
  assert.equal((await (await get('/reservations', bearer(other))).json()).total, 0);
  assert.equal((await post('/reset', bearer(token))).status, 403);
  assert.equal((await post('/reset', bearer((await issueToken(admin)).token))).status, 200);
});

test('concurrent requests never oversell the event', async () => {
  const { token } = await issueToken(customer);
  const statuses = await Promise.all(Array.from({ length: 20 }, async () => (await post('/reserve', bearer(token))).status));
  assert.equal(statuses.filter((status) => status === 200).length, 3);
  assert.equal(statuses.filter((status) => status === 409).length, 17);
});

test('Google and GitHub logins send state and PKCE, and reject a forged callback', async () => {
  for (const [provider, host] of [['google', 'accounts.google.com'], ['github', 'github.com']]) {
    const visit = browser();
    const location = new URL((await visit(`/auth/${provider}`, { follow: false })).headers.get('location'));
    assert.equal(location.host, host);
    assert.equal(location.searchParams.get('code_challenge_method'), 'S256');
    assert.ok(location.searchParams.get('state').length > 40);
    assert.equal((await visit(`/auth/${provider}/callback?code=x&state=forged`)).status, 400);
  }
});

test('Auth0 login, API access, local JWT and logout work end to end', async () => {
  const visit = browser();
  assert.equal((await visit('/auth/auth0/login')).status, 200);
  const session = await (await visit('/auth/session')).json();
  assert.equal(session.user.name, 'Auth0 Tester');
  assert.equal((await visit('/auth/auth0/check/claims')).status, 200);
  assert.equal((await visit('/auth/auth0/check/call/valid')).status, 200);
  assert.equal((await visit('/auth/auth0/check/call/missing')).status, 401);
  assert.equal((await visit('/auth/auth0/check/call/tampered')).status, 401);

  assert.equal((await visit('/auth/token', { method: 'POST' })).status, 403, 'CSRF token is required');
  const csrf = { method: 'POST', headers: { 'X-CSRF-Token': session.csrf } };
  const { access_token: token } = await (await visit('/auth/token', csrf)).json();
  assert.equal((await get('/reservations', bearer(token))).status, 200);

  assert.equal((await (await visit('/auth/logout', csrf)).json()).next, '/auth/auth0/logout');
  const rejected = await get('/reservations', bearer(token));
  assert.equal(rejected.status, 401);
  assert.equal((await rejected.json()).error, 'token_revoked');
});

test('the Auth0 API validates audience, expiration, signing key and scope', async () => {
  const path = '/api/auth0/reservations';
  const scope = 'read:reservations';
  const foreignKey = (await generateKeyPair('RS256')).privateKey;
  const status = async (token) => (await get(path, bearer(token))).status;
  assert.equal(await status(await auth0Token({ scope })), 200);
  assert.equal(await status(await auth0Token({ scope: 'openid' })), 403);
  assert.equal(await status(await auth0Token({ scope }, { aud: 'https://another-api' })), 401);
  assert.equal(await status(await auth0Token({ scope }, { exp: Math.floor(Date.now() / 1000) - 120 })), 401);
  assert.equal(await status(await auth0Token({ scope }, { key: foreignKey })), 401);
  assert.equal(await status((await issueToken(customer)).token), 401, 'a local HS256 token is not accepted');
});
