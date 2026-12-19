'use strict';
const { randomUUID } = require('node:crypto');
const { SignJWT, jwtVerify } = require('jose');
const { config } = require('../config');

const ALGORITHM = 'HS256';
const key = new TextEncoder().encode(config.jwt.secret);

// The server decides the role. Nothing sent by the browser can change it.
const roleFor = (user) => (config.adminIds.includes(`${user.provider}:${user.id}`) ? 'admin' : 'customer');

async function issueToken(user, ttlSeconds = config.jwt.ttlSeconds) {
  const now = Math.floor(Date.now() / 1000);
  // A negative lifetime produces a correctly signed but already expired token (demo and tests).
  const issuedAt = ttlSeconds < 0 ? now + ttlSeconds - 60 : now;
  const jti = randomUUID();
  const exp = now + ttlSeconds;
  const token = await new SignJWT({ role: roleFor(user), provider: user.provider, name: user.name })
    .setProtectedHeader({ alg: ALGORITHM, typ: 'JWT' })
    .setSubject(`${user.provider}:${user.id}`)
    .setIssuer(config.jwt.issuer)
    .setAudience(config.jwt.audience)
    .setJti(jti)
    .setIssuedAt(issuedAt)
    .setExpirationTime(exp)
    .sign(key);
  return { token, jti, exp };
}

async function verifyToken(token) {
  const { payload } = await jwtVerify(token, key, {
    algorithms: [ALGORITHM], // Rejects "none" and any other algorithm.
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
    requiredClaims: ['sub', 'iat', 'exp', 'jti'],
  });
  return payload;
}

module.exports = { issueToken, verifyToken, roleFor };
