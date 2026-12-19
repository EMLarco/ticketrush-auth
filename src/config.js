'use strict';
require('dotenv').config({ quiet: true });

const env = process.env;
const text = (name, fallback = '') => (env[name] || fallback).trim();
const number = (name, fallback) => {
  const value = Number(text(name) || fallback);
  if (!Number.isFinite(value) || value < 0) throw new Error(`${name} must be a non-negative number`);
  return value;
};

const auth0Domain = text('AUTH0_DOMAIN').replace(/^https?:\/\//, '').replace(/\/$/, '');

const config = {
  port: number('PORT', 3000),
  baseURL: text('BASE_URL', 'http://localhost:3000').replace(/\/$/, ''),
  production: text('NODE_ENV') === 'production',
  sessionSecret: text('SESSION_SECRET'),
  jwt: {
    secret: text('JWT_SECRET'),
    issuer: text('JWT_ISSUER', 'ticketrush-local'),
    audience: text('JWT_AUDIENCE', 'ticketrush-api'),
    ttlSeconds: number('JWT_TTL_SECONDS', 300),
  },
  google: { clientId: text('GOOGLE_CLIENT_ID'), clientSecret: text('GOOGLE_CLIENT_SECRET') },
  github: { clientId: text('GITHUB_CLIENT_ID'), clientSecret: text('GITHUB_CLIENT_SECRET') },
  auth0: {
    // AUTH0_ISSUER_URL is only used by the automated tests, which run a local mock provider.
    issuer: text('AUTH0_ISSUER_URL') || (auth0Domain ? `https://${auth0Domain}` : ''),
    clientId: text('AUTH0_CLIENT_ID'),
    clientSecret: text('AUTH0_CLIENT_SECRET'),
    audience: text('AUTH0_AUDIENCE'),
    cookieSecret: text('AUTH0_SECRET'),
  },
  adminIds: text('ADMIN_IDS').split(',').map((id) => id.trim()).filter(Boolean),
  redisUrl: text('REDIS_URL'),
  initialSeats: number('INITIAL_SEATS', 20),
  maxWorkers: number('MAX_WORKERS', 2),
  reserveCpuMs: number('RESERVE_CPU_MS', 1000),
};

// A provider is enabled only when every one of its settings has a value.
const providers = {
  google: Object.values(config.google).every(Boolean),
  github: Object.values(config.github).every(Boolean),
  auth0: Object.values(config.auth0).every(Boolean),
};

function assertSecrets() {
  const secrets = { SESSION_SECRET: config.sessionSecret, JWT_SECRET: config.jwt.secret };
  if (providers.auth0) secrets.AUTH0_SECRET = config.auth0.cookieSecret;
  for (const [name, value] of Object.entries(secrets)) {
    if (value.length < 32) throw new Error(`${name} needs at least 32 characters. Run "npm run setup".`);
  }
}

module.exports = { config, providers, assertSecrets };
