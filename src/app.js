'use strict';
const path = require('node:path');
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const { createClient } = require('redis');
const { config, providers, assertSecrets } = require('./config');
const { auth0Login } = require('./auth/auth0');
const { redisStore, memoryStore } = require('./services/stores');
const { WorkerPool } = require('./services/worker-pool');
const authRoutes = require('./routes/auth');
const ticketRoutes = require('./routes/tickets');
const { auth0Api, auth0Checks } = require('./routes/auth0-api');

async function createApp() {
  assertSecrets();

  // Redis keeps the state shared by all replicas. Without it, state lives in this process.
  let redis;
  let sessionStore;
  if (config.redisUrl) {
    redis = createClient({ url: config.redisUrl });
    redis.on('error', (error) => console.error('Redis error:', error.code || error.name));
    await redis.connect();
    const { RedisStore } = await import('connect-redis');
    sessionStore = new RedisStore({ client: redis, prefix: 'ticketrush:session:' });
  }
  const store = redis ? redisStore(redis) : memoryStore();
  await store.init();
  const services = { store, pool: new WorkerPool(config.maxWorkers) };

  const app = express();
  if (config.production) app.set('trust proxy', 1);
  app.use(helmet({
    contentSecurityPolicy: { directives: { 'img-src': ["'self'", 'https:', 'data:'], 'upgrade-insecure-requests': null } },
  }));
  app.use(express.static(path.join(__dirname, '../public')));
  app.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });

  // The bearer-token API does not use cookies, so it is mounted before the sessions.
  app.use('/', ticketRoutes(services));
  if (providers.auth0) app.use('/api/auth0', auth0Api(services));

  app.use(session({
    name: 'ticketrush.sid',
    secret: config.sessionSecret,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: 'lax', secure: config.production, maxAge: 60 * 60 * 1000 },
  }));
  if (providers.auth0) {
    app.use(auth0Login());
    app.use('/auth/auth0/check', auth0Checks());
  }
  app.use('/auth', authRoutes(services));

  app.use((req, res) => res.status(404).json({ status: 404, error: 'not_found' }));

  // Errors never expose tokens, secrets or stack traces.
  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    const status = error.status || error.statusCode || 500;
    if (status >= 500) console.error(JSON.stringify({ event: 'request_failed', path: req.path, error: error.code || error.name }));
    if (error.headers) res.set(error.headers);
    return res.status(status).json({
      status,
      error: error.code || 'request_failed',
      message: status < 500 || error.expose ? error.message : 'The request could not be completed.',
    });
  });

  app.locals.close = async () => { if (redis) await redis.close(); };
  return app;
}

module.exports = { createApp };
