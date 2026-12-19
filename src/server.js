'use strict';
const { config, providers } = require('./config');
const { createApp } = require('./app');

createApp()
  .then((app) => app.listen(config.port, () => {
    const enabled = Object.keys(providers).filter((name) => providers[name]);
    console.log(`TicketRush listening on ${config.baseURL}`);
    console.log(`Store: ${config.redisUrl ? 'redis' : 'memory'} | Providers: ${enabled.join(', ') || 'none configured'}`);
  }))
  .catch((error) => {
    console.error(`Startup failed: ${error.message}`);
    process.exit(1);
  });
