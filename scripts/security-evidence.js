'use strict';
// Sends real HTTP requests to the running server and prints each status code.
// Tokens are signed with JWT_SECRET for a synthetic customer. No token is printed.
const { config } = require('../src/config');
const { issueToken } = require('../src/auth/jwt');

async function main() {
  const customer = { provider: 'test', id: 'evidence-customer', name: 'Evidence Customer' };
  const valid = (await issueToken(customer)).token;
  const expired = (await issueToken(customer, -60)).token;
  const [header, payload, signature] = valid.split('.');
  const claims = JSON.parse(Buffer.from(payload, 'base64url'));
  const forged = Buffer.from(JSON.stringify({ ...claims, role: 'admin' })).toString('base64url');

  const scenarios = [
    ['No token', 'GET', '/reservations', null, 401],
    ['Valid token', 'GET', '/reservations', valid, 200],
    ['Modified token (role changed)', 'GET', '/reservations', `${header}.${forged}.${signature}`, 401],
    ['Expired token', 'GET', '/reservations', expired, 401],
    ['Valid token, insufficient role', 'POST', '/reset', valid, 403],
  ];
  const rows = [];
  for (const [scenario, method, path, token, expected] of scenarios) {
    const response = await fetch(config.baseURL + path, { method, headers: token ? { Authorization: `Bearer ${token}` } : {} });
    const body = await response.json();
    rows.push({ scenario, request: `${method} ${path}`, expected, received: response.status, reason: body.error || 'ok', pass: response.status === expected });
  }
  console.table(rows);
  if (rows.some((row) => !row.pass)) process.exitCode = 1;
}

main().catch((error) => {
  console.error(`Is the server running at ${config.baseURL}? ${error.message}`);
  process.exitCode = 1;
});
