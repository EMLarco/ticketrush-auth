'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { randomBytes } = require('node:crypto');

const target = path.join(__dirname, '../.env');
if (fs.existsSync(target)) {
  console.log('.env already exists and was not changed.');
} else {
  const template = fs.readFileSync(path.join(__dirname, '../.env.example'), 'utf8');
  fs.writeFileSync(target, template.replace(/^(\w+)=GENERATE_ME\r?$/gm, (_, name) => `${name}=${randomBytes(48).toString('hex')}`), { mode: 0o600 });
  console.log('.env created with random secrets. Add your Google, GitHub and Auth0 credentials.');
}
