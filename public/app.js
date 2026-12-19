'use strict';
// This page only displays results. Every access rule is enforced by the backend.
const $ = (id) => document.getElementById(id);
let csrf = '';
let token = '';

function show(request, status, body) {
  $('status').textContent = status ? `${request} → HTTP ${status}` : request;
  $('status').className = `status ${!status || status < 400 ? 'ok' : 'bad'}`;
  $('output').textContent = JSON.stringify(body, null, 2);
}

async function send(method, path, { bearer, useCsrf } = {}) {
  const headers = {};
  if (bearer) headers.Authorization = `Bearer ${bearer}`;
  if (useCsrf) headers['X-CSRF-Token'] = csrf;
  const response = await fetch(path, { method, headers });
  return { status: response.status, body: await response.json() };
}

async function call(method, path, options, label = `${method} ${path}`) {
  const { status, body } = await send(method, path, options);
  show(label, status, body);
  return { status, body };
}

const decodePart = (part) => {
  const bytes = Uint8Array.from(atob(part.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes));
};

// Changes the role in the payload but keeps the original signature.
function tamper(value) {
  const [header, payload, signature] = value.split('.');
  const forged = JSON.stringify({ ...decodePart(payload), name: 'attacker', role: 'admin' });
  const encoded = btoa(unescape(encodeURIComponent(forged))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return [header, encoded, signature].join('.');
}

async function refreshSeats() {
  $('seats').textContent = (await send('GET', '/status')).body.seats;
}

async function refreshSession() {
  const { body } = await send('GET', '/auth/session');
  csrf = body.csrf;
  $('signed-in').hidden = !body.authenticated;
  $('signed-out').hidden = body.authenticated;
  $('auth0-section').hidden = !body.providers.auth0;
  const missing = Object.keys(body.providers).filter((name) => !body.providers[name]);
  for (const name of Object.keys(body.providers)) $(`login-${name}`).hidden = !body.providers[name];
  $('missing').textContent = missing.length ? `Not configured in .env: ${missing.join(', ')}` : '';
  if (!body.authenticated) return;
  const { user } = body;
  $('name').textContent = user.name;
  $('email').textContent = user.email || 'Not shared';
  $('subject').textContent = `${user.provider}:${user.id}`;
  $('role').textContent = user.role;
  $('protocol').textContent = user.protocol;
  $('picture').hidden = !user.picture.startsWith('https://');
  if (!$('picture').hidden) $('picture').src = user.picture;
}

const needsToken = () => show('Get a JWT first', 0, { hint: 'Log in and select "Get JWT".' });

$('issue').onclick = async () => {
  const { status, body } = await send('POST', '/auth/token', { useCsrf: true });
  if (status === 200) {
    token = body.access_token;
    body.access_token = `[hidden, ${token.length} characters]`;
  }
  show('POST /auth/token', status, body);
};

$('inspect').onclick = () => {
  if (!token) return needsToken();
  const [header, payload, signature] = token.split('.');
  const claims = decodePart(payload);
  const date = (seconds) => new Date(seconds * 1000).toISOString();
  return show('JWT decoded in the browser (decoding does not verify it)', 0, {
    header: decodePart(header),
    payload: claims,
    signature: `[hidden, ${signature.length} characters]`,
    dates: { iat: date(claims.iat), exp: date(claims.exp) },
  });
};

$('copy').onclick = async () => {
  if (!token) return needsToken();
  await navigator.clipboard.writeText(token);
  return show('JWT copied', 0, { note: 'Use it only in your local Postman. Do not publish it.' });
};

$('logout').onclick = async () => {
  const { body } = await call('POST', '/auth/logout', { useCsrf: true });
  // The old token stays in memory on purpose: a later request proves that it was revoked.
  if (body.next && body.next !== '/') window.location.assign(body.next);
  else await refreshSession();
};

document.querySelectorAll('[data-call]').forEach((button) => {
  button.onclick = async () => {
    const [method, path] = button.dataset.call.split(' ');
    await call(method, path, { bearer: token });
    await refreshSeats();
  };
});

document.querySelectorAll('[data-test]').forEach((button) => {
  button.onclick = async () => {
    const mode = button.dataset.test;
    let bearer = '';
    if (mode === 'tampered') {
      if (!token) return needsToken();
      bearer = tamper(token);
    }
    if (mode === 'expired') {
      const { status, body } = await send('POST', '/auth/token/expired', { useCsrf: true });
      if (status !== 200) return show('POST /auth/token/expired', status, body);
      bearer = body.access_token;
    }
    return call('GET', '/reservations', { bearer }, `GET /reservations (${mode} token)`);
  };
});

document.querySelectorAll('[data-auth0]').forEach((button) => {
  button.onclick = () => {
    const mode = button.dataset.auth0;
    const label = mode === 'claims' ? 'Auth0 access token, decoded' : `GET /api/auth0/reservations (${mode.split('/')[1]} token)`;
    return call('GET', `/auth/auth0/check/${mode}`, {}, label);
  };
});

refreshSession().then(refreshSeats).catch((error) => show('The page could not load', 500, { message: error.message }));
