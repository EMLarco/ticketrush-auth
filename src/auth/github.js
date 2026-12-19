'use strict';
const { config } = require('../config');
const { authError, beginFlow, completeFlow, pkceChallenge, signIn } = require('./oauth-utils');

const redirectUri = `${config.baseURL}/auth/github/callback`;

async function start(req, res) {
  const flow = await beginFlow(req, 'github');
  const url = new URL('https://github.com/login/oauth/authorize');
  url.search = new URLSearchParams({
    client_id: config.github.clientId,
    redirect_uri: redirectUri,
    scope: 'read:user user:email',
    state: flow.state,
    code_challenge: pkceChallenge(flow.verifier),
    code_challenge_method: 'S256',
  });
  res.redirect(url.toString());
}

async function exchangeCode(code, verifier) {
  const response = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { Accept: 'application/json' },
    body: new URLSearchParams({
      client_id: config.github.clientId,
      client_secret: config.github.clientSecret,
      code,
      redirect_uri: redirectUri,
      code_verifier: verifier,
    }),
  });
  const body = await response.json();
  if (!response.ok || !body.access_token) throw authError(401, 'token_exchange_failed', 'GitHub did not return an access token.');
  return body.access_token;
}

async function githubApi(path, accessToken) {
  const response = await fetch(`https://api.github.com${path}`, {
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${accessToken}`,
      'User-Agent': 'ticketrush-auth',
      'X-GitHub-Api-Version': '2022-11-28',
    },
  });
  if (!response.ok) throw authError(502, 'github_api_error', `GitHub API answered with status ${response.status}.`);
  return response.json();
}

async function callback(req, res) {
  const flow = completeFlow(req, 'github');
  const accessToken = await exchangeCode(req.query.code, flow.verifier);

  // OAuth 2.0 alone has no ID Token: identity is obtained by calling the API with the access token.
  const [profile, emails] = await Promise.all([
    githubApi('/user', accessToken),
    githubApi('/user/emails', accessToken),
  ]);
  const primary = emails.find((item) => item.primary && item.verified);

  // The access token is discarded here. It is never stored, logged or sent to the browser.
  await signIn(req, {
    provider: 'github',
    id: String(profile.id),
    name: profile.name || profile.login,
    login: profile.login,
    email: primary ? primary.email : '',
    picture: profile.avatar_url || '',
    protocol: 'OAuth 2.0 (profile read from the GitHub API)',
  });
  res.redirect('/');
}

module.exports = { start, callback };
