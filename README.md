# TicketRush Auth

TicketRush is a distributed seat-reservation system. This version continues the original `ticket-lab` workshop (atomic reservations with Redis, worker threads, Kubernetes and k6) and adds token-based authentication and authorization.

## Architecture

| Mechanism | Purpose | File |
|---|---|---|
| Google (OpenID Connect) | Login with a verified ID Token | `src/auth/google.js` |
| GitHub (OAuth 2.0) | Login with a profile read from the GitHub API | `src/auth/github.js` |
| Auth0 | External identity provider and RS256 API tokens | `src/auth/auth0.js`, `src/routes/auth0-api.js` |
| Local JWT (HS256) | Short-lived access token for the TicketRush API | `src/auth/jwt.js` |
| Authentication and roles | 401 and 403 decisions on the backend | `src/middleware/require-token.js` |
| `state`, PKCE and sessions | Protection of the login flow | `src/auth/oauth-utils.js` |
| Seats and revoked tokens | Redis (atomic Lua script) or memory (mutex) | `src/services/stores.js` |

After any login, the server creates a session. `POST /auth/token` exchanges that session for a five-minute JWT, and the API accepts only that token. Logging out revokes the JWTs issued during the session.

## Endpoints

| Method and path | Access | Responses |
|---|---|---|
| `GET /ping`, `GET /status` | Public | 200 |
| `POST /reserve` | Local JWT | 200, 401, 409 (sold out) |
| `GET /reservations` | Local JWT; customers see only their own | 200, 401 |
| `POST /reset` | Local JWT with the `admin` role | 200, 401, 403 |
| `GET /api/auth0/profile` | Auth0 access token | 200, 401 |
| `GET /api/auth0/reservations` | Auth0 access token with `read:reservations` | 200, 401, 403 |
| `POST /auth/token` | Session and CSRF token | 200, 401, 403 |
| `POST /auth/logout` | CSRF token | 200, 403 |

`POST /auth/token/expired` returns an already expired token for testing. It does not exist when `NODE_ENV=production`.

## Run

Requires Node.js 22.12 or later.

```bash
npm install
npm run setup    # creates .env with random secrets
npm start        # http://localhost:3000
```

Add the provider credentials to `.env` before logging in. Redis is optional: leave `REDIS_URL` empty to use the in-memory store, or run `docker run -p 6379:6379 redis:alpine` and set `REDIS_URL=redis://localhost:6379`.

### Provider configuration

| Provider | Callback URL | Other settings |
|---|---|---|
| Google | `http://localhost:3000/auth/google/callback` | OAuth client of type Web application |
| GitHub | `http://localhost:3000/auth/github/callback` | OAuth App |
| Auth0 | `http://localhost:3000/auth/auth0/callback` | Regular Web Application; logout URL `http://localhost:3000`; API `https://ticketrush-api` with RS256 and the permission `read:reservations` |

To grant the `admin` role, copy the subject shown after login (for example `github:1234`) into `ADMIN_IDS` and restart the server.

## Test

```bash
npm test           # automated tests with a mock identity provider
npm run evidence   # real requests against the running server
```

## Security notes

- `.env` is ignored by Git. Only `.env.example`, without values, is published.
- Provider access tokens stay on the server and are never sent to the browser or written to logs.
- The in-memory store supports a single process. Use Redis when there is more than one replica.
- Production requires HTTPS and `NODE_ENV=production`, which enables secure cookies.
