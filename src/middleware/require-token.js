'use strict';
const { verifyToken } = require('../auth/jwt');

const REASONS = {
  ERR_JWT_EXPIRED: ['token_expired', 'The token has expired.'],
  ERR_JWS_SIGNATURE_VERIFICATION_FAILED: ['invalid_signature', 'The token signature is not valid.'],
  ERR_JWT_CLAIM_VALIDATION_FAILED: ['invalid_claim', 'The issuer, audience or another claim is not valid.'],
};

function unauthorized(res, error, message) {
  res.set('WWW-Authenticate', error === 'token_required' ? 'Bearer' : 'Bearer error="invalid_token"');
  return res.status(401).json({ status: 401, error, message });
}

// Authentication: proves who is calling. Any failure ends in 401.
const requireToken = (tokenStore) => async (req, res, next) => {
  const match = /^Bearer (\S+)$/i.exec(req.get('Authorization') || '');
  if (!match) return unauthorized(res, 'token_required', 'Send the header Authorization: Bearer <token>.');
  let claims;
  try {
    claims = await verifyToken(match[1]);
  } catch (error) {
    const [code, message] = REASONS[error.code] || ['invalid_token', 'The token is malformed or not accepted.'];
    return unauthorized(res, code, message);
  }
  try {
    if (await tokenStore.isRevoked(claims.jti)) {
      return unauthorized(res, 'token_revoked', 'The token was revoked when the user logged out.');
    }
  } catch (error) {
    return next(error);
  }
  req.auth = claims;
  return next();
};

// Authorization: decides what an authenticated caller may do. A failure ends in 403.
const requireRole = (role) => (req, res, next) => {
  if (req.auth.role === role) return next();
  return res.status(403).json({
    status: 403,
    error: 'insufficient_permissions',
    message: `This operation requires the "${role}" role. Your role is "${req.auth.role}".`,
  });
};

module.exports = { requireToken, requireRole };
