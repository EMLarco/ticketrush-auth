'use strict';
const { safeEqual } = require('../auth/oauth-utils');

// Protects the POST routes that rely on the session cookie.
module.exports = function requireCsrf(req, res, next) {
  if (safeEqual(req.get('X-CSRF-Token'), req.session.csrf)) return next();
  return res.status(403).json({ status: 403, error: 'invalid_csrf', message: 'Missing or invalid CSRF token.' });
};
