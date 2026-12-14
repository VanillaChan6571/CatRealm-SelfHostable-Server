const { rateLimit, ipKeyGenerator } = require('express-rate-limit');
const jwt = require('jsonwebtoken');

// Buckets keyed by authenticated user when possible so users behind a shared
// proxy/NAT don't exhaust each other's quota; falls back to IP.
function getAuthenticatedRateLimitKey(req) {
  const authHeader = req.headers?.authorization;
  const token = typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
    ? authHeader.slice(7).trim()
    : '';
  if (token) {
    try {
      const payload = jwt.verify(token, process.env.JWT_SECRET);
      const subject = payload?.sub || payload?.id || payload?.userId;
      if (subject) return `user:${subject}`;
    } catch (_err) {
      // Invalid token: fall back to IP bucket.
    }
  }
  // ipKeyGenerator buckets IPv6 by /56 so one client can't rotate addresses.
  const ip = req.ip || req.connection?.remoteAddress;
  return `ip:${ip ? ipKeyGenerator(ip) : 'unknown'}`;
}

// General API limiter — generous; protects against unauthenticated floods and
// runaway clients without throttling normal use (message loads, presence, etc).
const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 600,
  message: { error: 'Too many requests, please slow down' },
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: getAuthenticatedRateLimitKey,
});

// Auth endpoints — brute-force protection (IP-keyed: no valid token yet).
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  message: { error: 'Too many auth attempts, please try again later' },
  standardHeaders: true,
  legacyHeaders: false,
});

// Account claim mutations can check a local credential or owner setup token.
// Keep their attempt budget separate from sign-in and from the status request
// made whenever Realm Settings opens.
const claimLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  message: { error: 'Too many account claim attempts, please try again later' },
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: getAuthenticatedRateLimitKey,
});

// Central assertions are short-lived and bound to this Realm. Joining and
// reconnecting must not spend the credential-guessing or claim attempt budget.
const centralExchangeLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  message: { error: 'Too many Realm sign-in requests, please try again shortly' },
  standardHeaders: true,
  legacyHeaders: false,
});

const authStatusPaths = new Set(['/me', '/needs-admin', '/account-claim']);

function authRouteLimiter(req, res, next) {
  // The general API limiter still applies to these routine reads.
  if (req.method === 'GET' && authStatusPaths.has(req.path)) return next();
  if (req.method === 'POST') {
    if (req.path === '/central') return centralExchangeLimiter(req, res, next);
    if (req.path === '/claim-admin' || req.path.startsWith('/account-claim/')) {
      return claimLimiter(req, res, next);
    }
  }
  return authLimiter(req, res, next);
}

// Message search — secure-mode search decrypts in bulk, so keep this tight.
const searchLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  message: { error: 'Too many searches, please slow down' },
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: getAuthenticatedRateLimitKey,
});

module.exports = { apiLimiter, authLimiter, authRouteLimiter, searchLimiter };
