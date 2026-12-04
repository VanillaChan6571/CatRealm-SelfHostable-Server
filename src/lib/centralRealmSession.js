const jwt = require('jsonwebtoken');

const LEGACY_LIFETIME_SECONDS = 7 * 24 * 60 * 60;
const SHORT_LIFETIME_SECONDS = 30 * 60;

function newCentralAuthUntil(now = Math.floor(Date.now() / 1000)) {
  const lifetime = process.env.CENTRAL_REALM_SHORT_SESSION === 'true'
    ? SHORT_LIFETIME_SECONDS : LEGACY_LIFETIME_SECONDS;
  return now + lifetime;
}

// Older Realm JWTs had no absolute Central verification boundary. Their signed
// expiry is the most we can safely preserve without asking Central again.
function centralAuthUntil(payload, now = Math.floor(Date.now() / 1000)) {
  if (payload?.account_type !== 'central' || !Number.isSafeInteger(payload.exp)
    || !Number.isSafeInteger(payload.iat) || payload.exp <= now
    || payload.exp - payload.iat > LEGACY_LIFETIME_SECONDS + 1) return null;
  if (payload.central_auth_until === undefined) return payload.exp;
  if (!Number.isSafeInteger(payload.central_auth_until)
    || payload.central_auth_until <= now || payload.exp !== payload.central_auth_until) return null;
  return payload.central_auth_until;
}

function signCentralRealmToken(payload, secret, authUntil, now = Math.floor(Date.now() / 1000)) {
  if (!Number.isSafeInteger(authUntil) || authUntil <= now) throw new Error('Central Realm authorization expired');
  return jwt.sign({
    ...payload,
    account_type: 'central',
    central_auth_until: authUntil,
    iat: now,
    exp: authUntil,
  }, secret);
}

function disconnectCentralSocketAtExpiry(socket, authUntil) {
  const delay = Math.max(0, authUntil * 1000 - Date.now());
  const timer = setTimeout(() => socket.disconnect(true), delay);
  socket.once('disconnect', () => clearTimeout(timer));
}

module.exports = {
  LEGACY_LIFETIME_SECONDS,
  SHORT_LIFETIME_SECONDS,
  newCentralAuthUntil,
  centralAuthUntil,
  signCentralRealmToken,
  disconnectCentralSocketAtExpiry,
};
