const test = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { loadModule } = require('./helpers');

test('Central Realm session flag controls only newly verified tokens', () => {
  const legacy = loadModule('src/lib/centralRealmSession.js', {}, { process: { env: {} } });
  const short = loadModule('src/lib/centralRealmSession.js', {}, {
    process: { env: { CENTRAL_REALM_SHORT_SESSION: 'true' } },
  });
  const now = 1_800_000_000;
  assert.equal(legacy.newCentralAuthUntil(now) - now, 7 * 24 * 60 * 60);
  assert.equal(short.newCentralAuthUntil(now) - now, 30 * 60);

  const original = jwt.verify(short.signCentralRealmToken({ id: 'alice' }, 'secret', now + 1800, now), 'secret', {
    clockTimestamp: now,
  });
  assert.equal(original.central_auth_until, now + 1800);
  assert.equal(short.centralAuthUntil(original, now + 300), now + 1800);
  const renewed = jwt.verify(short.signCentralRealmToken({ id: 'alice' }, 'secret',
    short.centralAuthUntil(original, now + 300), now + 300), 'secret', { clockTimestamp: now + 300 });
  assert.equal(renewed.exp, original.exp, 'local renewal must not advance the Central boundary');
  assert.equal(short.centralAuthUntil(renewed, now + 1800), null);

  const oldToken = { account_type: 'central', iat: now, exp: now + 600 };
  assert.equal(short.centralAuthUntil(oldToken, now + 300), oldToken.exp,
    'pre-rollout tokens retain their original signed expiry');
  assert.equal(short.centralAuthUntil({ ...oldToken, exp: now + 8 * 24 * 60 * 60 }, now), null,
    'a legacy token cannot claim an excessive lifetime');
  assert.equal(short.centralAuthUntil({ ...oldToken, central_auth_until: now + 1200 }, now), null,
    'a token cannot use a Central boundary beyond its signed expiry');
});

test('an already connected Central socket is disconnected at its authorization boundary', () => {
  let scheduled;
  let cancelled = false;
  const session = loadModule('src/lib/centralRealmSession.js', {}, {
    setTimeout: (callback, delay) => { scheduled = { callback, delay }; return 1; },
    clearTimeout: () => { cancelled = true; },
  });
  const events = {};
  let forcedDisconnect = false;
  const socket = {
    once: (event, callback) => { events[event] = callback; },
    disconnect: (force) => { forcedDisconnect = force; },
  };
  const expiry = Math.floor(Date.now() / 1000) + 60;
  session.disconnectCentralSocketAtExpiry(socket, expiry);
  assert.ok(scheduled.delay > 0 && scheduled.delay <= 60_000);
  scheduled.callback();
  assert.equal(forcedDisconnect, true);
  events.disconnect();
  assert.equal(cancelled, true);
});
