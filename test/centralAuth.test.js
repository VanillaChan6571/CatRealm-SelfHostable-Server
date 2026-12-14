const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { authenticator } = require('otplib');
const localTotp = require('../src/lib/localTotp');
const { loadModule, makeDatabase, makeSocketHarness } = require('./helpers');

test('new local account usernames require four characters while existing short accounts can log in', async t => {
  const db = makeDatabase();
  t.after(() => db.close());
  db.exec(`
    ALTER TABLE users ADD COLUMN password TEXT;
    ALTER TABLE users ADD COLUMN onboarding_completed INTEGER DEFAULT 1;
    ALTER TABLE users ADD COLUMN local_auth_method TEXT DEFAULT 'password';
    ALTER TABLE users ADD COLUMN local_totp_secret TEXT;
    ALTER TABLE users ADD COLUMN local_totp_last_step INTEGER;
    CREATE TABLE local_auth_failures (username TEXT PRIMARY KEY, attempts INTEGER, window_started_at INTEGER);
  `);
  db.prepare('UPDATE users SET password = ? WHERE id = ?').run(bcrypt.hashSync('password123', 4), 'bob');
  const router = loadModule('src/routes/auth.js', {
    '../db': db,
    '../middleware/auth': {
      JWT_SECRET: 'synthetic-realm-secret', SERVER_MODE: 'decentral_only',
      checkUsernameConflict: async () => false, authenticateToken: (_req, _res, next) => next(),
    },
    '../permissions': { computePermissionsForUser: () => 0, computePermissionKeysForUser: () => [] },
    '../logger': () => {},
    '../usernameBlocklist': { isBlockedUsername: () => false },
    '../settings': { getSetting: (_key, fallback) => fallback },
    '../lib/auditLog': { AUDIT_ACTIONS: { MEMBER_JOIN: 'member_join' }, logAuditAction: () => {} },
  });
  const app = express();
  app.use(express.json());
  app.use('/api/auth', router);
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const post = async (path, username) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api/auth/${path}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password: path === 'register' ? 'password123456789' : 'password123' }),
    });
    return { status: response.status, body: await response.json() };
  };

  const short = await post('register', 'Nya');
  assert.equal(short.status, 400);
  assert.match(short.body.error, /4-32 characters/);
  const accepted = await post('register', 'Nya4');
  assert.equal(accepted.status, 201);
  assert.equal(accepted.body.user.username, 'Nya4');
  assert.equal((await post('login', 'Bob')).status, 200);
  assert.equal((await post('login', 'Unknown')).status, 401);
});

test('realm-owned local TOTP enrollment requires confirmation and codes cannot be reused', async t => {
  const previousKey = process.env.LOCAL_TOTP_ENCRYPTION_KEY;
  process.env.LOCAL_TOTP_ENCRYPTION_KEY = 'a'.repeat(64);
  t.after(() => {
    if (previousKey === undefined) delete process.env.LOCAL_TOTP_ENCRYPTION_KEY;
    else process.env.LOCAL_TOTP_ENCRYPTION_KEY = previousKey;
  });
  const db = makeDatabase();
  t.after(() => db.close());
  db.exec(`
    ALTER TABLE users ADD COLUMN password TEXT;
    ALTER TABLE users ADD COLUMN onboarding_completed INTEGER DEFAULT 1;
    ALTER TABLE users ADD COLUMN local_auth_method TEXT DEFAULT 'password';
    ALTER TABLE users ADD COLUMN local_totp_secret TEXT;
    ALTER TABLE users ADD COLUMN local_totp_last_step INTEGER;
    CREATE TABLE local_auth_failures (username TEXT PRIMARY KEY, attempts INTEGER, window_started_at INTEGER);
    CREATE TABLE local_totp_enrollments (id TEXT PRIMARY KEY, username TEXT, secret TEXT, expires_at INTEGER);
    CREATE TABLE local_totp_recovery_codes (user_id TEXT, code_hash TEXT, PRIMARY KEY(user_id, code_hash));
  `);
  const router = loadModule('src/routes/auth.js', {
    '../db': db,
    '../middleware/auth': {
      JWT_SECRET: 'synthetic-realm-secret', SERVER_MODE: 'decentral_only',
      checkUsernameConflict: async () => false, authenticateToken: (_req, _res, next) => next(),
    },
    '../permissions': { computePermissionsForUser: () => 0, computePermissionKeysForUser: () => [] },
    '../logger': () => {},
    '../usernameBlocklist': { isBlockedUsername: () => false },
    '../settings': { getSetting: (_key, fallback) => fallback },
    '../lib/auditLog': { AUDIT_ACTIONS: { MEMBER_JOIN: 'member_join' }, logAuditAction: () => {} },
  });
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json());
  app.use('/api/auth', router);
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const post = async (path, body, secure = true) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api/auth/${path}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...(secure ? { 'X-Forwarded-Proto': 'https' } : {}) }, body: JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  };

  assert.equal((await post('register/totp/start', { username: 'RealmCat' }, false)).status, 403);
  const start = await post('register/totp/start', { username: 'RealmCat' });
  assert.equal(start.status, 200);
  assert.match(start.body.qrCode, /^data:image\/png;base64,/);
  assert.equal(db.prepare("SELECT 1 FROM users WHERE username = 'RealmCat'").get(), undefined);
  const uri = localTotp.provisioningUri('RealmCat', 'CatRealm Server', start.body.manualCode);
  assert.match(decodeURIComponent(uri), /CatRealm - local:RealmCat CatRealm Server/);
  assert.equal((await post('register/totp/confirm', { enrollmentId: start.body.enrollmentId, code: '000000' })).status, 401);
  const code = authenticator.generate(start.body.manualCode);
  const confirmed = await post('register/totp/confirm', { enrollmentId: start.body.enrollmentId, code });
  assert.equal(confirmed.status, 201);
  assert.equal(confirmed.body.recoveryCodes.length, 8);
  const user = db.prepare("SELECT * FROM users WHERE username = 'RealmCat'").get();
  assert.equal(user.local_auth_method, 'totp');
  assert.notEqual(user.local_totp_secret, start.body.manualCode);
  assert.equal((await post('login', { username: 'RealmCat', method: 'password', password: 'anything' })).status, 401);
  assert.equal((await post('login', { username: 'RealmCat', method: 'totp', code }, false)).status, 403);
  assert.equal((await post('login', { username: 'RealmCat', method: 'totp', code })).status, 401);
  const recoveryCode = confirmed.body.recoveryCodes[0];
  assert.equal((await post('login', { username: 'RealmCat', method: 'totp', code: recoveryCode })).status, 200);
  assert.equal((await post('login', { username: 'RealmCat', method: 'totp', code: recoveryCode })).status, 401);
});

test('a new realm exchanges an audience-bound assertion with central before issuing its local token', async t => {
  const db = makeDatabase();
  t.after(() => db.close());
  db.exec("ALTER TABLE users ADD COLUMN central_id TEXT; UPDATE users SET central_id = 'central-alice' WHERE id = 'alice'");

  const realmOrigin = 'https://realm.example';
  const assertion = jwt.sign({ type: 'realm_assertion', aud: realmOrigin, sub: 'central-alice' }, 'synthetic-central-secret');
  const verifyCalls = [];
  const axios = {
    get: async (url, config) => {
      verifyCalls.push({ url, config });
      const valid = url === 'https://auth.catrealm.app/api/verify'
        && config.headers.Authorization === `Bearer ${assertion}`
        && config.headers['X-CatRealm-Realm-Origin'] === realmOrigin;
      return { data: { valid, audience: realmOrigin, user: { id: 'central-alice', username: 'Alice', verified: true } } };
    },
    isAxiosError: () => false,
  };
  const router = loadModule('src/routes/auth.js', {
    '../db': db,
    axios,
    '../middleware/auth': {
      JWT_SECRET: 'synthetic-realm-secret', SERVER_MODE: 'mixed',
      checkUsernameConflict: async () => false, authenticateToken: (_req, _res, next) => next(),
    },
    '../permissions': { computePermissionsForUser: () => 0, computePermissionKeysForUser: () => [] },
    '../logger': () => {},
    '../usernameBlocklist': { isBlockedUsername: () => false },
    '../settings': { getSetting: (_key, fallback) => fallback },
    '../lib/auditLog': { AUDIT_ACTIONS: {}, logAuditAction: () => {} },
  }, {
    process: { env: {
      AUTH_SERVER_URL: 'https://auth.catrealm.app',
      PUBLIC_SERVER_URL: realmOrigin,
      SERVER_URL: 'http://0.0.0.0:40500',
    } },
  });
  const app = express();
  app.use(express.json());
  app.use('/api/auth', router);
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const post = async token => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api/auth/central`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token }),
    });
    return { status: response.status, body: await response.json() };
  };

  const accepted = await post(assertion);
  assert.equal(accepted.status, 200);
  assert.equal(jwt.verify(accepted.body.token, 'synthetic-realm-secret').account_type, 'central');
  assert.equal(verifyCalls.length, 1);
  assert.equal(verifyCalls[0].config.family, 4, 'official Central verification should use IPv4');

  const legacy = jwt.sign({ type: 'central', sub: 'central-alice' }, 'synthetic-central-secret');
  assert.equal((await post(legacy)).status, 401);
  assert.equal((await post(jwt.sign({ type: 'realm_assertion', aud: 'https://other.example' }, 'synthetic-central-secret'))).status, 401);
  assert.equal(verifyCalls.length, 1, 'wrong-purpose or wrong-audience tokens must not reach central');
});

test('Central Realm renewal, admin claim, and revocation respect the original verification boundary', async t => {
  const previousFlag = process.env.CENTRAL_REALM_SHORT_SESSION;
  delete process.env.CENTRAL_REALM_SHORT_SESSION;
  t.after(() => {
    if (previousFlag === undefined) delete process.env.CENTRAL_REALM_SHORT_SESSION;
    else process.env.CENTRAL_REALM_SHORT_SESSION = previousFlag;
  });
  const db = makeDatabase();
  t.after(() => db.close());
  db.exec(`
    ALTER TABLE users ADD COLUMN central_id TEXT;
    ALTER TABLE users ADD COLUMN onboarding_completed INTEGER DEFAULT 1;
    ALTER TABLE users ADD COLUMN banner TEXT;
    ALTER TABLE users ADD COLUMN bio TEXT;
    CREATE TABLE admin_tokens (token TEXT);
    UPDATE users SET account_type = 'central', central_id = 'central-alice' WHERE id = 'alice';
    INSERT INTO admin_tokens (token) VALUES ('claim-once');
  `);
  const secret = 'synthetic-realm-secret';
  const realmOrigin = 'https://realm.example';
  const assertion = jwt.sign({ type: 'realm_assertion', aud: realmOrigin, sub: 'central-alice' }, 'synthetic-central-secret');
  let centralRevoked = false;
  const sockets = makeSocketHarness(db, {
    overrides: { '../lib/centralRealmSession': {
      centralAuthUntil: () => null,
      disconnectCentralSocketAtExpiry: () => {},
    } },
  });
  assert.equal(sockets.socket.authUser.role, 'member');
  const axios = {
    get: async () => ({ data: {
      valid: !centralRevoked,
      audience: realmOrigin,
      user: { id: 'central-alice', username: 'Alice', verified: true },
    } }),
    isAxiosError: () => false,
  };
  const auth = loadModule('src/middleware/auth.js', {
    '../db': db, '../logger': () => {},
    '../bots/core': { isBotToken: () => false },
  }, { process: { env: { JWT_SECRET: secret, SERVER_MODE: 'mixed' } } });
  const router = loadModule('src/routes/auth.js', {
    '../db': db, axios, '../middleware/auth': auth,
    '../permissions': { computePermissionsForUser: () => 0, computePermissionKeysForUser: () => [] },
    '../logger': () => {},
    '../usernameBlocklist': { isBlockedUsername: () => false },
    '../settings': { getSetting: (_key, fallback) => fallback },
    '../lib/auditLog': { AUDIT_ACTIONS: {}, logAuditAction: () => {} },
    '../socket/handler': sockets.api,
  }, { process: { env: {
    AUTH_SERVER_URL: 'https://auth.catrealm.app', PUBLIC_SERVER_URL: realmOrigin,
  } } });
  const app = express();
  app.use(express.json());
  app.use('/api/auth', router);
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const request = async (path, { method = 'GET', token, body } = {}) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api/auth/${path}`, {
      method,
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(body ? { 'Content-Type': 'application/json' } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    return { status: response.status, body: await response.json() };
  };

  const oldExchange = await request('central', { method: 'POST', body: { token: assertion } });
  assert.equal(oldExchange.status, 200);
  const oldPayload = jwt.verify(oldExchange.body.token, secret);
  assert.equal(oldPayload.exp - oldPayload.iat, 7 * 24 * 60 * 60,
    'the rollout flag defaults off for installed clients');

  process.env.CENTRAL_REALM_SHORT_SESSION = 'true';
  const exchange = await request('central', { method: 'POST', body: { token: assertion } });
  assert.equal(exchange.status, 200);
  const original = jwt.verify(exchange.body.token, secret);
  assert.equal(original.exp - original.iat, 30 * 60);
  assert.equal(original.central_auth_until, original.exp);

  const me = await request('me', { token: exchange.body.token });
  assert.equal(me.status, 200);
  assert.equal(jwt.verify(me.body.token, secret).exp, original.exp);
  const again = await request('me', { token: me.body.token });
  assert.equal(again.status, 200);
  assert.equal(jwt.verify(again.body.token, secret).exp, original.exp);

  const claim = await request('claim-admin', {
    method: 'POST', token: again.body.token, body: { token: 'claim-once' },
  });
  assert.equal(claim.status, 200);
  assert.equal(jwt.verify(claim.body.token, secret).exp, original.exp);
  assert.equal(sockets.socket.authUser.role, 'owner', 'claiming owner refreshes the connected socket');
  assert.equal(sockets.socket.user.is_owner, 1);
  assert.ok(sockets.socket.authUser.permission_keys.includes('ADMINISTRATOR'));
  assert.ok(sockets.events.some(({ event }) => event === 'permissions:changed'));
  const presence = sockets.events.filter(({ event }) => event === 'presence:update').at(-1);
  assert.equal(presence.data.find(user => user.id === 'alice')?.isOwner, true,
    'presence shows the owner crown without reconnecting');

  const now = Math.floor(Date.now() / 1000);
  const legacyToken = jwt.sign({ id: 'alice', account_type: 'central', iat: now, exp: now + 600 }, secret);
  const legacyRenewal = await request('me', { token: legacyToken });
  assert.equal(legacyRenewal.status, 200);
  const legacyPayload = jwt.verify(legacyRenewal.body.token, secret);
  assert.equal(legacyPayload.exp, now + 600, 'legacy /me renewal keeps its original expiry');
  assert.equal(legacyPayload.central_auth_until, now + 600);

  centralRevoked = true;
  assert.equal((await request('central', { method: 'POST', body: { token: assertion } })).status, 401,
    'fresh verification cannot exchange a revoked Central assertion');
  assert.equal((await request('me', { token: claim.body.token })).status, 200,
    'an already issued Realm token retains its bounded residual window');
  const expired = jwt.sign({ id: 'alice', account_type: 'central', iat: now - 700,
    central_auth_until: now - 100, exp: now - 100 }, secret);
  assert.equal((await request('me', { token: expired })).status, 403);

  const localToken = jwt.sign({ id: 'bob', iat: now, exp: now + 600 }, secret);
  const localRenewal = await request('me', { token: localToken });
  assert.equal(localRenewal.status, 200);
  assert.ok(jwt.verify(localRenewal.body.token, secret).exp >= now + 7 * 24 * 60 * 60 - 1,
    'local account renewal remains at seven days');
});

test('an HTTP realm accepts Central assertions only for its verified gateway binding', async t => {
  const db = makeDatabase();
  t.after(() => db.close());
  db.exec("ALTER TABLE users ADD COLUMN central_id TEXT; UPDATE users SET central_id = 'central-alice' WHERE id = 'alice'");
  const id = 'a'.repeat(40);
  const gatewayOrigin = `https://r-${id}.bridge.catrealm.app`;
  const assertion = jwt.sign({ type: 'realm_assertion', aud: gatewayOrigin, sub: 'central-alice' }, 'synthetic-central-secret');
  let boundFingerprint = 'realm-fingerprint';
  const axios = {
    get: async (url) => {
      if (url === `https://bridge.catrealm.app/api/bindings/${id}`) {
        return { data: { gatewayOrigin, realmInstanceId: 'realm-instance', realmKeyFingerprint: boundFingerprint } };
      }
      if (url === 'https://auth.catrealm.app/api/verify') {
        return { data: { valid: true, audience: gatewayOrigin,
          user: { id: 'central-alice', username: 'Alice', verified: true } } };
      }
      throw new Error('Unexpected outbound request');
    },
    isAxiosError: () => false,
  };
  const router = loadModule('src/routes/auth.js', {
    '../db': db, axios,
    '../lib/realmIdentity': { getPublicRealmIdentity: () => ({ realmInstanceId: 'realm-instance', realmKeyFingerprint: 'realm-fingerprint' }) },
    '../middleware/auth': { JWT_SECRET: 'synthetic-realm-secret', SERVER_MODE: 'mixed',
      checkUsernameConflict: async () => false, authenticateToken: (_req, _res, next) => next() },
    '../permissions': { computePermissionsForUser: () => 0, computePermissionKeysForUser: () => [] }, '../logger': () => {},
    '../usernameBlocklist': { isBlockedUsername: () => false },
    '../settings': { getSetting: (_key, fallback) => fallback },
    '../lib/auditLog': { AUDIT_ACTIONS: {}, logAuditAction: () => {} },
  }, { process: { env: { AUTH_SERVER_URL: 'https://auth.catrealm.app',
    SERVER_URL: 'http://0.0.0.0:40500' } } });
  const app = express(); app.use(express.json()); app.use('/api/auth', router);
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const post = async (origin = gatewayOrigin) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api/auth/central`, {
      method: 'POST', headers: { 'Content-Type': 'application/json',
        ...(origin ? { 'X-CatRealm-Gateway-Origin': origin } : {}) },
      body: JSON.stringify({ token: assertion }),
    });
    return response.status;
  };
  assert.equal(await post(), 200);
  assert.equal(await post(null), 503);
  boundFingerprint = 'different-realm';
  assert.equal(await post(), 503);
});
