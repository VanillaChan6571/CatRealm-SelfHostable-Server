const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { authenticator } = require('otplib');
const localTotp = require('../src/lib/localTotp');
const { loadModule, makeDatabase } = require('./helpers');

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
