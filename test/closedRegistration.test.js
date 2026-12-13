const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const { loadModule, makeDatabase } = require('./helpers');

async function startAuthServer(t, { mode, envRegistrationOpen, centralUser } = {}) {
  const db = makeDatabase();
  t.after(() => db.close());
  db.exec(`
    CREATE UNIQUE INDEX users_username_unique ON users(username);
    ALTER TABLE users ADD COLUMN password TEXT;
    ALTER TABLE users ADD COLUMN onboarding_completed INTEGER DEFAULT 1;
    ALTER TABLE users ADD COLUMN central_id TEXT;
    ALTER TABLE users ADD COLUMN left_server INTEGER DEFAULT 0;
    ALTER TABLE users ADD COLUMN membership_started_at INTEGER;
    ALTER TABLE users ADD COLUMN local_auth_method TEXT DEFAULT 'password';
    ALTER TABLE users ADD COLUMN local_totp_secret TEXT;
    ALTER TABLE users ADD COLUMN local_totp_last_step INTEGER;
    CREATE TABLE local_auth_failures (username TEXT PRIMARY KEY, attempts INTEGER, window_started_at INTEGER);
    CREATE TABLE server_settings (key TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE invites (code TEXT PRIMARY KEY, max_uses INTEGER DEFAULT 0,
      current_uses INTEGER NOT NULL DEFAULT 0, expires_at INTEGER);
    CREATE TABLE central_invite_accept_outbox (accept_id TEXT PRIMARY KEY, code TEXT, user_id TEXT,
      created_at INTEGER DEFAULT (unixepoch()), attempts INTEGER DEFAULT 0, last_error TEXT, terminal_at INTEGER);
  `);
  const realmOrigin = 'https://realm.example.test';
  const centralReceipts = [];
  const outbox = loadModule('src/lib/centralInviteAcceptOutbox.js', {
    '../db': db,
    './centralRegistryClient': { requestCentralRegistry: async ({ code, body }) => {
      centralReceipts.push({ code, acceptId: body.acceptId });
      return { ok: true, status: 200 };
    } },
  });
  const router = loadModule('src/routes/auth.js', {
    '../db': db,
    axios: {
      get: async (url, config) => {
        assert.equal(url, 'https://auth.catrealm.app/api/verify');
        assert.equal(config.headers['X-CatRealm-Realm-Origin'], realmOrigin);
        return { data: { valid: true, audience: realmOrigin, user: centralUser } };
      },
      isAxiosError: () => false,
    },
    '../middleware/auth': {
      JWT_SECRET: 'synthetic-realm-secret', SERVER_MODE: mode || 'mixed',
      checkUsernameConflict: async () => false, authenticateToken: (_req, _res, next) => next(),
    },
    '../permissions': { computePermissionsForUser: () => 0, computePermissionKeysForUser: () => [] },
    '../logger': () => {},
    '../usernameBlocklist': { isBlockedUsername: () => false },
    '../settings': {
      getSetting: (key, fallback) => db.prepare('SELECT value FROM server_settings WHERE key = ?').get(key)?.value ?? fallback,
    },
    '../lib/auditLog': { AUDIT_ACTIONS: { MEMBER_JOIN: 'member_join' }, logAuditAction: () => {} },
    '../lib/centralInviteAcceptOutbox': outbox,
  }, { process: { env: {
    REGISTRATION_OPEN: envRegistrationOpen || 'true',
    PUBLIC_URL: realmOrigin,
    AUTH_SERVER_URL: 'https://auth.catrealm.app',
  } } });
  const inviteRouter = loadModule('src/routes/invites.js', {
    '../db': db,
    '../middleware/auth': { authenticateToken: (_req, _res, next) => next() },
    '../permissions': { hasPermission: () => false, PERMISSIONS: {} },
    '../settings': { getSetting: (key, fallback) => db.prepare('SELECT value FROM server_settings WHERE key = ?').get(key)?.value ?? fallback, setSetting() {} },
    '../lib/auditLog': { AUDIT_ACTIONS: {}, logAuditAction() {} },
  }, { process: { env: { PUBLIC_URL: realmOrigin } } });
  const app = express();
  app.use(express.json());
  app.use('/api/auth', router);
  app.use('/api/invites', inviteRouter);
  app.use((_error, _req, res, _next) => res.status(500).json({ error: 'Test route failure' }));
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const postPath = async (path, body) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    });
    const text = await response.text();
    let responseBody;
    try { responseBody = JSON.parse(text); } catch { responseBody = { raw: text }; }
    return { status: response.status, body: responseBody };
  };
  const post = (path, body) => postPath(`/api/auth/${path}`, body);
  return { db, post, postPath, realmOrigin, centralReceipts };
}

test('admin setting closes local registration even when environment default is open', async t => {
  const { db, post } = await startAuthServer(t, { mode: 'decentral_only' });
  db.prepare('INSERT INTO server_settings (key, value) VALUES (?, ?)').run('registration_open', 'false');
  const result = await post('register', { username: 'HiddenMember', password: 'a very long password' });
  assert.equal(result.status, 403);
  assert.equal(db.prepare('SELECT 1 FROM users WHERE username = ?').get('HiddenMember'), undefined);
});

test('closed registration requires an invite before creating a Central member', async t => {
  const { db, post, realmOrigin } = await startAuthServer(t, {
    mode: 'mixed', envRegistrationOpen: 'false',
    centralUser: { id: 'new-central-id', username: 'CentralCat', verified: true },
  });
  db.prepare('INSERT INTO server_settings (key, value) VALUES (?, ?)').run('registration_open', 'false');
  const assertion = jwt.sign({ type: 'realm_assertion', aud: realmOrigin, sub: 'new-central-id' }, 'synthetic-central-secret');
  const result = await post('central', { token: assertion });
  assert.equal(result.status, 403);
  assert.equal(db.prepare('SELECT 1 FROM users WHERE central_id = ?').get('new-central-id'), undefined);
});

test('a valid invite creates one Central member of a closed realm', async t => {
  const { db, post, postPath, realmOrigin, centralReceipts } = await startAuthServer(t, {
    mode: 'mixed', envRegistrationOpen: 'false',
    centralUser: { id: 'invited-central-id', username: 'InvitedCat', verified: true },
  });
  db.prepare('INSERT INTO server_settings (key, value) VALUES (?, ?)').run('registration_open', 'false');
  db.prepare('INSERT INTO invites (code, max_uses) VALUES (?, ?)').run('WELCOME1', 1);
  assert.equal((await postPath('/api/invites/WELCOME1/accept', {})).status, 200);
  assert.equal((await postPath('/api/invites/WELCOME1/accept', {})).status, 200);
  assert.equal(db.prepare('SELECT current_uses FROM invites WHERE code = ?').get('WELCOME1').current_uses, 0,
    'public invite resolution must not consume a use');
  const assertion = jwt.sign({ type: 'realm_assertion', aud: realmOrigin, sub: 'invited-central-id' }, 'synthetic-central-secret');
  const joined = await post('central', { token: assertion, inviteCode: 'WELCOME1' });
  assert.equal(joined.status, 200);
  assert.ok(db.prepare('SELECT 1 FROM users WHERE central_id = ?').get('invited-central-id'));
  assert.equal(db.prepare('SELECT current_uses FROM invites WHERE code = ?').get('WELCOME1').current_uses, 1);
  assert.equal(centralReceipts.length, 1);
  assert.equal(centralReceipts[0].code, 'WELCOME1');
  assert.match(centralReceipts[0].acceptId, /^[0-9a-f-]{36}$/);
  assert.equal((await postPath('/api/invites/WELCOME1/accept', {})).status, 410);
  assert.equal((await post('central', { token: assertion })).status, 200, 'existing member can sign in without another invite');
  assert.equal(centralReceipts.length, 1, 'ordinary sign-in does not consume another use');
});

test('rejoining membership consumes and reports one invite use after the transaction', async t => {
  const { db, post, realmOrigin, centralReceipts } = await startAuthServer(t, {
    mode: 'mixed', envRegistrationOpen: 'false',
    centralUser: { id: 'returning-central-id', username: 'ReturningCat', verified: true },
  });
  db.prepare('INSERT INTO users (id, username, central_id, account_type, is_member) VALUES (?, ?, ?, ?, ?)')
    .run('returning', 'ReturningCat', 'returning-central-id', 'central', 0);
  db.prepare('INSERT INTO invites (code, max_uses) VALUES (?, ?)').run('RETURN1', 1);
  const assertion = jwt.sign({ type: 'realm_assertion', aud: realmOrigin, sub: 'returning-central-id' }, 'synthetic-central-secret');
  assert.equal((await post('central', { token: assertion, inviteCode: 'RETURN1' })).status, 200);
  assert.equal(db.prepare('SELECT is_member FROM users WHERE id = ?').get('returning').is_member, 1);
  assert.equal(db.prepare('SELECT current_uses FROM invites WHERE code = ?').get('RETURN1').current_uses, 1);
  assert.equal(centralReceipts.length, 1);
  assert.equal((await post('central', { token: assertion })).status, 200);
  assert.equal(centralReceipts.length, 1);
});

test('a conflicting Central username does not consume the invite', async t => {
  const { db, post, realmOrigin } = await startAuthServer(t, {
    mode: 'mixed', envRegistrationOpen: 'false',
    centralUser: { id: 'second-central-id', username: 'CentralCat', verified: true },
  });
  db.prepare('INSERT INTO server_settings (key, value) VALUES (?, ?)').run('registration_open', 'false');
  db.prepare('INSERT INTO invites (code, max_uses) VALUES (?, ?)').run('WELCOME2', 1);
  db.prepare('INSERT INTO users (id, username, central_id) VALUES (?, ?, ?)').run('existing-central', 'CentralCat', 'first-central-id');
  const assertion = jwt.sign({ type: 'realm_assertion', aud: realmOrigin, sub: 'second-central-id' }, 'synthetic-central-secret');
  const result = await post('central', { token: assertion, inviteCode: 'WELCOME2' });
  assert.equal(result.status, 409);
  assert.equal(db.prepare('SELECT current_uses FROM invites WHERE code = ?').get('WELCOME2').current_uses, 0);
  assert.equal(db.prepare('SELECT 1 FROM users WHERE central_id = ?').get('second-central-id'), undefined);
});

test('an open realm accepts a new Central member without an invite', async t => {
  const { db, post, realmOrigin } = await startAuthServer(t, {
    mode: 'mixed', centralUser: { id: 'open-central-id', username: 'OpenCentralCat', verified: true },
  });
  const assertion = jwt.sign({ type: 'realm_assertion', aud: realmOrigin, sub: 'open-central-id' }, 'synthetic-central-secret');
  assert.equal((await post('central', { token: assertion })).status, 200);
  assert.ok(db.prepare('SELECT 1 FROM users WHERE central_id = ?').get('open-central-id'));
});

test('admin setting reopens local registration over a closed environment default', async t => {
  const { db, post } = await startAuthServer(t, { mode: 'decentral_only', envRegistrationOpen: 'false' });
  db.prepare('INSERT INTO server_settings (key, value) VALUES (?, ?)').run('registration_open', 'true');
  const result = await post('register', { username: 'WelcomeCat', password: 'a very long password' });
  assert.equal(result.status, 201);
  assert.ok(db.prepare('SELECT 1 FROM users WHERE username = ?').get('WelcomeCat'));
});
