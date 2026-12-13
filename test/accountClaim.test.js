const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { authenticator } = require('otplib');
const localTotp = require('../src/lib/localTotp');
const { loadModule, makeDatabase } = require('./helpers');

const REALM_ORIGIN = 'https://realm.example';
const REALM_SECRET = 'synthetic-realm-secret';

async function fixture(t, mode = 'mixed', { centralRow = true, centralUsername = 'Alice', onCentralVerify = null } = {}) {
  const previousKey = process.env.LOCAL_TOTP_ENCRYPTION_KEY;
  process.env.LOCAL_TOTP_ENCRYPTION_KEY = 'a'.repeat(64);
  t.after(() => {
    if (previousKey === undefined) delete process.env.LOCAL_TOTP_ENCRYPTION_KEY;
    else process.env.LOCAL_TOTP_ENCRYPTION_KEY = previousKey;
  });
  const db = makeDatabase();
  t.after(() => db.close());
  db.exec(`
    ALTER TABLE users ADD COLUMN central_id TEXT;
    ALTER TABLE users ADD COLUMN password TEXT NOT NULL DEFAULT '';
    ALTER TABLE users ADD COLUMN banner TEXT;
    ALTER TABLE users ADD COLUMN bio TEXT;
    ALTER TABLE users ADD COLUMN left_server INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE users ADD COLUMN onboarding_completed INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE users ADD COLUMN local_auth_method TEXT NOT NULL DEFAULT 'password';
    ALTER TABLE users ADD COLUMN local_totp_secret TEXT;
    ALTER TABLE users ADD COLUMN local_totp_last_step INTEGER;
    ALTER TABLE users ADD COLUMN local_auth_version INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE local_auth_failures (username TEXT PRIMARY KEY, attempts INTEGER, window_started_at INTEGER);
    CREATE TABLE local_totp_recovery_codes (user_id TEXT, code_hash TEXT, PRIMARY KEY(user_id, code_hash));
    CREATE TABLE account_claim_totp_enrollments (id TEXT PRIMARY KEY, user_id TEXT, secret TEXT, expires_at INTEGER);
    CREATE TABLE audit_log (moderator_id TEXT, target_id TEXT, action_type TEXT);
    CREATE TABLE channel_prefs (user_id TEXT REFERENCES users(id), channel_id TEXT,
      muted INTEGER NOT NULL DEFAULT 0, last_read_at INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (user_id, channel_id));
    CREATE TABLE forum_post_reads (user_id TEXT REFERENCES users(id), thread_id TEXT,
      last_read_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (user_id, thread_id));
    CREATE TABLE local_username_renames (central_id TEXT NOT NULL,
      local_user_id TEXT NOT NULL REFERENCES users(id),
      original_username TEXT NOT NULL COLLATE NOCASE,
      created_at INTEGER NOT NULL DEFAULT 1,
      PRIMARY KEY (central_id, local_user_id, original_username));
    CREATE TABLE safety_artifact_visibility (viewer_user_id TEXT NOT NULL,
      artifact_key TEXT NOT NULL, PRIMARY KEY (viewer_user_id, artifact_key));
    CREATE TABLE channel_items (id TEXT PRIMARY KEY, created_by TEXT REFERENCES users(id),
      closed_by TEXT);
    CREATE TABLE channel_item_events (id TEXT PRIMARY KEY, item_id TEXT REFERENCES channel_items(id),
      actor_id TEXT);
  `);
  if (centralRow) {
    db.prepare("UPDATE users SET account_type = 'central', central_id = 'central-alice' WHERE id = 'alice'").run();
  } else {
    db.prepare('UPDATE users SET password = ? WHERE id = ?')
      .run(bcrypt.hashSync('alice-local-password', 4), 'alice');
  }
  db.prepare('UPDATE users SET password = ? WHERE id = ?')
    .run(bcrypt.hashSync('bob-password-is-long', 4), 'bob');

  const verifyCalls = [];
  const axios = {
    get: async (url, config) => {
      const token = config.headers.Authorization.slice('Bearer '.length);
      const decoded = jwt.decode(token);
      verifyCalls.push(decoded);
      if (onCentralVerify) onCentralVerify(decoded, db);
      return { data: {
        valid: url === 'https://auth.catrealm.app/api/verify',
        audience: REALM_ORIGIN,
        purpose: decoded.purpose,
        user: { id: decoded.sub, username: centralUsername, verified: true },
      } };
    },
    isAxiosError: () => false,
  };
  const auth = loadModule('src/middleware/auth.js', {
    '../db': db, '../logger': () => {}, '../bots/core': { isBotToken: () => false },
  }, { process: { env: { JWT_SECRET: REALM_SECRET, SERVER_MODE: mode } } });
  const router = loadModule('src/routes/auth.js', {
    '../db': db, axios, '../middleware/auth': auth,
    '../permissions': { computePermissionsForUser: () => 0, computePermissionKeysForUser: () => [] },
    '../logger': () => {},
    '../usernameBlocklist': { isBlockedUsername: () => false },
    '../settings': { getSetting: (_key, fallback) => fallback },
    '../lib/auditLog': { AUDIT_ACTIONS: { ACCOUNT_CLAIM: 'ACCOUNT_CLAIM', ACCOUNT_CREDENTIAL_UPDATE: 'ACCOUNT_CREDENTIAL_UPDATE' }, logAuditAction: () => {} },
    '../lib/centralInviteAcceptOutbox': { queueInviteAcceptance: () => null, deliverInviteAcceptance: async () => true },
  }, { process: { env: {
    AUTH_SERVER_URL: 'https://auth.catrealm.app', PUBLIC_SERVER_URL: REALM_ORIGIN,
    SERVER_MODE: mode, LOCAL_TOTP_ENCRYPTION_KEY: 'a'.repeat(64),
  } } });
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json());
  app.use('/api/auth', router);
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const request = async (path, { method = 'GET', realmToken, body, secure = true } = {}) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/api/auth/${path}`, {
      method,
      headers: {
        ...(realmToken ? { Authorization: `Bearer ${realmToken}` } : {}),
        ...(body ? { 'Content-Type': 'application/json' } : {}),
        ...(secure ? { 'X-Forwarded-Proto': 'https' } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    return { status: response.status, body: await response.json(), headers: response.headers };
  };
  const assertion = (purpose, sub = 'central-alice') => jwt.sign({
    type: 'realm_assertion', aud: REALM_ORIGIN, sub, ...(purpose ? { purpose } : {}),
  }, 'synthetic-central-secret', { expiresIn: '60s' });
  const signIn = async () => {
    const response = await request('central', { method: 'POST', body: { token: assertion() } });
    assert.equal(response.status, 200);
    return response.body.token;
  };
  return { db, request, assertion, signIn, verifyCalls };
}

test('claim requires both Central step-up proof and local credentials, then preserves local history', async t => {
  const { db, request, assertion, signIn, verifyCalls } = await fixture(t, 'central_only');
  const priorCentralToken = await signIn();
  const status = await request('account-claim', { realmToken: priorCentralToken });
  assert.equal(status.status, 200);
  assert.equal(status.body.canClaimLocal, true);
  assert.equal(status.body.localMethod, null);

  const claimBody = { username: 'Bob', method: 'password', password: 'bob-password-is-long' };
  const ordinary = await request('account-claim/claim-local', {
    method: 'POST', realmToken: priorCentralToken,
    body: { ...claimBody, token: assertion() },
  });
  assert.equal(ordinary.status, 401);
  assert.equal(verifyCalls.length, 1, 'wrong-purpose assertion is rejected before Central verification');
  const wrongCentral = await request('account-claim/claim-local', {
    method: 'POST', realmToken: priorCentralToken,
    body: { ...claimBody, token: assertion('account_claim', 'central-someone-else') },
  });
  assert.equal(wrongCentral.status, 403);
  const wrongLocal = await request('account-claim/claim-local', {
    method: 'POST', realmToken: priorCentralToken,
    body: { ...claimBody, password: 'incorrect', token: assertion('account_claim') },
  });
  assert.equal(wrongLocal.status, 401);
  assert.equal(db.prepare('SELECT central_id FROM users WHERE id = ?').get('bob').central_id, null);

  const claimed = await request('account-claim/claim-local', {
    method: 'POST', realmToken: priorCentralToken,
    body: { ...claimBody, token: assertion('account_claim') },
  });
  assert.equal(claimed.status, 200);
  assert.equal(claimed.body.reloginRequired, true);
  assert.equal(claimed.body.localMethod, 'password');
  assert.equal(db.prepare('SELECT user_id FROM messages WHERE id = ?').get('public-message').user_id, 'bob');
  assert.equal(db.prepare('SELECT central_id FROM users WHERE id = ?').get('bob').central_id, 'central-alice');
  const oldRow = db.prepare('SELECT central_id, is_member FROM users WHERE id = ?').get('alice');
  assert.equal(oldRow.central_id, null);
  assert.equal(oldRow.is_member, 0);
  assert.equal((await request('me', { realmToken: priorCentralToken })).status, 403);

  const newCentralToken = await signIn();
  assert.equal(jwt.decode(newCentralToken).id, 'bob');
  const fallback = await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'password',
      accountChoice: 'central_fallback', password: 'bob-password-is-long' },
  });
  assert.equal(fallback.status, 200, 'an enrolled Central identity can use local fallback in central_only mode');
  assert.equal(jwt.decode(fallback.body.token).local_fallback, true);
  assert.equal((await request('me', { realmToken: fallback.body.token })).status, 200);
});

test('Central username wins a local collision without losing local login or history', async t => {
  const { db, request, assertion, signIn } = await fixture(t, 'mixed', { centralRow: false });
  db.prepare('INSERT INTO messages (id, channel_id, user_id, content) VALUES (?, ?, ?, ?)')
    .run('alice-history', 'public', 'alice', 'Local history');
  db.prepare('INSERT INTO local_auth_failures (username, attempts, window_started_at) VALUES (?, ?, ?)')
    .run('alice', 10, Math.floor(Date.now() / 1000));
  db.prepare('INSERT INTO local_auth_failures (username, attempts, window_started_at) VALUES (?, ?, ?)')
    .run('alice_local', 10, Math.floor(Date.now() / 1000));
  const realmToken = await signIn();
  assert.equal(jwt.decode(realmToken).id === 'alice', false);
  assert.equal(db.prepare('SELECT username FROM users WHERE id = ?').get('alice').username, 'Alice_local');
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM local_auth_failures').get().count, 0);
  assert.equal(db.prepare('SELECT user_id FROM messages WHERE id = ?').get('alice-history').user_id, 'alice');
  const status = await request('account-claim', { realmToken });
  assert.equal(status.body.realmUsername, 'Alice');
  assert.deepEqual(status.body.renamedLocalAliases, ['Alice_local']);
  const wrongOldName = await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'password', password: 'wrong-password' },
  });
  assert.equal(wrongOldName.status, 401);
  assert.equal(wrongOldName.body.aliases, undefined);
  const oldName = await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'password', password: 'alice-local-password' },
  });
  assert.equal(oldName.status, 409);
  assert.equal(oldName.body.code, 'LOCAL_USERNAME_RENAMED');
  assert.deepEqual(oldName.body.aliases, ['Alice_local']);
  const localLogin = await request('login', {
    method: 'POST', body: { username: 'Alice_local', method: 'password', password: 'alice-local-password' },
  });
  assert.equal(localLogin.status, 200);
  assert.equal(jwt.decode(localLogin.body.token).id, 'alice');

  const claimed = await request('account-claim/claim-local', {
    method: 'POST', realmToken,
    body: { token: assertion('account_claim'), username: 'Alice',
      method: 'password', password: 'alice-local-password' },
  });
  assert.equal(claimed.status, 200);
  assert.equal(claimed.body.username, 'Alice');
  assert.equal(db.prepare('SELECT username, central_id FROM users WHERE id = ?').get('alice').username, 'Alice');
  assert.equal(db.prepare('SELECT central_id FROM users WHERE id = ?').get('alice').central_id, 'central-alice');
  const retired = db.prepare("SELECT username, is_member FROM users WHERE id <> 'alice' AND account_type = 'central'").get();
  assert.match(retired.username, /^Alice_retired/);
  assert.equal(retired.is_member, 0);
  assert.equal(db.prepare('SELECT user_id FROM messages WHERE id = ?').get('alice-history').user_id, 'alice');
  assert.equal((await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'password', password: 'alice-local-password' },
  })).status, 401, 'default local choice must not enter a Central-linked row');
  assert.equal((await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'password',
      accountChoice: 'central_fallback', password: 'alice-local-password' },
  })).status, 200);
});

test('Central precedence picks the next case-insensitively available local alias', async t => {
  const { db, signIn } = await fixture(t, 'mixed', { centralRow: false });
  db.prepare("INSERT INTO users (id, username, password) VALUES ('other-local', 'ALICE_LOCAL', '')").run();
  await signIn();
  assert.equal(db.prepare('SELECT username FROM users WHERE id = ?').get('alice').username, 'Alice_local2');
  assert.equal(db.prepare('SELECT username FROM users WHERE id = ?').get('other-local').username, 'ALICE_LOCAL');
});

test('a shared password cannot select the wrong account after a username collision', async t => {
  const { request, assertion, signIn } = await fixture(t, 'mixed', { centralRow: false });
  const realmToken = await signIn();
  const centralId = jwt.decode(realmToken).id;
  const enrolled = await request('account-claim/password', {
    method: 'POST', realmToken,
    body: { token: assertion('account_claim'), password: 'alice-local-password' },
  });
  assert.equal(enrolled.status, 200);
  const localChoice = await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'password', password: 'alice-local-password' },
  });
  assert.equal(localChoice.status, 409);
  assert.equal(localChoice.body.code, 'LOCAL_USERNAME_RENAMED');
  assert.deepEqual(localChoice.body.aliases, ['Alice_local']);
  const fallbackChoice = await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'password',
      accountChoice: 'central_fallback', password: 'alice-local-password' },
  });
  assert.equal(fallbackChoice.status, 200);
  assert.equal(jwt.decode(fallbackChoice.body.token).id, centralId);
  const renamedLocal = await request('login', {
    method: 'POST', body: { username: 'Alice_local', method: 'password', password: 'alice-local-password' },
  });
  assert.equal(renamedLocal.status, 200);
  assert.equal(jwt.decode(renamedLocal.body.token).id, 'alice');
});

test('a displaced TOTP account receives an alias hint only after a valid code', async t => {
  const { db, request, signIn } = await fixture(t, 'mixed', { centralRow: false });
  const secret = localTotp.generateSecret();
  db.prepare(`UPDATE users SET password = '', local_auth_method = 'totp',
    local_totp_secret = ? WHERE id = 'alice'`).run(localTotp.encryptSecret(secret));
  await signIn();
  const invalid = await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'totp', code: 'bad-code' },
  });
  assert.equal(invalid.status, 401);
  assert.equal(invalid.body.aliases, undefined);
  const code = authenticator.generate(secret);
  const hinted = await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'totp', code },
  });
  assert.equal(hinted.status, 409);
  assert.deepEqual(hinted.body.aliases, ['Alice_local']);
  const login = await request('login', {
    method: 'POST', body: { username: 'Alice_local', method: 'totp', code },
  });
  assert.equal(login.status, 200, 'alias hint does not consume the TOTP step');
});

test('an existing name_central row takes the canonical Central username on sign-in', async t => {
  const { db, signIn } = await fixture(t, 'mixed', { centralRow: false });
  db.prepare(`INSERT INTO users (id, username, account_type, central_id, password)
    VALUES ('old-central', 'Alice_central', 'central', 'central-alice', '')`).run();
  db.prepare("INSERT INTO user_roles (user_id, role_id) VALUES ('old-central', 'member')").run();
  const realmToken = await signIn();
  assert.equal(jwt.decode(realmToken).id, 'old-central');
  assert.equal(db.prepare('SELECT username FROM users WHERE id = ?').get('old-central').username, 'Alice');
  assert.equal(db.prepare('SELECT username FROM users WHERE id = ?').get('alice').username, 'Alice_local');
});

test('case variants and maximum-length names keep valid aliases', async t => {
  const longName = 'C'.repeat(32);
  const first = await fixture(t, 'mixed', { centralRow: false, centralUsername: longName });
  first.db.prepare('UPDATE users SET username = ? WHERE id = ?').run(longName.toLowerCase(), 'alice');
  await first.signIn();
  const alias = first.db.prepare('SELECT username FROM users WHERE id = ?').get('alice').username;
  assert.match(alias, /^[A-Za-z0-9_]{4,32}$/);
  assert.equal(alias.length, 32);
  assert.equal(first.db.prepare('SELECT username FROM users WHERE central_id = ?').get('central-alice').username, longName);
});

test('legacy short Central names still take precedence over local accounts', async t => {
  const short = await fixture(t, 'mixed', { centralRow: false, centralUsername: 'Nya' });
  short.db.prepare("UPDATE users SET username = 'Nya' WHERE id = 'alice'").run();
  await short.signIn();
  assert.equal(short.db.prepare('SELECT username FROM users WHERE central_id = ?').get('central-alice').username, 'Nya');
  assert.match(short.db.prepare('SELECT username FROM users WHERE id = ?').get('alice').username, /^[A-Za-z0-9_]{4,32}$/);
});

test('local registration rejects case variants of an existing Central Realm username', async t => {
  const { db, request } = await fixture(t, 'mixed');
  const password = await request('register', {
    method: 'POST', body: { username: 'alice', password: 'a-long-local-password' },
  });
  assert.equal(password.status, 409);
  const totp = await request('register/totp/start', {
    method: 'POST', body: { username: 'aLiCe' },
  });
  assert.equal(totp.status, 409);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM users WHERE username = ? COLLATE NOCASE')
    .get('alice').count, 1);
});

test('a populated Central Realm row cannot be silently merged into a local account', async t => {
  const { db, request, assertion, signIn } = await fixture(t);
  db.prepare('INSERT INTO messages (id, channel_id, user_id, content) VALUES (?, ?, ?, ?)')
    .run('central-message', 'public', 'alice', 'Central history');
  const realmToken = await signIn();
  const status = await request('account-claim', { realmToken });
  assert.equal(status.body.canClaimLocal, false);
  assert.match(status.body.claimDisabledReason, /history|data/);
  const claim = await request('account-claim/claim-local', {
    method: 'POST', realmToken,
    body: { token: assertion('account_claim'), username: 'Bob', method: 'password', password: 'bob-password-is-long' },
  });
  assert.equal(claim.status, 409);
  assert.equal(claim.body.code, 'ACCOUNT_CLAIM_CONFLICT');
  assert.equal(db.prepare('SELECT central_id FROM users WHERE id = ?').get('alice').central_id, 'central-alice');
  assert.equal(db.prepare('SELECT central_id FROM users WHERE id = ?').get('bob').central_id, null);
});

test('a Central row with unkeyed security state cannot be retired by account claim', async t => {
  const cases = [
    {
      name: 'channel user permission overwrite',
      insert: db => db.prepare(`INSERT INTO channel_permission_overwrites
        (channel_id, target_type, target_id, allow) VALUES ('public', 'user', 'alice', 1)`).run(),
    },
    {
      name: 'category user permission overwrite',
      insert: db => db.prepare(`INSERT INTO category_permission_overwrites
        (category_id, target_type, target_id, deny) VALUES ('category', 'user', 'alice', 1)`).run(),
    },
    {
      name: 'per-viewer safety state',
      insert: db => db.prepare(`INSERT INTO safety_artifact_visibility
        (viewer_user_id, artifact_key) VALUES ('alice', 'reported-image')`).run(),
    },
    {
      name: 'board item closed by Central user',
      insert: db => db.prepare(`INSERT INTO channel_items (id, created_by, closed_by)
        VALUES ('card', 'bob', 'alice')`).run(),
      reason: /history/,
    },
    {
      name: 'board event by Central user',
      insert: db => {
        db.prepare("INSERT INTO channel_items (id, created_by) VALUES ('card', 'bob')").run();
        db.prepare("INSERT INTO channel_item_events (id, item_id, actor_id) VALUES ('event', 'card', 'alice')").run();
      },
      reason: /history/,
    },
  ];
  for (const item of cases) {
    await t.test(item.name, async child => {
      const { db, request, assertion, signIn } = await fixture(child);
      const realmToken = await signIn();
      item.insert(db);
      const status = await request('account-claim', { realmToken });
      assert.equal(status.status, 200);
      assert.equal(status.body.canClaimLocal, false);
      assert.match(status.body.claimDisabledReason, item.reason || /security state/);
      const claim = await request('account-claim/claim-local', {
        method: 'POST', realmToken,
        body: { token: assertion('account_claim'), username: 'Bob',
          method: 'password', password: 'bob-password-is-long' },
      });
      assert.equal(claim.status, 409);
      assert.equal(db.prepare('SELECT central_id FROM users WHERE id = ?').get('alice').central_id, 'central-alice');
      assert.equal(db.prepare('SELECT central_id FROM users WHERE id = ?').get('bob').central_id, null);
    });
  }
});

test('a ban issued while Central verifies the claim cannot be evaded by merging into a local row', async t => {
  let banned = false;
  const { db, request, assertion, signIn } = await fixture(t, 'mixed', {
    onCentralVerify: (assertionPayload, database) => {
      if (assertionPayload.purpose === 'account_claim' && !banned) {
        database.prepare("INSERT INTO bans (user_id) VALUES ('alice')").run();
        banned = true;
      }
    },
  });
  const realmToken = await signIn();
  const claim = await request('account-claim/claim-local', {
    method: 'POST', realmToken,
    body: { token: assertion('account_claim'), username: 'Bob',
      method: 'password', password: 'bob-password-is-long' },
  });
  assert.equal(banned, true);
  assert.equal(claim.status, 409);
  assert.equal(db.prepare('SELECT central_id FROM users WHERE id = ?').get('alice').central_id, 'central-alice');
  assert.equal(db.prepare('SELECT central_id FROM users WHERE id = ?').get('bob').central_id, null);
});

test('pending or expired TOTP enrollment does not block claiming a local account', async t => {
  const { db, request, assertion, signIn } = await fixture(t);
  const realmToken = await signIn();
  db.prepare(`INSERT INTO account_claim_totp_enrollments (id, user_id, secret, expires_at)
    VALUES (?, ?, ?, ?)`).run('expired', 'alice', 'encrypted-secret', 1);
  const start = await request('account-claim/totp/start', {
    method: 'POST', realmToken, body: { token: assertion('account_claim') },
  });
  assert.equal(start.status, 200);
  db.prepare(`INSERT INTO account_claim_totp_enrollments (id, user_id, secret, expires_at)
    VALUES (?, ?, ?, ?)`).run('expired-again', 'alice', 'encrypted-secret', 1);
  assert.equal((await request('account-claim', { realmToken })).body.canClaimLocal, true);
  const claim = await request('account-claim/claim-local', {
    method: 'POST', realmToken,
    body: { token: assertion('account_claim'), username: 'Bob',
      method: 'password', password: 'bob-password-is-long' },
  });
  assert.equal(claim.status, 200);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM account_claim_totp_enrollments WHERE user_id = ?')
    .get('alice').count, 0);
});

test('claim transfers benign read and mute preferences to the preserved local account', async t => {
  const { db, request, assertion, signIn } = await fixture(t);
  db.prepare('INSERT INTO channel_prefs (user_id, channel_id, muted, last_read_at) VALUES (?, ?, ?, ?)')
    .run('alice', 'public', 1, 40);
  db.prepare('INSERT INTO channel_prefs (user_id, channel_id, muted, last_read_at) VALUES (?, ?, ?, ?)')
    .run('bob', 'public', 0, 20);
  db.prepare('INSERT INTO channel_prefs (user_id, channel_id, muted, last_read_at) VALUES (?, ?, ?, ?)')
    .run('alice', 'private', 0, 15);
  db.prepare('INSERT INTO forum_post_reads (user_id, thread_id, last_read_at) VALUES (?, ?, ?)')
    .run('alice', 'public-thread', 55);
  db.prepare('INSERT INTO forum_post_reads (user_id, thread_id, last_read_at) VALUES (?, ?, ?)')
    .run('bob', 'public-thread', 30);
  const realmToken = await signIn();
  assert.equal((await request('account-claim', { realmToken })).body.canClaimLocal, true);
  const claimed = await request('account-claim/claim-local', {
    method: 'POST', realmToken,
    body: { token: assertion('account_claim'), username: 'Bob', method: 'password', password: 'bob-password-is-long' },
  });
  assert.equal(claimed.status, 200);
  const mergedPublic = db.prepare(`SELECT muted, last_read_at FROM channel_prefs
    WHERE user_id = 'bob' AND channel_id = 'public'`).get();
  assert.equal(mergedPublic.muted, 1);
  assert.equal(mergedPublic.last_read_at, 40);
  assert.equal(db.prepare(`SELECT last_read_at FROM channel_prefs
    WHERE user_id = 'bob' AND channel_id = 'private'`).get().last_read_at, 15);
  assert.equal(db.prepare(`SELECT last_read_at FROM forum_post_reads
    WHERE user_id = 'bob' AND thread_id = 'public-thread'`).get().last_read_at, 55);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM channel_prefs WHERE user_id = ?').get('alice').count, 0);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM forum_post_reads WHERE user_id = ?').get('alice').count, 0);
});

test('claiming a TOTP-only local account consumes the proof step', async t => {
  const { db, request, assertion, signIn } = await fixture(t);
  const secret = localTotp.generateSecret();
  db.prepare(`UPDATE users SET password = '', local_auth_method = 'totp',
    local_totp_secret = ? WHERE id = 'bob'`).run(localTotp.encryptSecret(secret));
  const realmToken = await signIn();
  const code = authenticator.generate(secret);
  const wrongMethod = await request('account-claim/claim-local', {
    method: 'POST', realmToken,
    body: { token: assertion('account_claim'), username: 'Bob', method: 'password', password: 'bob-password-is-long' },
  });
  assert.equal(wrongMethod.status, 401);
  const claimed = await request('account-claim/claim-local', {
    method: 'POST', realmToken,
    body: { token: assertion('account_claim'), username: 'Bob', method: 'totp', code },
  });
  assert.equal(claimed.status, 200);
  assert.equal(claimed.body.localMethod, 'totp');
  assert.equal(db.prepare('SELECT central_id FROM users WHERE id = ?').get('bob').central_id, 'central-alice');
  assert.equal((await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'totp', accountChoice: 'central_fallback', code },
  })).status, 401, 'claim proof cannot be replayed as a sign-in');
});

test('Central-linked accounts can enroll a local TOTP or password only after scoped step-up', async t => {
  const { db, request, assertion, signIn } = await fixture(t, 'central_only');
  const realmToken = await signIn();
  const normal = await request('account-claim/password', {
    method: 'POST', realmToken, body: { token: assertion(), password: 'new-password-long-enough' },
  });
  assert.equal(normal.status, 401);
  const tooShort = await request('account-claim/password', {
    method: 'POST', realmToken, body: { token: assertion('account_claim'), password: 'short' },
  });
  assert.equal(tooShort.status, 400);
  const insecure = await request('account-claim/totp/start', {
    method: 'POST', realmToken, body: { token: assertion('account_claim') }, secure: false,
  });
  assert.equal(insecure.status, 403);
  const start = await request('account-claim/totp/start', {
    method: 'POST', realmToken, body: { token: assertion('account_claim') },
  });
  assert.equal(start.status, 200);
  assert.equal(start.headers.get('cache-control'), 'no-store');
  assert.match(start.body.qrCode, /^data:image\/png;base64,/);
  const code = authenticator.generate(start.body.manualCode);
  const confirm = await request('account-claim/totp/confirm', {
    method: 'POST', realmToken,
    body: { token: assertion('account_claim'), enrollmentId: start.body.enrollmentId, code },
  });
  assert.equal(confirm.status, 200);
  assert.equal(confirm.headers.get('cache-control'), 'no-store');
  assert.equal(confirm.body.recoveryCodes.length, 8);
  assert.equal(db.prepare('SELECT local_auth_method FROM users WHERE id = ?').get('alice').local_auth_method, 'totp');
  assert.equal((await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'totp', accountChoice: 'central_fallback', code },
  })).status, 401, 'the enrollment TOTP step cannot be replayed for sign-in');
  const recoveryCode = confirm.body.recoveryCodes[0];
  assert.equal((await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'totp', accountChoice: 'central_fallback', code: recoveryCode },
  })).status, 200);
  assert.equal((await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'totp', accountChoice: 'central_fallback', code: recoveryCode },
  })).status, 401);

  const password = await request('account-claim/password', {
    method: 'POST', realmToken,
    body: { token: assertion('account_claim'), password: 'new-password-long-enough' },
  });
  assert.equal(password.status, 200);
  assert.equal((await request('account-claim', { realmToken })).body.localMethod, 'password');
  assert.equal(db.prepare('SELECT local_totp_secret FROM users WHERE id = ?').get('alice').local_totp_secret, null);
  assert.equal((await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'totp',
      accountChoice: 'central_fallback', code: confirm.body.recoveryCodes[1] },
  })).status, 401);
  assert.equal((await request('login', {
    method: 'POST', body: { username: 'Alice', method: 'password',
      accountChoice: 'central_fallback', password: 'new-password-long-enough' },
  })).status, 200);
});

test('socket handshake rejects stale or unmarked fallback tokens', async t => {
  const db = makeDatabase();
  t.after(() => db.close());
  db.exec(`
    ALTER TABLE users ADD COLUMN central_id TEXT;
    ALTER TABLE users ADD COLUMN password TEXT NOT NULL DEFAULT '';
    ALTER TABLE users ADD COLUMN local_auth_method TEXT NOT NULL DEFAULT 'password';
    ALTER TABLE users ADD COLUMN local_totp_secret TEXT;
    ALTER TABLE users ADD COLUMN local_auth_version INTEGER NOT NULL DEFAULT 0;
    UPDATE users SET account_type = 'central', central_id = 'central-alice',
      password = 'enrolled-hash', local_auth_version = 2 WHERE id = 'alice';
  `);
  const socketHandler = loadModule('src/socket/handler.js', {
    '../db': db,
    '../middleware/auth': { JWT_SECRET: REALM_SECRET, SERVER_MODE: 'central_only' },
    '../bots/core': { isBotToken: () => false },
    '../logger': () => {}, '../webhooks': { queueMessageCreatedEvent() {} },
    '../lib/auditLog': { AUDIT_ACTIONS: {}, logAuditAction() {} },
    '../lib/pushRelay': {}, '../routes/media': {}, '../lib/mediaConfig': {},
  }, { setInterval: () => 0 });
  let authenticate;
  socketHandler({
    use: callback => { authenticate = callback; }, on() {},
    sockets: { sockets: new Map() }, emit() {},
  });
  const check = payload => new Promise(resolve => {
    const socket = { handshake: { auth: { token: jwt.sign(payload, REALM_SECRET, { expiresIn: '7d' }) } } };
    authenticate(socket, error => resolve({ error, socket }));
  });
  assert.match((await check({ id: 'alice', local_fallback: true, local_auth_version: 1 })).error.message, /expired/);
  assert.match((await check({ id: 'alice', local_auth_version: 2 })).error.message, /expired/);
  assert.match((await check({ id: 'bob', local_auth_version: 0 })).error.message, /expired/);
  const accepted = await check({ id: 'alice', local_fallback: true, local_auth_version: 2 });
  assert.equal(accepted.error, undefined);
  assert.equal(accepted.socket.authUser.id, 'alice');
});
