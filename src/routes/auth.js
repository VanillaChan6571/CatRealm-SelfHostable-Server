const router = require('express').Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const axios = require('axios');
const { randomUUID, randomBytes } = require('crypto');
const db = require('../db');
const { JWT_SECRET, SERVER_MODE, checkUsernameConflict, authenticateToken } = require('../middleware/auth');
const { computePermissionsForUser, computePermissionKeysForUser } = require('../permissions');
const pteroLog = require('../logger');
const { isBlockedUsername } = require('../usernameBlocklist');
const { getSetting } = require('../settings');
const { AUDIT_ACTIONS, logAuditAction } = require('../lib/auditLog');
const { DEFAULT_AVATAR_URL } = require('../lib/defaultAvatar');
const QRCode = require('qrcode');
const localTotp = require('../lib/localTotp');
const { newCentralAuthUntil, signCentralRealmToken } = require('../lib/centralRealmSession');
const { queueInviteAcceptance, deliverInviteAcceptance } = require('../lib/centralInviteAcceptOutbox');

function validLocalUsername(username) {
  return typeof username === 'string' && /^[a-zA-Z0-9_]{4,32}$/.test(username);
}

function validCentralUsername(username) {
  return typeof username === 'string' && /^[a-zA-Z0-9_]{1,32}$/.test(username);
}

function localTotpTransportSecure(req, res) {
  if (req.secure && !req.get('X-CatRealm-Gateway-Origin')) return true;
  res.status(403).json({ error: 'Realm authenticator sign-in requires an HTTPS realm connection' });
  return false;
}

function registrationOpen() {
  return getSetting('registration_open', process.env.REGISTRATION_OPEN !== 'false' ? 'true' : 'false') === 'true';
}

function localRegistrationOpen(res) {
  if (SERVER_MODE === 'central_only') {
    res.status(403).json({ error: 'This server uses CatRealm central accounts only. Register at catrealm.app' });
    return false;
  }
  if (!registrationOpen()) {
    res.status(403).json({ error: 'Registration is closed on this server' });
    return false;
  }
  return true;
}

async function localUsernameAvailable(username) {
  if (SERVER_MODE === 'decentral_only' && isBlockedUsername(username)) return false;
  if (SERVER_MODE === 'mixed' && await checkUsernameConflict(username)) return false;
  return !db.prepare('SELECT 1 FROM users WHERE username = ? COLLATE NOCASE').get(username);
}

function addLocalUser(username, password, method, encryptedTotpSecret = null, totpStep = null) {
  const id = randomUUID();
  const welcomeEnabled = getSetting('welcome_board_enabled', '0') === '1';
  db.prepare(`
    INSERT INTO users (id, username, password, avatar, local_auth_method, local_totp_secret, local_totp_last_step, onboarding_completed)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(id, username, password, DEFAULT_AVATAR_URL || null, method, encryptedTotpSecret, totpStep, welcomeEnabled ? 0 : 1);
  const defaultRole = db.prepare('SELECT id FROM roles WHERE is_default = 1').get();
  if (defaultRole) db.prepare('INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)').run(id, defaultRole.id);
  return { id, welcomeEnabled };
}

function localRegistrationResponse(id, username, welcomeEnabled) {
  announceMemberJoin();
  logAuditAction(AUDIT_ACTIONS.MEMBER_JOIN, id, {
    targetType: 'user', targetId: id, details: { username, account_type: 'local' },
  });
  const permissions = computePermissionsForUser(id, 'member', 0, db);
  const token = jwt.sign({ id, username, role: 'member', is_owner: 0, permissions,
    local_auth_version: 0 }, JWT_SECRET, { expiresIn: '7d' });
  return { token, user: {
    id, username, role: 'member', isOwner: false, permissions,
    permissionKeys: computePermissionKeysForUser(id, 'member', 0, db),
    accountType: 'local', status: 'online', onboardingCompleted: !welcomeEnabled,
  } };
}

function localAuthLocked(username) {
  const row = db.prepare('SELECT attempts, window_started_at FROM local_auth_failures WHERE username = ?').get(username.toLowerCase());
  return !!row && row.attempts >= 10 && row.window_started_at > Math.floor(Date.now() / 1000) - 900;
}

function recordLocalAuthFailure(username) {
  const now = Math.floor(Date.now() / 1000);
  db.prepare(`
    INSERT INTO local_auth_failures (username, attempts, window_started_at) VALUES (?, 1, ?)
    ON CONFLICT(username) DO UPDATE SET
      attempts = CASE WHEN window_started_at <= ? THEN 1 ELSE attempts + 1 END,
      window_started_at = CASE WHEN window_started_at <= ? THEN excluded.window_started_at ELSE window_started_at END
  `).run(username.toLowerCase(), now, now - 900, now - 900);
}

function enrolledLocalMethod(user) {
  if (user?.local_auth_method === 'totp' && user.local_totp_secret) return 'totp';
  if (user?.local_auth_method === 'password' && user.password) return 'password';
  return null;
}

function validNewPassword(password) {
  return typeof password === 'string'
    && Array.from(password).length >= 15
    && Buffer.byteLength(password, 'utf8') <= 72;
}

function quoteIdentifier(value) {
  return `"${value.replaceAll('"', '""')}"`;
}

function accountClaimStateChanged() {
  const error = new Error('Account claim state changed');
  error.code = 'ACCOUNT_CLAIM_CONFLICT';
  return error;
}

// A Central sign-in creates a Realm row before the user can open settings. We
// can retire that row only if it has no Realm history, privileges, or local
// credentials. The original row stays in the database for audit references.
function centralRowClaimConflict(user) {
  if (!user || user.account_type !== 'central' || !user.central_id
    || user.role !== 'member' || user.is_owner || user.is_bot
    || Number(user.is_member ?? 1) !== 1 || user.left_server
    || enrolledLocalMethod(user) || user.bio || user.custom_status_text
    || user.activity_type || user.activity_text
    || user.avatar?.startsWith('/uploads/') || user.banner?.startsWith('/uploads/')) {
    return 'This Central Realm account already has activity or privileges and cannot be merged automatically.';
  }
  if (db.prepare('SELECT 1 FROM users WHERE central_id = ? AND id <> ? LIMIT 1').get(user.central_id, user.id)) {
    return 'This Central identity has multiple Realm records and cannot be merged automatically.';
  }

  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").all();
  const tableNames = new Set(tables.map(({ name }) => name));
  if (tableNames.has('user_roles') && db.prepare(`
    SELECT 1 FROM user_roles ur LEFT JOIN roles r ON r.id = ur.role_id
    WHERE ur.user_id = ? AND COALESCE(r.is_default, 0) <> 1 LIMIT 1
  `).get(user.id)) {
    return 'This Central Realm account has custom roles and cannot be merged automatically.';
  }
  if (tableNames.has('audit_log') && db.prepare(`
    SELECT 1 FROM audit_log
    WHERE (moderator_id = ? OR target_id = ?) AND action_type <> 'MEMBER_JOIN' LIMIT 1
  `).get(user.id, user.id)) {
    return 'This Central Realm account has audit history and cannot be merged automatically.';
  }

  // These tables identify Realm users without declaring a users foreign key.
  // Silently retiring a user-specific permission overwrite or ban would change
  // security state; board activity would lose its actor.
  const unkeyedUserReferences = [
    ['channel_permission_overwrites', "target_type = 'user' AND target_id", 'security state'],
    ['category_permission_overwrites', "target_type = 'user' AND target_id", 'security state'],
    ['safety_artifact_visibility', 'viewer_user_id', 'security state'],
    ['bans', 'user_id', 'security state'],
    ['channel_items', 'closed_by', 'history'],
    ['channel_item_events', 'actor_id', 'history'],
  ];
  for (const [name, predicate, detail] of unkeyedUserReferences) {
    if (tableNames.has(name) && db.prepare(`
      SELECT 1 FROM ${quoteIdentifier(name)} WHERE ${predicate} = ? LIMIT 1
    `).get(user.id)) {
      return `This Central Realm account has Realm ${detail} and cannot be merged automatically.`;
    }
  }

  for (const { name } of tables) {
    if (name === 'users' || name === 'user_roles' || name === 'audit_log'
      || name === 'channel_prefs' || name === 'forum_post_reads'
      || name === 'account_claim_totp_enrollments') continue;
    const foreignKeys = db.prepare(`PRAGMA foreign_key_list(${quoteIdentifier(name)})`).all();
    for (const foreignKey of foreignKeys) {
      if (foreignKey.table !== 'users') continue;
      if (db.prepare(`SELECT 1 FROM ${quoteIdentifier(name)} WHERE ${quoteIdentifier(foreignKey.from)} = ? LIMIT 1`).get(user.id)) {
        return 'This Central Realm account has Realm data and cannot be merged automatically.';
      }
    }
  }
  // Older schemas and test databases may not declare all user references as
  // foreign keys. These two are the most important history-bearing tables.
  for (const [name, column] of [['messages', 'user_id'], ['threads', 'created_by']]) {
    if (tableNames.has(name) && db.prepare(`SELECT 1 FROM ${quoteIdentifier(name)} WHERE ${quoteIdentifier(column)} = ? LIMIT 1`).get(user.id)) {
      return 'This Central Realm account has Realm history and cannot be merged automatically.';
    }
  }
  return null;
}

function transferReadPreferences(fromUserId, toUserId) {
  const channelPrefs = db.prepare(`SELECT channel_id, muted, last_read_at
    FROM channel_prefs WHERE user_id = ?`).all(fromUserId);
  const upsertChannel = db.prepare(`
    INSERT INTO channel_prefs (user_id, channel_id, muted, last_read_at)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(user_id, channel_id) DO UPDATE SET
      muted = MAX(channel_prefs.muted, excluded.muted),
      last_read_at = MAX(channel_prefs.last_read_at, excluded.last_read_at)
  `);
  for (const pref of channelPrefs) {
    upsertChannel.run(toUserId, pref.channel_id, pref.muted, pref.last_read_at);
  }
  db.prepare('DELETE FROM channel_prefs WHERE user_id = ?').run(fromUserId);

  const forumReads = db.prepare(`SELECT thread_id, last_read_at
    FROM forum_post_reads WHERE user_id = ?`).all(fromUserId);
  const upsertForum = db.prepare(`
    INSERT INTO forum_post_reads (user_id, thread_id, last_read_at)
    VALUES (?, ?, ?)
    ON CONFLICT(user_id, thread_id) DO UPDATE SET
      last_read_at = MAX(forum_post_reads.last_read_at, excluded.last_read_at)
  `);
  for (const read of forumReads) upsertForum.run(toUserId, read.thread_id, read.last_read_at);
  db.prepare('DELETE FROM forum_post_reads WHERE user_id = ?').run(fromUserId);
}

function availableUsernameAlias(base, kind) {
  for (let number = 1; number <= 10000; number++) {
    const suffix = `_${kind}${number === 1 ? '' : number}`;
    const candidate = `${base.slice(0, 32 - suffix.length)}${suffix}`;
    if (!db.prepare('SELECT 1 FROM users WHERE username = ? COLLATE NOCASE').get(candidate)) {
      return candidate;
    }
  }
  throw new Error('No available Realm username alias');
}

// Must run inside the caller's transaction. A matching local username belongs
// to its existing user ID; only the displayed/login name changes.
function reserveCentralUsername(centralId, username, centralRowId = null) {
  if (!validCentralUsername(username)) throw accountClaimStateChanged();
  const collisions = db.prepare(`SELECT id, username, account_type, central_id FROM users
    WHERE username = ? COLLATE NOCASE AND id <> ? ORDER BY id`).all(username, centralRowId || '');
  const renamed = [];
  for (const row of collisions) {
    if (row.account_type === 'central' || row.central_id) throw accountClaimStateChanged();
    const alias = availableUsernameAlias(row.username, 'local');
    const changed = db.prepare('UPDATE users SET username = ? WHERE id = ? AND username = ?')
      .run(alias, row.id, row.username);
    if (changed.changes !== 1) throw accountClaimStateChanged();
    db.prepare(`INSERT OR IGNORE INTO local_username_renames
      (central_id, local_user_id, original_username) VALUES (?, ?, ?)`)
      .run(centralId, row.id, row.username);
    db.prepare('DELETE FROM local_auth_failures WHERE username IN (?, ?)')
      .run(row.username.toLowerCase(), alias.toLowerCase());
    renamed.push({ id: row.id, originalUsername: row.username, alias });
  }
  return renamed;
}

function announceLocalUsernameRenames(renamed, centralId) {
  for (const item of renamed) {
    logAuditAction(AUDIT_ACTIONS.MEMBER_USERNAME_RENAMED, null, {
      targetType: 'user', targetId: item.id,
      details: { before: item.originalUsername, after: item.alias, centralId },
    });
    disconnectMemberSessions(item.id);
  }
  if (renamed.length) announceMemberJoin();
}

function renamedLocalAliases(originalUsername, centralId = null) {
  if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'local_username_renames'").get()) {
    return [];
  }
  const rows = db.prepare(`
    SELECT u.id, u.username AS alias FROM local_username_renames r
    JOIN users u ON u.id = r.local_user_id
    WHERE r.original_username = ? COLLATE NOCASE
      AND (? IS NULL OR r.central_id = ?)
      AND u.account_type <> 'central'
    ORDER BY r.created_at, u.id
  `).all(originalUsername, centralId, centralId);
  return rows;
}

function provenRenamedLocalAliases(username, method, password, code) {
  const matched = [];
  for (const { id, alias } of renamedLocalAliases(username)) {
    if (localAuthLocked(alias)) continue;
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
    if (!user || user.account_type === 'central' || enrolledLocalMethod(user) !== method) continue;
    if (method === 'password' && typeof password === 'string' && password
      && bcrypt.compareSync(password, user.password)) {
      matched.push(alias);
    } else if (method === 'totp' && typeof code === 'string') {
      if (/^[0-9]{6}$/.test(code)) {
        try {
          const step = localTotp.matchingStep(code, localTotp.decryptSecret(user.local_totp_secret));
          if (step !== null && (user.local_totp_last_step == null || step > user.local_totp_last_step)) {
            matched.push(alias);
          }
        } catch { /* The alias is not disclosed when the local secret is unavailable. */ }
      } else if (/^[a-f0-9]{32}$/i.test(code)
        && db.prepare('SELECT 1 FROM local_totp_recovery_codes WHERE user_id = ? AND code_hash = ?')
          .get(user.id, localTotp.recoveryCodeHash(code))) {
        matched.push(alias);
      }
    }
  }
  return matched;
}

function consumeInviteForJoin(inviteCode) {
  const code = String(inviteCode || '').trim();
  if (!/^[A-Za-z0-9_-]{4,128}$/.test(code)) {
    return { ok: false, status: 403, error: 'A valid invite is required to join this server' };
  }

  const invite = db.prepare('SELECT * FROM invites WHERE code = ?').get(code);
  if (!invite) {
    return { ok: false, status: 404, error: 'Invalid invite code' };
  }

  const now = Math.floor(Date.now() / 1000);
  if (invite.expires_at && invite.expires_at < now) {
    return { ok: false, status: 410, error: 'Invite expired' };
  }

  if (invite.max_uses > 0 && invite.current_uses >= invite.max_uses) {
    return { ok: false, status: 410, error: 'Invite has reached maximum uses' };
  }

  db.prepare('UPDATE invites SET current_uses = current_uses + 1 WHERE code = ?').run(code);
  return { ok: true };
}

// POST /api/auth/register  (local/decentral accounts only)

// Lets connected clients refresh their member lists when someone joins or rejoins.
// Only when the socket layer is already running: loading it here would start its timers.
function announceMemberJoin() {
  try {
    const handler = require.cache?.[require('path').join(__dirname, '..', 'socket', 'handler.js')];
    handler?.exports.emitServerEvent?.('member:join', {});
  } catch {
    // Best effort: a missed broadcast only delays the member list refresh.
  }
}

function disconnectMemberSessions(userId) {
  try {
    const handler = require.cache?.[require('path').join(__dirname, '..', 'socket', 'handler.js')];
    handler?.exports.disconnectUserSockets?.(userId);
  } catch {
    // The persisted auth change is authoritative; sockets are best effort.
  }
}

router.post('/register', async (req, res) => {
  if (!localRegistrationOpen(res)) return;

  const { username, password } = req.body;
  if (typeof username !== 'string' || typeof password !== 'string' || !username || !password) return res.status(400).json({ error: 'Username and password required' });
  if (username.length < 4 || username.length > 32) return res.status(400).json({ error: 'Username must be 4-32 characters' });
  if (Array.from(password).length < 15 || Buffer.byteLength(password, 'utf8') > 72) return res.status(400).json({ error: 'Password must be at least 15 characters and at most 72 bytes' });
  if (!/^[a-zA-Z0-9_]+$/.test(username)) return res.status(400).json({ error: 'Username can only contain letters, numbers, and underscores' });
  if (SERVER_MODE === 'decentral_only' && isBlockedUsername(username)) {
    return res.status(409).json({ error: 'That username is reserved. Please choose another username.' });
  }

  // In mixed mode, check username doesn't conflict with a central account
  if (SERVER_MODE === 'mixed') {
    const conflict = await checkUsernameConflict(username);
    if (conflict) {
      return res.status(409).json({ error: 'That username is reserved by CatRealm central. Please choose a different name or log in with your central account.' });
    }
  }

  const existing = db.prepare('SELECT id FROM users WHERE username = ? COLLATE NOCASE').get(username);
  if (existing) return res.status(409).json({ error: 'Username already taken' });

  const { id, welcomeEnabled } = addLocalUser(username, bcrypt.hashSync(password, 10), 'password');
  res.status(201).json(localRegistrationResponse(id, username, welcomeEnabled));
});

// TOTP-only local registration: issue a short-lived setup, then create the user
// only after a code proves that the authenticator has the realm-owned secret.
router.post('/register/totp/start', async (req, res) => {
  if (!localRegistrationOpen(res)) return;
  if (!localTotpTransportSecure(req, res)) return;
  const username = req.body?.username;
  if (!validLocalUsername(username)) return res.status(400).json({ error: 'Username must be 4-32 letters, numbers, or underscores' });
  if (!await localUsernameAvailable(username)) return res.status(409).json({ error: 'Username is unavailable' });

  const secret = localTotp.generateSecret();
  const enrollmentId = randomBytes(32).toString('hex');
  const expiresAt = Math.floor(Date.now() / 1000) + 600;
  db.prepare('DELETE FROM local_totp_enrollments WHERE expires_at < ?').run(Math.floor(Date.now() / 1000));
  db.prepare('INSERT INTO local_totp_enrollments (id, username, secret, expires_at) VALUES (?, ?, ?, ?)')
    .run(enrollmentId, username, localTotp.encryptSecret(secret), expiresAt);
  const realmName = getSetting('server_name', process.env.SERVER_NAME || 'CatRealm Server');
  const otpauthUri = localTotp.provisioningUri(username, realmName, secret);
  const qrCode = await QRCode.toDataURL(otpauthUri, { errorCorrectionLevel: 'M', margin: 2 });
  res.set('Cache-Control', 'no-store');
  res.json({ enrollmentId, qrCode, manualCode: secret, expiresAt });
});

router.post('/register/totp/confirm', async (req, res) => {
  if (!localRegistrationOpen(res)) return;
  if (!localTotpTransportSecure(req, res)) return;
  const { enrollmentId, code } = req.body || {};
  if (typeof enrollmentId !== 'string' || !/^[a-f0-9]{64}$/.test(enrollmentId) || typeof code !== 'string') {
    return res.status(400).json({ error: 'Enrollment and six-digit code required' });
  }
  const pending = db.prepare('SELECT * FROM local_totp_enrollments WHERE id = ? AND expires_at > ?')
    .get(enrollmentId, Math.floor(Date.now() / 1000));
  if (!pending) return res.status(400).json({ error: 'Enrollment expired. Start again.' });
  const secret = localTotp.decryptSecret(pending.secret);
  const step = localTotp.matchingStep(code, secret);
  if (step === null) return res.status(401).json({ error: 'Invalid authenticator code' });
  if (!await localUsernameAvailable(pending.username)) return res.status(409).json({ error: 'Username is unavailable' });

  const recoveryCodes = localTotp.generateRecoveryCodes();
  let created;
  try {
    created = db.transaction(() => {
      const deleted = db.prepare('DELETE FROM local_totp_enrollments WHERE id = ? AND expires_at > ?')
        .run(enrollmentId, Math.floor(Date.now() / 1000));
      if (!deleted.changes) return null;
      const account = addLocalUser(pending.username, '', 'totp', pending.secret, step);
      const insertCode = db.prepare('INSERT INTO local_totp_recovery_codes (user_id, code_hash) VALUES (?, ?)');
      for (const recoveryCode of recoveryCodes) insertCode.run(account.id, localTotp.recoveryCodeHash(recoveryCode));
      return account;
    })();
  } catch (err) {
    if (err.code?.startsWith('SQLITE_CONSTRAINT')) return res.status(409).json({ error: 'Username is unavailable' });
    throw err;
  }
  if (!created) return res.status(400).json({ error: 'Enrollment expired. Start again.' });
  res.set('Cache-Control', 'no-store');
  res.status(201).json({
    ...localRegistrationResponse(created.id, pending.username, created.welcomeEnabled),
    recoveryCodes,
  });
});

// POST /api/auth/login  (local accounts only — central accounts log in via central auth)
router.post('/login', (req, res) => {
  const { username, password, code, method = 'password', accountChoice } = req.body || {};
  if (typeof username !== 'string' || !username || username.length > 32
    || !['password', 'totp'].includes(method)
    || (accountChoice !== undefined && accountChoice !== 'central_fallback')) {
    return res.status(400).json({ error: 'Username and sign-in method required' });
  }
  if (method === 'totp' && !localTotpTransportSecure(req, res)) return;
  if (localAuthLocked(username)) return res.status(429).json({ error: 'Too many attempts. Try again later.' });

  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  const wantsFallback = accountChoice === 'central_fallback';
  const localFallback = wantsFallback && user?.account_type === 'central' && !!user.central_id
    && enrolledLocalMethod(user) === method;
  const localOnly = !wantsFallback && user?.account_type !== 'central' && SERVER_MODE !== 'central_only';
  let valid = false;
  if (user && (localFallback || localOnly) && enrolledLocalMethod(user) === method) {
    if (method === 'password') {
      valid = typeof password === 'string' && password.length > 0 && bcrypt.compareSync(password, user.password);
    } else if (typeof code === 'string') {
      if (/^[0-9]{6}$/.test(code)) {
        let step;
        try { step = localTotp.matchingStep(code, localTotp.decryptSecret(user.local_totp_secret)); }
        catch { return res.status(503).json({ error: 'Local authenticator is unavailable' }); }
        if (step !== null) {
          valid = db.prepare(`UPDATE users SET local_totp_last_step = ?
            WHERE id = ? AND (local_totp_last_step IS NULL OR local_totp_last_step < ?)`)
            .run(step, user.id, step).changes === 1;
        }
      } else if (/^[a-f0-9]{32}$/i.test(code)) {
        valid = db.prepare('DELETE FROM local_totp_recovery_codes WHERE user_id = ? AND code_hash = ?')
          .run(user.id, localTotp.recoveryCodeHash(code)).changes === 1;
      }
    }
  }
  if (!valid) {
    recordLocalAuthFailure(username);
    const aliases = wantsFallback ? [] : provenRenamedLocalAliases(username, method, password, code);
    if (aliases.length === 1) {
      return res.status(409).json({
        code: 'LOCAL_USERNAME_RENAMED',
        aliases,
        error: `This local account now signs in as ${aliases[0]}. Use that name to continue.`,
      });
    }
    if (aliases.length > 1) {
      return res.status(409).json({ error: 'Several local accounts match these credentials. Enter the account’s new Realm username.' });
    }
    return res.status(401).json({ error: 'Invalid username or credentials' });
  }
  db.prepare('DELETE FROM local_auth_failures WHERE username = ?').run(username.toLowerCase());
  if (db.prepare('SELECT 1 FROM bans WHERE user_id = ?').get(user.id)) {
    return res.status(403).json({ error: 'You are banned from this server' });
  }
  if (Number(user.is_member ?? 1) !== 1) {
    return res.status(403).json({ error: 'You were removed from this server' });
  }

  const permissions = computePermissionsForUser(user.id, user.role, user.is_owner, db);
  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role, is_owner: user.is_owner ? 1 : 0,
      permissions, local_auth_version: Number(user.local_auth_version ?? 0),
      ...(localFallback ? { local_fallback: true } : {}) },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
  res.json({
    token,
    user: { id: user.id, username: user.username, role: user.role, isOwner: !!user.is_owner, permissions, permissionKeys: computePermissionKeysForUser(user.id, user.role, user.is_owner, db), accountType: 'local', status: user.status || 'online', avatar: user.avatar || null, banner: user.banner || null, bio: user.bio || null, onboardingCompleted: user.onboarding_completed !== 0 },
  });
});

// GET /api/auth/me - return current user with freshly computed permissions
router.get('/me', authenticateToken, (req, res) => {
  const current = db.prepare(`
    SELECT id, username, role, is_owner, status, avatar, banner, bio, account_type, onboarding_completed
    FROM users
    WHERE id = ?
  `).get(req.user.id);
  if (!current) return res.status(404).json({ error: 'User not found' });

  const permissions = typeof req.user?.permissions === 'number'
    ? req.user.permissions
    : computePermissionsForUser(current.id, current.role, current.is_owner, db);
  const effectiveRole = typeof req.user?.role === 'string' ? req.user.role : current.role;
  const effectiveOwner = !!req.user?.is_owner;
  const accountType = req.authUser.accountType === 'central' ? 'central' : 'local';
  const tokenPayload = {
    id: current.id,
    username: current.username,
    role: effectiveRole,
    is_owner: effectiveOwner ? 1 : 0,
    permissions,
    ...(accountType === 'local' ? {
      local_auth_version: req.authUser.localAuthVersion ?? 0,
      ...(req.authUser.localFallback ? { local_fallback: true } : {}),
    } : {}),
  };
  const token = accountType === 'central'
    ? signCentralRealmToken(tokenPayload, JWT_SECRET, req.centralAuthUntil)
    : jwt.sign(tokenPayload, JWT_SECRET, { expiresIn: '7d' });

  res.json({
    token,
    user: {
      id: current.id,
      username: current.username,
      role: effectiveRole,
      isOwner: effectiveOwner,
      permissions,
      permissionKeys: req.user?.permission_keys || [],
      accountType,
      status: current.status || 'online',
      avatar: current.avatar || null,
      banner: current.banner || null,
      bio: current.bio || null,
      viewAsRole: req.viewAsRole || null,
      onboardingCompleted: current.onboarding_completed !== 0,
    },
  });
});

// POST /api/auth/claim-admin  (one-time admin token claim)
router.post('/claim-admin', authenticateToken, (req, res) => {
  const { token } = req.body;
  if (!token) return res.status(400).json({ error: 'Admin token required' });

  const stored = db.prepare('SELECT token FROM admin_tokens WHERE token = ?').get(token);
  if (!stored) return res.status(403).json({ error: 'Invalid or expired admin token' });

  const ownerExists = db.prepare(`SELECT id FROM users WHERE is_owner = 1`).get();
  if (ownerExists) return res.status(403).json({ error: 'An owner already exists' });

  // Promote user to admin
  db.prepare('UPDATE users SET role = ?, is_owner = 1 WHERE id = ?').run('owner', req.user.id);

  // Delete the token (one-time use)
  db.prepare('DELETE FROM admin_tokens WHERE token = ?').run(token);

  pteroLog(`[CatRealm] ${req.user.username} claimed owner via setup token`);

  // Issue a new JWT with the updated role
  const permissions = computePermissionsForUser(req.user.id, 'owner', 1, db);
  const tokenPayload = {
    id: req.user.id,
    username: req.user.username,
    role: 'owner',
    is_owner: 1,
    permissions,
    ...(req.user.accountType !== 'central' ? {
      local_auth_version: req.authUser.localAuthVersion ?? 0,
      ...(req.authUser.localFallback ? { local_fallback: true } : {}),
    } : {}),
  };
  const newToken = req.user.accountType === 'central'
    ? signCentralRealmToken(tokenPayload, JWT_SECRET, req.centralAuthUntil)
    : jwt.sign(tokenPayload, JWT_SECRET, { expiresIn: '7d' });

  // Existing sockets keep their authenticated role until this refreshes them.
  // The event also updates presence metadata and prompts clients to refetch
  // their permissions and member lists.
  require('../socket/handler').emitPermissionsChanged();

  res.json({
    token: newToken,
    user: {
      id: req.user.id,
      username: req.user.username,
      role: 'owner',
      isOwner: true,
      permissions,
      permissionKeys: computePermissionKeysForUser(req.user.id, 'owner', 1, db),
      accountType: req.user.accountType === 'central' ? 'central' : 'local',
      status: 'online',
    },
  });
});

// GET /api/auth/needs-admin  (check if server needs an admin)
router.get('/needs-admin', (req, res) => {
  const ownerExists = db.prepare(`SELECT id FROM users WHERE is_owner = 1`).get();
  res.json({ needsAdmin: !ownerExists });
});

// POST /api/auth/central  (central account authentication for game servers)
async function centralAssertionOrigin(req) {
  const configured = new URL(process.env.PUBLIC_URL || process.env.PUBLIC_SERVER_URL || process.env.SERVER_URL || '');
  if (configured.username || configured.password || configured.pathname !== '/' || configured.search || configured.hash) {
    throw new Error('Invalid realm origin');
  }
  if (configured.protocol !== 'http:' && configured.protocol !== 'https:') throw new Error('Invalid realm origin');
  if (!req.get('X-CatRealm-Gateway-Origin')) {
    if (configured.protocol !== 'https:') throw new Error('An HTTP realm requires a gateway binding');
    return configured.origin;
  }

  // The browser reaches this HTTP realm through the separately hosted gateway.
  // Do not trust the request header alone: confirm its binding over the fixed
  // HTTPS gateway endpoint and compare it with this realm's own signing key.
  const claimed = new URL(req.get('X-CatRealm-Gateway-Origin') || '');
  const match = /^r-([a-f0-9]{40})\.bridge\.catrealm\.app$/.exec(claimed.hostname);
  if (claimed.protocol !== 'https:' || claimed.origin !== claimed.href.replace(/\/$/, '')
    || claimed.port || !match) throw new Error('Invalid gateway origin');
  const gateway = await axios.get(`https://bridge.catrealm.app/api/bindings/${match[1]}`, {
    timeout: 4000, maxContentLength: 4096, maxRedirects: 0,
  });
  const identity = require('../lib/realmIdentity').getPublicRealmIdentity();
  if (gateway.data?.gatewayOrigin !== claimed.origin
    || gateway.data?.realmInstanceId !== identity.realmInstanceId
    || gateway.data?.realmKeyFingerprint !== identity.realmKeyFingerprint) {
    throw new Error('Gateway binding does not match this realm');
  }
  require('../lib/centralMediaFallback').rememberGatewayOrigin(claimed.origin);
  return claimed.origin;
}

// Account claims change the identity attached to Realm history, so an ordinary
// login assertion is never sufficient. Central verifies both its audience and
// the recent TOTP step-up before issuing this purpose-scoped assertion.
async function verifyAccountClaimAssertion(req, res, token) {
  if (typeof token !== 'string' || !token) {
    res.status(400).json({ error: 'Account-claim assertion required' });
    return null;
  }
  let realmOrigin;
  try {
    realmOrigin = await centralAssertionOrigin(req);
  } catch {
    res.status(503).json({ error: 'Configure a public HTTPS realm origin, or use a verified CatRealm gateway binding.' });
    return null;
  }
  const assertion = jwt.decode(token);
  const now = Math.floor(Date.now() / 1000);
  if (assertion?.type !== 'realm_assertion' || assertion.aud !== realmOrigin
    || assertion.purpose !== 'account_claim'
    || !Number.isSafeInteger(assertion.iat) || assertion.iat < now - 120 || assertion.iat > now + 30) {
    res.status(401).json({ error: 'A recent account-claim assertion for this realm is required' });
    return null;
  }
  try {
    const resp = await axios.get(`${AUTH_SERVER_URL}/api/verify`, {
      headers: { Authorization: `Bearer ${token}`, 'X-CatRealm-Realm-Origin': realmOrigin },
      timeout: AUTH_VERIFY_TIMEOUT,
      ...(new URL(AUTH_SERVER_URL).hostname === 'auth.catrealm.app' ? { family: 4 } : {}),
    });
    if (!resp.data.valid || resp.data.audience !== realmOrigin
      || resp.data.purpose !== 'account_claim' || !resp.data.user?.id
      || assertion.sub !== resp.data.user.id) {
      res.status(401).json({ error: 'Central account-claim verification failed' });
      return null;
    }
    return resp.data.user;
  } catch (err) {
    if (axios.isAxiosError(err) && (err.response?.status === 401 || err.response?.status === 403)) {
      res.status(401).json({ error: 'Central account-claim verification failed' });
      return null;
    }
    res.status(503).json({ error: 'Could not reach CatRealm auth server' });
    return null;
  }
}

function verifiedClaimAccount(req, res, centralUser) {
  if (!centralUser) return null;
  if (req.authUser?.accountType !== 'central' || req.authUser.is_bot || req.viewAsRole) {
    res.status(403).json({ error: 'Sign in to this Realm with your Central account to manage account claim' });
    return null;
  }
  const current = db.prepare('SELECT * FROM users WHERE id = ?').get(req.authUser.id);
  if (!current || current.account_type !== 'central' || !current.central_id
    || current.central_id !== centralUser.id) {
    res.status(403).json({ error: 'The Central account does not match this Realm session' });
    return null;
  }
  return current;
}

router.post('/central', async (req, res) => {
  if (SERVER_MODE === 'decentral_only') {
    return res.status(403).json({ error: 'This server only accepts local accounts' });
  }

  const { token, inviteCode } = req.body;
  if (!token) return res.status(400).json({ error: 'Realm assertion required' });
  let realmOrigin;
  try {
    realmOrigin = await centralAssertionOrigin(req);
    const assertion = jwt.decode(token);
    if (assertion?.type !== 'realm_assertion' || assertion.aud !== realmOrigin || assertion.purpose) {
      return res.status(401).json({ error: 'An assertion issued for this realm is required. Update your client.' });
    }
  } catch { return res.status(503).json({ error: 'Configure a public HTTPS realm origin, or use a verified CatRealm gateway binding.' }); }

  // Verify the central token with the auth server
  let centralUser;
  try {
    const resp = await axios.get(`${AUTH_SERVER_URL}/api/verify`, {
      headers: { Authorization: `Bearer ${token}`, 'X-CatRealm-Realm-Origin': realmOrigin },
      timeout: AUTH_VERIFY_TIMEOUT,
      ...(new URL(AUTH_SERVER_URL).hostname === 'auth.catrealm.app' ? { family: 4 } : {}),
    });
    if (!resp.data.valid || resp.data.audience !== realmOrigin) return res.status(401).json({ error: 'Central account verification failed' });
    centralUser = resp.data.user;
  } catch (err) {
    if (axios.isAxiosError(err)) {
      pteroLog(`[CatRealm] Central auth verify failed: ${err.code || 'ERR'} ${err.message} ${err.response?.status || ''}`.trim());
      if (err.response?.status === 401 || err.response?.status === 403) {
        return res.status(401).json({ error: 'Central account verification failed' });
      }
    }
    return res.status(503).json({ error: 'Could not reach CatRealm auth server' });
  }
  if (!centralUser?.id || !validCentralUsername(centralUser.username)) {
    return res.status(502).json({ error: 'Central returned an invalid account identity' });
  }

  // Look up or create a local user record for this central account
  let localUser = db.prepare('SELECT * FROM users WHERE central_id = ?').get(centralUser.id);
  if (db.prepare('SELECT COUNT(*) AS count FROM users WHERE central_id = ?').get(centralUser.id).count > 1) {
    return res.status(409).json({ error: 'This Central identity has multiple Realm records. Contact a Realm administrator.' });
  }
  const welcomeEnabled = getSetting('welcome_board_enabled', '0') === '1';
  let queuedInviteAcceptId = null;

  if (!localUser) {
    // Keep invite use and membership creation atomic if a write fails.
    let created;
    try { created = db.transaction(() => {
      let consumedInviteCode = null;
      if (!registrationOpen()) {
        const inviteResult = consumeInviteForJoin(inviteCode);
        if (!inviteResult.ok) return { inviteError: inviteResult };
        consumedInviteCode = String(inviteCode).trim();
      }

      const renamed = reserveCentralUsername(centralUser.id, centralUser.username);

      const id = randomUUID();
      db.prepare('INSERT INTO users (id, username, password, role, central_id, account_type, avatar, onboarding_completed) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
        .run(id, centralUser.username, '', 'member', centralUser.id, 'central', DEFAULT_AVATAR_URL || null, welcomeEnabled ? 0 : 1);

      // Assign default role
      const defaultRole = db.prepare('SELECT id FROM roles WHERE is_default = 1').get();
      if (defaultRole) {
        db.prepare('INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)').run(id, defaultRole.id);
      }
      const acceptId = consumedInviteCode ? queueInviteAcceptance(consumedInviteCode, id) : null;
      return { user: db.prepare('SELECT * FROM users WHERE id = ?').get(id), renamed, acceptId };
    })(); } catch (error) {
      if (error.code === 'ACCOUNT_CLAIM_CONFLICT') {
        return res.status(409).json({ error: 'This Central username already belongs to another Central Realm identity.' });
      }
      throw error;
    }
    if (created.inviteError) {
      return res.status(created.inviteError.status).json({ error: created.inviteError.error });
    }
    localUser = created.user;
    queuedInviteAcceptId = created.acceptId;
    announceLocalUsernameRenames(created.renamed, centralUser.id);
    announceMemberJoin();
    logAuditAction(AUDIT_ACTIONS.MEMBER_JOIN, localUser.id, {
      targetType: 'user',
      targetId: localUser.id,
      details: { username: localUser.username, account_type: 'central' },
    });
  }

  if (db.prepare('SELECT 1 FROM bans WHERE user_id = ?').get(localUser.id)) {
    return res.status(403).json({ error: 'You are banned from this server' });
  }

  if (Number(localUser.is_member ?? 1) !== 1) {
    const rejoined = db.transaction(() => {
      const inviteResult = consumeInviteForJoin(inviteCode);
      if (!inviteResult.ok) return { inviteError: inviteResult };
      db.prepare('UPDATE users SET is_member = 1, left_server = 0, membership_started_at = unixepoch() WHERE id = ?').run(localUser.id);
      if (welcomeEnabled) db.prepare('UPDATE users SET onboarding_completed = 0 WHERE id = ?').run(localUser.id);
      return { acceptId: queueInviteAcceptance(String(inviteCode).trim(), localUser.id) };
    })();
    if (rejoined.inviteError) {
      return res.status(rejoined.inviteError.status).json({ error: rejoined.inviteError.error });
    }
    queuedInviteAcceptId = rejoined.acceptId;
    localUser = db.prepare('SELECT * FROM users WHERE id = ?').get(localUser.id);
    announceMemberJoin();
    logAuditAction(AUDIT_ACTIONS.MEMBER_JOIN, localUser.id, {
      targetType: 'user',
      targetId: localUser.id,
      details: { username: localUser.username, account_type: 'central', rejoin: true },
    });
  }

  // The local membership transaction has committed. Central receives an
  // idempotent, signed usage receipt; its durable outbox retries on failure.
  if (queuedInviteAcceptId) {
    try { await deliverInviteAcceptance(queuedInviteAcceptId); } catch (error) {
      pteroLog(`[Invites] Central usage receipt queued for retry: ${error.message}`);
    }
  }

  // Older Realm builds created `name_central` instead of giving Central its
  // canonical username. Upgrade those rows on successful sign-in too.
  let canonical;
  try { canonical = db.transaction(() => {
    const current = db.prepare('SELECT * FROM users WHERE id = ?').get(localUser.id);
    if (!current || current.central_id !== centralUser.id) throw accountClaimStateChanged();
    const renamed = reserveCentralUsername(centralUser.id, centralUser.username, current.id);
    if (current.username !== centralUser.username) {
      const updated = db.prepare('UPDATE users SET username = ? WHERE id = ? AND central_id = ?')
        .run(centralUser.username, current.id, centralUser.id);
      if (updated.changes !== 1) throw accountClaimStateChanged();
    }
    return { renamed, usernameChanged: current.username !== centralUser.username,
      user: db.prepare('SELECT * FROM users WHERE id = ?').get(current.id) };
  })(); } catch (error) {
    if (error.code === 'ACCOUNT_CLAIM_CONFLICT') {
      return res.status(409).json({ error: 'This Central username already belongs to another Central Realm identity.' });
    }
    throw error;
  }
  localUser = canonical.user;
  announceLocalUsernameRenames(canonical.renamed, centralUser.id);
  if (canonical.usernameChanged) {
    disconnectMemberSessions(localUser.id);
    announceMemberJoin();
  }

  // Sync central avatar into local record when no server-specific avatar is set
  const centralAvatar = centralUser.avatar || centralUser.avatar_url || null;
  if (centralAvatar) {
    const avatarUrl = /^https?:\/\//i.test(centralAvatar)
      ? centralAvatar
      : `${AUTH_SERVER_URL}${centralAvatar}`;
    const existing = db.prepare('SELECT avatar FROM users WHERE id = ?').get(localUser.id);
    const existingAvatar = existing?.avatar || null;
    const isLocalUpload = !!existingAvatar && existingAvatar.startsWith('/uploads/avatars/');
    if (!existingAvatar || !isLocalUpload) {
      db.prepare('UPDATE users SET avatar = ? WHERE id = ?').run(avatarUrl, localUser.id);
      localUser = db.prepare('SELECT * FROM users WHERE id = ?').get(localUser.id);
    }
  }

  // Sync central banner into local record when no server-specific banner is set
  const centralBanner = centralUser.banner || centralUser.banner_url || null;
  if (centralBanner) {
    const bannerUrl = /^https?:\/\//i.test(centralBanner)
      ? centralBanner
      : `${AUTH_SERVER_URL}${centralBanner}`;
    const existing = db.prepare('SELECT banner FROM users WHERE id = ?').get(localUser.id);
    const existingBanner = existing?.banner || null;
    const isLocalBannerUpload = !!existingBanner && existingBanner.startsWith('/uploads/banners/');
    if (!existingBanner || !isLocalBannerUpload) {
      db.prepare('UPDATE users SET banner = ? WHERE id = ?').run(bannerUrl, localUser.id);
      localUser = db.prepare('SELECT * FROM users WHERE id = ?').get(localUser.id);
    }
  }

  // Sync central display name into local record (server-specific override takes precedence in rendering)
  const centralDisplayName = centralUser.display_name || centralUser.displayName || null;
  if (typeof centralDisplayName === 'string') {
    const trimmedDisplayName = centralDisplayName.trim();
    db.prepare('UPDATE users SET display_name = ? WHERE id = ?').run(
      trimmedDisplayName.length > 0 ? trimmedDisplayName : null,
      localUser.id
    );
    localUser = db.prepare('SELECT * FROM users WHERE id = ?').get(localUser.id);
  }

  const permissions = computePermissionsForUser(localUser.id, localUser.role, localUser.is_owner, db);
  const localToken = signCentralRealmToken(
    {
      id: localUser.id,
      username: localUser.username,
      role: localUser.role,
      is_owner: localUser.is_owner ? 1 : 0,
      permissions,
      verified: centralUser.verified || false
    },
    JWT_SECRET,
    newCentralAuthUntil()
  );

  res.json({
    token: localToken,
    user: {
      id: localUser.id,
      username: localUser.username,
      role: localUser.role,
      isOwner: !!localUser.is_owner,
      permissions,
      permissionKeys: computePermissionKeysForUser(localUser.id, localUser.role, localUser.is_owner, db),
      accountType: 'central',
      status: localUser.status || 'online',
      avatar: localUser.avatar || null,
      banner: localUser.banner || null,
      verified: centralUser.verified || false,
      onboardingCompleted: localUser.onboarding_completed !== 0,
    },
  });
});

// GET /api/auth/account-claim — the account tab is available to every member,
// but mutations require a Central session and a separate Central TOTP step-up.
router.get('/account-claim', authenticateToken, (req, res) => {
  const current = db.prepare('SELECT * FROM users WHERE id = ?').get(req.authUser.id);
  if (!current) return res.status(404).json({ error: 'User not found' });
  const centralSession = req.authUser.accountType === 'central' && !req.authUser.is_bot && !req.viewAsRole;
  const centralLinked = current.account_type === 'central' && !!current.central_id;
  const claimDisabledReason = centralSession && centralLinked ? centralRowClaimConflict(current) : null;
  res.set('Cache-Control', 'no-store');
  res.json({
    accountType: current.account_type,
    realmUsername: current.username,
    centralLinked,
    localMethod: enrolledLocalMethod(current),
    canClaimLocal: centralSession && centralLinked && !claimDisabledReason,
    canEnrollLocal: centralSession && centralLinked,
    claimDisabledReason,
    renamedLocalAliases: centralSession && centralLinked
      ? renamedLocalAliases(current.username, current.central_id).map(({ alias }) => alias)
      : [],
  });
});

// Claim an existing local Realm account while preserving its user ID, history,
// roles, and local credential. A disposable Central row is retired, not erased.
router.post('/account-claim/claim-local', authenticateToken, async (req, res) => {
  const { token, username, method, password, code } = req.body || {};
  if (typeof username !== 'string' || !username || username.length > 32
    || !['password', 'totp'].includes(method)) {
    return res.status(400).json({ error: 'Local username and sign-in method required' });
  }
  if (method === 'totp' && !localTotpTransportSecure(req, res)) return;
  const centralUser = await verifyAccountClaimAssertion(req, res, token);
  const current = verifiedClaimAccount(req, res, centralUser);
  if (!current) return;
  const conflict = centralRowClaimConflict(current);
  if (conflict) return res.status(409).json({ code: 'ACCOUNT_CLAIM_CONFLICT', error: conflict });

  let target = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!target || target.account_type === 'central') {
    const aliases = renamedLocalAliases(username, centralUser.id);
    if (aliases.length > 1) {
      return res.status(409).json({ code: 'LOCAL_USERNAME_RENAMED',
        aliases: aliases.map(({ alias }) => alias),
        error: 'Multiple local accounts previously used this name. Enter the exact local alias to claim one.' });
    }
    if (aliases.length === 1) target = db.prepare('SELECT * FROM users WHERE id = ?').get(aliases[0].id);
  }
  const failureUsername = target?.username || username;
  if (localAuthLocked(failureUsername)) return res.status(429).json({ error: 'Too many attempts. Try again later.' });
  let proof = null;
  if (target && target.account_type !== 'central' && !target.central_id
    && enrolledLocalMethod(target) === method) {
    if (method === 'password' && typeof password === 'string' && password
      && bcrypt.compareSync(password, target.password)) {
      proof = { method };
    } else if (method === 'totp' && typeof code === 'string') {
      if (/^[0-9]{6}$/.test(code)) {
        try {
          const step = localTotp.matchingStep(code, localTotp.decryptSecret(target.local_totp_secret));
          if (step !== null && (target.local_totp_last_step === null || target.local_totp_last_step === undefined
            || step > target.local_totp_last_step)) proof = { method, step };
        } catch { return res.status(503).json({ error: 'Local authenticator is unavailable' }); }
      } else if (/^[a-f0-9]{32}$/i.test(code)) {
        const codeHash = localTotp.recoveryCodeHash(code);
        if (db.prepare('SELECT 1 FROM local_totp_recovery_codes WHERE user_id = ? AND code_hash = ?').get(target.id, codeHash)) {
          proof = { method, codeHash };
        }
      }
    }
  }
  if (!proof) {
    recordLocalAuthFailure(failureUsername);
    return res.status(401).json({ error: 'Invalid username or credentials' });
  }
  if (db.prepare('SELECT 1 FROM bans WHERE user_id = ?').get(target.id)
    || Number(target.is_member ?? 1) !== 1) {
    return res.status(403).json({ error: 'The local account cannot join this Realm' });
  }

  let result;
  try { result = db.transaction(() => {
    const liveCurrent = db.prepare('SELECT * FROM users WHERE id = ?').get(current.id);
    const liveTarget = db.prepare('SELECT * FROM users WHERE id = ?').get(target.id);
    if (!liveCurrent || liveCurrent.central_id !== centralUser.id || centralRowClaimConflict(liveCurrent)
      || !liveTarget || liveTarget.account_type === 'central' || liveTarget.central_id
      || enrolledLocalMethod(liveTarget) !== method) return 'conflict';
    if (method === 'password') {
      if (!bcrypt.compareSync(password, liveTarget.password)) return 'invalid';
    } else if (proof.step !== undefined) {
      if (db.prepare(`UPDATE users SET local_totp_last_step = ? WHERE id = ?
          AND (local_totp_last_step IS NULL OR local_totp_last_step < ?)`)
        .run(proof.step, liveTarget.id, proof.step).changes !== 1) return 'invalid';
    } else if (db.prepare('DELETE FROM local_totp_recovery_codes WHERE user_id = ? AND code_hash = ?')
      .run(liveTarget.id, proof.codeHash).changes !== 1) return 'invalid';

    transferReadPreferences(liveCurrent.id, liveTarget.id);
    db.prepare('DELETE FROM account_claim_totp_enrollments WHERE user_id = ?').run(liveCurrent.id);
    let retiredUsername = liveCurrent.username;
    if (liveCurrent.username.toLowerCase() === centralUser.username.toLowerCase()) {
      retiredUsername = availableUsernameAlias(liveCurrent.username, 'retired');
    }
    const retired = db.prepare(`UPDATE users SET username = ?, central_id = NULL,
      is_member = 0, left_server = 1 WHERE id = ? AND central_id = ?`)
      .run(retiredUsername, liveCurrent.id, centralUser.id);
    if (retired.changes !== 1) throw accountClaimStateChanged();
    const renamed = reserveCentralUsername(centralUser.id, centralUser.username, liveTarget.id);
    const linked = db.prepare(`UPDATE users SET username = ?, central_id = ?, account_type = 'central',
      local_auth_version = local_auth_version + 1 WHERE id = ? AND central_id IS NULL`)
      .run(centralUser.username, centralUser.id, liveTarget.id);
    if (linked.changes !== 1) throw accountClaimStateChanged();
    db.prepare('DELETE FROM local_username_renames WHERE local_user_id = ?').run(liveTarget.id);
    db.prepare('DELETE FROM local_auth_failures WHERE username IN (?, ?)')
      .run(failureUsername.toLowerCase(), centralUser.username.toLowerCase());
    return { status: 'claimed', renamed };
  })(); } catch (error) {
    if (error.code === 'ACCOUNT_CLAIM_CONFLICT') {
      return res.status(409).json({ code: error.code, error: 'One of these accounts changed. Sign in again and retry.' });
    }
    throw error;
  }
  if (result === 'conflict') {
    return res.status(409).json({ code: 'ACCOUNT_CLAIM_CONFLICT', error: 'One of these accounts changed. Sign in again and retry.' });
  }
  if (result === 'invalid') {
    recordLocalAuthFailure(failureUsername);
    return res.status(401).json({ error: 'Invalid username or credentials' });
  }
  logAuditAction(AUDIT_ACTIONS.ACCOUNT_CLAIM, target.id, {
    targetType: 'user', targetId: target.id,
    details: { centralId: centralUser.id, retiredRealmUserId: current.id },
  });
  announceLocalUsernameRenames(result.renamed, centralUser.id);
  disconnectMemberSessions(current.id);
  disconnectMemberSessions(target.id);
  announceMemberJoin();
  res.set('Cache-Control', 'no-store');
  res.json({ success: true, reloginRequired: true, username: centralUser.username, localMethod: method });
});

router.post('/account-claim/password', authenticateToken, async (req, res) => {
  const { token, password } = req.body || {};
  if (!validNewPassword(password)) {
    return res.status(400).json({ error: 'Password must be at least 15 characters and at most 72 bytes' });
  }
  const centralUser = await verifyAccountClaimAssertion(req, res, token);
  const current = verifiedClaimAccount(req, res, centralUser);
  if (!current) return;
  const hash = bcrypt.hashSync(password, 10);
  try { db.transaction(() => {
    const updated = db.prepare(`UPDATE users SET password = ?, local_auth_method = 'password',
      local_totp_secret = NULL, local_totp_last_step = NULL,
      local_auth_version = local_auth_version + 1 WHERE id = ? AND central_id = ?`)
      .run(hash, current.id, centralUser.id);
    if (updated.changes !== 1) throw accountClaimStateChanged();
    db.prepare('DELETE FROM local_totp_recovery_codes WHERE user_id = ?').run(current.id);
    db.prepare('DELETE FROM account_claim_totp_enrollments WHERE user_id = ?').run(current.id);
  })(); } catch (error) {
    if (error.code === 'ACCOUNT_CLAIM_CONFLICT') {
      return res.status(409).json({ code: error.code, error: 'This account changed. Sign in again and retry.' });
    }
    throw error;
  }
  logAuditAction(AUDIT_ACTIONS.ACCOUNT_CREDENTIAL_UPDATE, current.id, {
    targetType: 'user', targetId: current.id, details: { method: 'password' },
  });
  disconnectMemberSessions(current.id);
  res.set('Cache-Control', 'no-store');
  res.json({ success: true, localMethod: 'password' });
});

router.post('/account-claim/totp/start', authenticateToken, async (req, res) => {
  if (!localTotpTransportSecure(req, res)) return;
  const centralUser = await verifyAccountClaimAssertion(req, res, req.body?.token);
  const current = verifiedClaimAccount(req, res, centralUser);
  if (!current) return;
  const secret = localTotp.generateSecret();
  const enrollmentId = randomBytes(32).toString('hex');
  const expiresAt = Math.floor(Date.now() / 1000) + 600;
  db.transaction(() => {
    db.prepare('DELETE FROM account_claim_totp_enrollments WHERE user_id = ? OR expires_at < ?')
      .run(current.id, Math.floor(Date.now() / 1000));
    db.prepare(`INSERT INTO account_claim_totp_enrollments (id, user_id, secret, expires_at)
      VALUES (?, ?, ?, ?)`).run(enrollmentId, current.id, localTotp.encryptSecret(secret), expiresAt);
  })();
  const realmName = getSetting('server_name', process.env.SERVER_NAME || 'CatRealm Server');
  const otpauthUri = localTotp.provisioningUri(current.username, realmName, secret);
  const qrCode = await QRCode.toDataURL(otpauthUri, { errorCorrectionLevel: 'M', margin: 2 });
  res.set('Cache-Control', 'no-store');
  res.json({ enrollmentId, qrCode, manualCode: secret, expiresAt });
});

router.post('/account-claim/totp/confirm', authenticateToken, async (req, res) => {
  if (!localTotpTransportSecure(req, res)) return;
  const { token, enrollmentId, code } = req.body || {};
  if (typeof enrollmentId !== 'string' || !/^[a-f0-9]{64}$/.test(enrollmentId)
    || typeof code !== 'string') {
    return res.status(400).json({ error: 'Enrollment and six-digit code required' });
  }
  const centralUser = await verifyAccountClaimAssertion(req, res, token);
  const current = verifiedClaimAccount(req, res, centralUser);
  if (!current) return;
  const pending = db.prepare(`SELECT * FROM account_claim_totp_enrollments
    WHERE id = ? AND user_id = ? AND expires_at > ?`)
    .get(enrollmentId, current.id, Math.floor(Date.now() / 1000));
  if (!pending) return res.status(400).json({ error: 'Enrollment expired. Start again.' });
  let step;
  try { step = localTotp.matchingStep(code, localTotp.decryptSecret(pending.secret)); }
  catch { return res.status(503).json({ error: 'Local authenticator is unavailable' }); }
  if (step === null) return res.status(401).json({ error: 'Invalid authenticator code' });
  const recoveryCodes = localTotp.generateRecoveryCodes();
  let confirmed;
  try { confirmed = db.transaction(() => {
    const deleted = db.prepare(`DELETE FROM account_claim_totp_enrollments
      WHERE id = ? AND user_id = ? AND expires_at > ?`)
      .run(enrollmentId, current.id, Math.floor(Date.now() / 1000));
    if (!deleted.changes) return false;
    const updated = db.prepare(`UPDATE users SET password = '', local_auth_method = 'totp',
      local_totp_secret = ?, local_totp_last_step = ?, local_auth_version = local_auth_version + 1
      WHERE id = ? AND central_id = ?`).run(pending.secret, step, current.id, centralUser.id);
    if (!updated.changes) throw accountClaimStateChanged();
    db.prepare('DELETE FROM local_totp_recovery_codes WHERE user_id = ?').run(current.id);
    const insertCode = db.prepare('INSERT INTO local_totp_recovery_codes (user_id, code_hash) VALUES (?, ?)');
    for (const recoveryCode of recoveryCodes) insertCode.run(current.id, localTotp.recoveryCodeHash(recoveryCode));
    return true;
  })(); } catch (error) {
    if (error.code === 'ACCOUNT_CLAIM_CONFLICT') {
      return res.status(409).json({ code: error.code, error: 'This account changed. Sign in again and retry.' });
    }
    throw error;
  }
  if (!confirmed) return res.status(400).json({ error: 'Enrollment expired. Start again.' });
  logAuditAction(AUDIT_ACTIONS.ACCOUNT_CREDENTIAL_UPDATE, current.id, {
    targetType: 'user', targetId: current.id, details: { method: 'totp' },
  });
  disconnectMemberSessions(current.id);
  res.set('Cache-Control', 'no-store');
  res.json({ success: true, localMethod: 'totp', recoveryCodes });
});

// POST /api/auth/leave — voluntarily leave the server (central accounts only).
// The user row is kept (is_member = 0, left_server = 1) so they can rejoin
// later with a valid invite; local accounts are bound to this server and
// cannot leave (only kick/ban removes them).
router.post('/leave', authenticateToken, (req, res) => {
  const authenticatedUser = req.authUser || req.user;
  if (authenticatedUser.accountType !== 'central') {
    return res.status(403).json({ error: 'Local accounts cannot leave this server' });
  }
  if (authenticatedUser.is_owner || authenticatedUser.role === 'owner') {
    return res.status(400).json({ error: 'The server owner cannot leave the server' });
  }

  db.prepare('UPDATE users SET is_member = 0, left_server = 1 WHERE id = ?').run(authenticatedUser.id);

  logAuditAction(AUDIT_ACTIONS.MEMBER_LEAVE, authenticatedUser.id, {
    targetType: 'user',
    targetId: authenticatedUser.id,
    details: { username: authenticatedUser.username, account_type: 'central' },
  });

  // Lazy require to avoid any module-load ordering issues with the socket handler.
  const { emitPermissionsChanged, kickUserFromServer, emitServerEvent } = require('../socket/handler');
  emitPermissionsChanged();
  emitServerEvent('member:leave', { userId: authenticatedUser.id, reason: 'left' });
  kickUserFromServer(authenticatedUser.id, { reason: 'left', message: 'You left this server.' });

  res.json({ success: true });
});

module.exports = router;
const AUTH_SERVER_URL = process.env.AUTH_SERVER_URL || 'https://auth.catrealm.app';
const AUTH_VERIFY_TIMEOUT = Number(process.env.AUTH_VERIFY_TIMEOUT || 5000);
