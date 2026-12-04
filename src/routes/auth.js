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

function validLocalUsername(username) {
  return typeof username === 'string' && /^[a-zA-Z0-9_]{4,32}$/.test(username);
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
  return !db.prepare('SELECT 1 FROM users WHERE username = ?').get(username);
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
  const token = jwt.sign({ id, username, role: 'member', is_owner: 0, permissions }, JWT_SECRET, { expiresIn: '7d' });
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

  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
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
  if (SERVER_MODE === 'central_only') {
    return res.status(403).json({ error: 'This server uses CatRealm central accounts only.' });
  }

  const { username, password, code, method = 'password' } = req.body || {};
  if (typeof username !== 'string' || !username || username.length > 32 || !['password', 'totp'].includes(method)) {
    return res.status(400).json({ error: 'Username and sign-in method required' });
  }
  if (method === 'totp' && !localTotpTransportSecure(req, res)) return;
  if (localAuthLocked(username)) return res.status(429).json({ error: 'Too many attempts. Try again later.' });

  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  let valid = false;
  if (user && user.account_type !== 'central' && (user.local_auth_method || 'password') === method) {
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
    { id: user.id, username: user.username, role: user.role, is_owner: user.is_owner ? 1 : 0, permissions },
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
  };
  const newToken = req.user.accountType === 'central'
    ? signCentralRealmToken(tokenPayload, JWT_SECRET, req.centralAuthUntil)
    : jwt.sign(tokenPayload, JWT_SECRET, { expiresIn: '7d' });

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
    if (assertion?.type !== 'realm_assertion' || assertion.aud !== realmOrigin) {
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

  // Look up or create a local user record for this central account
  let localUser = db.prepare('SELECT * FROM users WHERE central_id = ?').get(centralUser.id);
  const welcomeEnabled = getSetting('welcome_board_enabled', '0') === '1';

  if (!localUser) {
    // Keep invite use and membership creation atomic if a write fails.
    const created = db.transaction(() => {
      if (!registrationOpen()) {
        const inviteResult = consumeInviteForJoin(inviteCode);
        if (!inviteResult.ok) return { inviteError: inviteResult };
      }

      // Check username conflict
      const existingByName = db.prepare('SELECT id FROM users WHERE username = ? AND central_id IS NULL').get(centralUser.username);
      const username = existingByName ? `${centralUser.username}_central` : centralUser.username;

      const id = randomUUID();
      db.prepare('INSERT INTO users (id, username, password, role, central_id, account_type, avatar, onboarding_completed) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
        .run(id, username, '', 'member', centralUser.id, 'central', DEFAULT_AVATAR_URL || null, welcomeEnabled ? 0 : 1);

      // Assign default role
      const defaultRole = db.prepare('SELECT id FROM roles WHERE is_default = 1').get();
      if (defaultRole) {
        db.prepare('INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)').run(id, defaultRole.id);
      }
      return { user: db.prepare('SELECT * FROM users WHERE id = ?').get(id) };
    })();
    if (created.inviteError) {
      return res.status(created.inviteError.status).json({ error: created.inviteError.error });
    }
    localUser = created.user;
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
    const inviteResult = consumeInviteForJoin(inviteCode);
    if (!inviteResult.ok) {
      return res.status(inviteResult.status).json({ error: inviteResult.error });
    }
    db.prepare('UPDATE users SET is_member = 1, left_server = 0, membership_started_at = unixepoch() WHERE id = ?').run(localUser.id);
    if (welcomeEnabled) {
      db.prepare('UPDATE users SET onboarding_completed = 0 WHERE id = ?').run(localUser.id);
    }
    localUser = db.prepare('SELECT * FROM users WHERE id = ?').get(localUser.id);
    announceMemberJoin();
    logAuditAction(AUDIT_ACTIONS.MEMBER_JOIN, localUser.id, {
      targetType: 'user',
      targetId: localUser.id,
      details: { username: localUser.username, account_type: 'central', rejoin: true },
    });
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
