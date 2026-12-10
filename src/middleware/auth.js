const jwt = require('jsonwebtoken');
const axios = require('axios');
const db = require('../db');
const { computePermissionsForUser, computePermissionKeysForUser } = require('../permissions');
const { applyRoleViewToUser } = require('../viewAsRole');
const { isBotToken, resolveBotToken } = require('../bots/core');
const pteroLog = require('../logger');
const { centralAuthUntil } = require('../lib/centralRealmSession');

const JWT_SECRET = process.env.JWT_SECRET || 'change-this-secret-in-production';
const SERVER_MODE = process.env.SERVER_MODE || 'decentral_only'; // central_only | mixed | decentral_only
const AUTH_SERVER_URL = process.env.AUTH_SERVER_URL || 'https://auth.catrealm.app';
const AUTH_VERIFY_TIMEOUT = Number(process.env.AUTH_VERIFY_TIMEOUT || 5000);

// ── Verify a token based on server mode ────────────────────────────────────────
async function authenticateToken(req, res, next) {
  const token = req.headers['authorization']?.split(' ')[1] ?? req.query?.token;
  if (!token) return res.status(401).json({ error: 'No token provided' });

  // Bot tokens (crbt_ prefix) are non-expiring but revocable: the stored hash
  // must match, so a regenerate/disable invalidates them immediately.
  if (isBotToken(token)) {
    try {
      const { bot } = resolveBotToken(db, token);
      const user = db.prepare('SELECT id, username, role, is_owner, is_member, onboarding_completed, is_bot FROM users WHERE id = ?').get(bot.user_id);
      if (!user) return res.status(401).json({ error: 'User not found' });
      if (Number(user.is_member ?? 1) !== 1) return res.status(403).json({ error: 'Removed from server' });
      const permissions = computePermissionsForUser(user.id, user.role, user.is_owner, db);
      req.authUser = {
        ...user,
        is_owner: 0,
        is_bot: 1,
        permissions,
        permission_keys: computePermissionKeysForUser(user.id, user.role, user.is_owner, db),
        accountType: 'bot',
      };
      req.user = req.authUser;
      req.bot = bot;
      return next();
    } catch (err) {
      return res.status(err.status || 401).json({ error: err.message || 'Invalid bot token' });
    }
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET);

    if (payload.type === 'central' || payload.type === 'realm_assertion') {
      return res.status(401).json({ error: 'Exchange a scoped realm assertion at /api/auth/central first.' });
    } else if (payload.account_type === 'central') {
      // Server-issued token for central account (verified at issuance time)
      if (SERVER_MODE === 'decentral_only') {
        return res.status(403).json({ error: 'This server only accepts local accounts' });
      }
      const authUntil = centralAuthUntil(payload);
      if (!authUntil) return res.status(403).json({ error: 'Central Realm authorization expired' });
      const user = db.prepare('SELECT id, username, role, is_owner, is_member, onboarding_completed FROM users WHERE id = ?').get(payload.id);
      if (!user) return res.status(401).json({ error: 'User not found' });
      if (db.prepare('SELECT 1 FROM bans WHERE user_id = ?').get(user.id)) return res.status(403).json({ error: 'Banned from server' });
      if (Number(user.is_member ?? 1) !== 1) return res.status(403).json({ error: 'Removed from server' });
      const permissions = computePermissionsForUser(user.id, user.role, user.is_owner, db);
      req.authUser = {
        ...user,
        is_owner: user.is_owner ? 1 : 0,
        permissions,
        permission_keys: computePermissionKeysForUser(user.id, user.role, user.is_owner, db),
        accountType: 'central',
      };
      req.centralAuthUntil = authUntil;
    } else {
      // Local/decentral account
      const row = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.id);
      if (!row) return res.status(401).json({ error: 'User not found' });
      const localFallback = payload.local_fallback === true;
      const enrolledForFallback = !!row.central_id && row.account_type === 'central'
        && ((row.local_auth_method === 'password' && !!row.password)
          || (row.local_auth_method === 'totp' && !!row.local_totp_secret));
      if ((localFallback && !enrolledForFallback) || (!localFallback && row.account_type === 'central')
        || (SERVER_MODE === 'central_only' && !localFallback)) {
        return res.status(403).json({ error: 'This Realm account does not accept local sign-in' });
      }
      const localAuthVersion = Number(row.local_auth_version ?? 0);
      if (Number(payload.local_auth_version ?? 0) !== localAuthVersion) {
        return res.status(401).json({ error: 'Local session expired. Sign in again.' });
      }
      const user = {
        id: row.id, username: row.username, role: row.role, is_owner: row.is_owner,
        is_member: row.is_member, onboarding_completed: row.onboarding_completed,
      };
      if (db.prepare('SELECT 1 FROM bans WHERE user_id = ?').get(user.id)) return res.status(403).json({ error: 'Banned from server' });
      if (Number(user.is_member ?? 1) !== 1) return res.status(403).json({ error: 'Removed from server' });
      const permissions = computePermissionsForUser(user.id, user.role, user.is_owner, db);

      req.authUser = {
        ...user,
        is_owner: user.is_owner ? 1 : 0,
        permissions,
        permission_keys: computePermissionKeysForUser(user.id, user.role, user.is_owner, db),
        accountType: 'local',
        localAuthVersion,
        localFallback,
      };
    }

    const { user, session } = applyRoleViewToUser(req.authUser, db);
    req.user = user;
    req.viewAsRole = session;
    next();
  } catch {
    return res.status(403).json({ error: 'Invalid or expired token' });
  }
}

// ── Check if a username conflicts with a central account (mixed mode only) ─────
async function checkUsernameConflict(username) {
  if (SERVER_MODE !== 'mixed') return false;
  try {
    const resp = await axios.get(`${AUTH_SERVER_URL}/api/verify/username/${encodeURIComponent(username)}`, {
      timeout: 5000
    });
    return !!(resp.data.taken || resp.data.reserved);
  } catch {
    return true; // If auth server unreachable, block the name to be safe
  }
}

module.exports = { authenticateToken, JWT_SECRET, SERVER_MODE, checkUsernameConflict };
