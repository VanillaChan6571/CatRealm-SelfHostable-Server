const jwt = require('jsonwebtoken');
const { randomUUID } = require('crypto');
const path = require('path');
const fs = require('fs');
const db = require('../db');
const { JWT_SECRET, SERVER_MODE } = require('../middleware/auth');
const {
  PERMISSIONS,
  ALL_PERMISSIONS,
  computePermissionsForUser,
  computePermissionKeysForUser,
  hasPermission,
  hasChannelPermission,
  computeUserChannelPermissions,
  computeUserChannelPermissionKeys,
} = require('../permissions');
const { applyRoleViewToUser } = require('../viewAsRole');
const { isBotToken, resolveBotToken, canUseBotCommand, resolveOptionValue } = require('../bots/core');
const { BOT_SCOPES, botHasScope, getBotConsent } = require('../bots/scopes');
const pteroLog = require('../logger');
const { centralAuthUntil, disconnectCentralSocketAtExpiry } = require('../lib/centralRealmSession');
const { encryptMessageContent, decryptMessageContent } = require('../messageCrypto');
const { queueMessageCreatedEvent } = require('../webhooks');
const { recordThreadActivity } = require('../threadActivity');
const { threadPolicy, tagMediaMessage } = require('../channelPolicy');
const { normalizeReactionToken, toggleMessageReaction } = require('../reactions');
const { relayMentionPush, relayMentionNotifications } = require('../lib/pushRelay');
const { AUDIT_ACTIONS, logAuditAction } = require('../lib/auditLog');
const { resolveUploadForDeletion } = require('../lib/uploadPaths');
const { normalizeMessageAttachments } = require('../lib/attachmentMetadata');
const {
  createSelfHostMediaSessionWithFallback,
  getSelfHostMediaContexts,
} = require('../routes/media');
const { getMediaCapability } = require('../lib/mediaConfig');
const { normalizeSendNonce, lookupSentNonce, rememberSentNonce } = require('../lib/sendNonceCache');
const { getActiveTimeout } = require('../lib/moderationTimeout');
const { assignVoiceRegion, markVoiceOccupied, markVoiceEmpty, switchOccupiedVoiceRegion, trackRegionSwitch, reportRegionSwitchResult, clearRegionSwitch, getVoiceRegionSession } = require('../lib/voiceRegionState');
const COMPACT_EXTERNAL_TOKEN_REGEX = /:(https?:\/\/[^\s:]+(?::\d{1,5})?):(?:(sticker):)?([a-z0-9_-]{1,64})(?::([a-z0-9_-]{3,128}))?:/gi;
const COMPACT_OWNER_TOKEN_REGEX = /:(?:(sticker):)?[a-z0-9_-]{1,64}:[a-z0-9_-]{3,128}:/gi;

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Name color/style comes from the highest role that has a color, so a colorless
// role ranked above a colored one does not blank the member's name.
const COLOR_ROLE_SQL = `
  SELECT r.color, r.style_type, r.style_colors FROM roles r
  JOIN user_roles ur ON ur.role_id = r.id
  WHERE ur.user_id = ?
  ORDER BY (COALESCE(r.color, '') != '') DESC, r.position DESC
  LIMIT 1
`;

// Track online users: userId -> { username, role, is_owner, role_color, avatar, status, lastActivityAt, sockets: Set<socketId> }
const onlineUsers = new Map();
// Tracks which socketIds are actively foregrounded. Desktop sockets default to foreground
// on connect, but central desktop clients can mark non-active Realm sockets background while
// the user is browsing another Realm or Home. Mobile sockets only count as foreground when
// the app emits client:foreground.
const socketForeground = new Set();

// Returns true if the user has at least one socket that can actively receive messages.
// A suspended mobile socket or a central desktop background-Realm socket keeps the TCP
// connection alive but should not suppress mobile mention notifications.
function isUserForegrounded(userId) {
  const entry = onlineUsers.get(userId);
  if (!entry || !entry.sockets.size) return false;
  for (const socketId of entry.sockets) {
    if (socketForeground.has(socketId)) return true;
  }
  return false;
}

const SLEEP_TIMEOUT_MS = 10 * 60 * 1000; // 10 minutes of no activity → sleeping
// Track voice rooms: channelId -> Map<userId, { socketId, muted, deafened, user }>
const voiceRooms = new Map();
// Track live screenshare senders in each voice room.
const voiceLiveUsersByChannel = new Map();
// Track when a voice room first became occupied, using server time as the source of truth.
const voiceRoomStartedAt = new Map();
const voiceRegionSwitchAt = new Map();
// Track theater rooms: channelId -> Map<userId, { socketId, user }>
const theaterRooms = new Map();
// Track when a theater room first became occupied (server-authoritative start time)
const theaterRoomStartedAt = new Map();
// Briefly preserve room authority across transient Socket.IO reconnects.
const REALTIME_DISCONNECT_GRACE_MS = 5000;
const pendingVoiceDisconnectTimers = new Map();
const pendingTheaterDisconnectTimers = new Map();
// Per-theater-room sync intervals
const theaterSyncIntervals = new Map();
const THEATER_AUTO_ADVANCE_DELAY_MS = 20000;
const pendingTheaterAutoAdvances = new Map();
// Per-user reaction rate limiting: userId -> { count, resetAt }
const theaterReactionLimits = new Map();

// ── Bots ─────────────────────────────────────────────────────────────────────
// HTTP traffic goes through the express rate limiter, but sockets have no
// generic throttle — cap chatty bots here. userId -> { count, resetAt }
const botEventLimits = new Map();
const BOT_EVENT_LIMIT = 30;
const BOT_EVENT_WINDOW_MS = 10 * 1000;
const HUMAN_SEND_WINDOW_MS = 10 * 1000;
const HUMAN_SEND_USER_LIMIT = 30;
const HUMAN_SEND_CHANNEL_LIMIT = 8;
const humanUserSends = new Map();
const humanChannelSends = new Map();
let lastHumanSendSweep = 0;

function humanMessageAllowed(userId, channelId, now = Date.now()) {
  if (now - lastHumanSendSweep >= 60 * 1000) {
    for (const [key, value] of humanUserSends) if (value.resetAt <= now) humanUserSends.delete(key);
    for (const [key, value] of humanChannelSends) if (value.resetAt <= now) humanChannelSends.delete(key);
    lastHumanSendSweep = now;
  }
  const channelKey = `${userId}\0${channelId}`;
  const userEntry = humanUserSends.get(userId);
  const channelEntry = humanChannelSends.get(channelKey);
  const userCount = userEntry && userEntry.resetAt > now ? userEntry.count : 0;
  const channelCount = channelEntry && channelEntry.resetAt > now ? channelEntry.count : 0;
  if (userCount >= HUMAN_SEND_USER_LIMIT || channelCount >= HUMAN_SEND_CHANNEL_LIMIT) return false;
  humanUserSends.set(userId, { count: userCount + 1, resetAt: userCount ? userEntry.resetAt : now + HUMAN_SEND_WINDOW_MS });
  humanChannelSends.set(channelKey, { count: channelCount + 1, resetAt: channelCount ? channelEntry.resetAt : now + HUMAN_SEND_WINDOW_MS });
  return true;
}

function botEventAllowed(userId) {
  const now = Date.now();
  const entry = botEventLimits.get(userId);
  if (!entry || now >= entry.resetAt) {
    botEventLimits.set(userId, { count: 1, resetAt: now + BOT_EVENT_WINDOW_MS });
    return true;
  }
  entry.count += 1;
  return entry.count <= BOT_EVENT_LIMIT;
}

// Pending slash-command interactions awaiting a bot response.
// id -> { botId, botUserId, userId, channelId, threadId, command, createdAt, timer }
const pendingInteractions = new Map();
const INTERACTION_TTL_MS = 60 * 1000;
// Answered interactions accept follow-ups for a while: id -> { ...interaction, expiresAt }
const respondedInteractions = new Map();
const FOLLOWUP_TTL_MS = 15 * 60 * 1000;

function rememberRespondedInteraction(id, interaction) {
  const now = Date.now();
  for (const [key, entry] of respondedInteractions) {
    if (entry.expiresAt <= now) respondedInteractions.delete(key);
  }
  respondedInteractions.set(id, { ...interaction, timer: null, expiresAt: now + FOLLOWUP_TTL_MS });
}

function emitToUserSockets(userId, event, data) {
  if (!ioInstance) return 0;
  const entry = onlineUsers.get(userId);
  if (!entry?.sockets?.size) return 0;
  let count = 0;
  for (const socketId of entry.sockets) {
    const socket = ioInstance.sockets.sockets.get(socketId);
    if (!socket) continue;
    socket.emit(event, data);
    count += 1;
  }
  return count;
}

// Disconnect all live sockets for a user without the "kicked from server"
// semantics — used when a bot token is regenerated or the bot is disabled.
function disconnectUserSockets(userId) {
  if (!ioInstance || !userId) return 0;
  let count = 0;
  for (const [, socket] of ioInstance.sockets.sockets) {
    if (socket.authUser?.id !== userId) continue;
    socket.disconnect(true);
    count += 1;
  }
  return count;
}

function isBotPresenceEntry(entry) {
  return entry?.account_type === 'bot' || entry?.is_bot === 1 || entry?.is_bot === true;
}

// Reset activity timestamp; wake a sleeping user back to online
function touchActivity(userId) {
  const entry = onlineUsers.get(userId);
  if (!entry) return;
  entry.lastActivityAt = Date.now();
  if (entry.status === 'sleeping') {
    entry.status = 'online';
    db.prepare('UPDATE users SET status = ? WHERE id = ?').run('online', userId);
    if (ioInstance) ioInstance.emit('presence:update', buildOnlineList());
  }
}

// Auto-sleep users idle for SLEEP_TIMEOUT_MS
setInterval(() => {
  if (!ioInstance) return;
  const now = Date.now();
  let changed = false;
  for (const [userId, entry] of onlineUsers.entries()) {
    if (isBotPresenceEntry(entry)) continue;
    if (entry.status === 'online' && now - (entry.lastActivityAt || now) >= SLEEP_TIMEOUT_MS) {
      entry.status = 'sleeping';
      db.prepare('UPDATE users SET status = ? WHERE id = ?').run('sleeping', userId);
      changed = true;
    }
  }
  if (changed) ioInstance.emit('presence:update', buildOnlineList());
}, 60 * 1000);

function clearPendingVoiceDisconnect(userId) {
  const timer = pendingVoiceDisconnectTimers.get(userId);
  if (!timer) return;
  clearTimeout(timer);
  pendingVoiceDisconnectTimers.delete(userId);
}

function clearPendingTheaterDisconnect(userId) {
  const timer = pendingTheaterDisconnectTimers.get(userId);
  if (!timer) return;
  clearTimeout(timer);
  pendingTheaterDisconnectTimers.delete(userId);
}

function schedulePendingVoiceDisconnect(io, socket, channelId, userId) {
  clearPendingVoiceDisconnect(userId);
  const timer = setTimeout(() => {
    pendingVoiceDisconnectTimers.delete(userId);
    leaveVoiceRoom(io, socket, channelId, userId);
  }, REALTIME_DISCONNECT_GRACE_MS);
  pendingVoiceDisconnectTimers.set(userId, timer);
}

function schedulePendingTheaterDisconnect(io, socket, channelId, userId) {
  clearPendingTheaterDisconnect(userId);
  const timer = setTimeout(() => {
    pendingTheaterDisconnectTimers.delete(userId);
    leaveTheaterRoom(io, socket, channelId, userId);
  }, REALTIME_DISCONNECT_GRACE_MS);
  pendingTheaterDisconnectTimers.set(userId, timer);
}

// Cleanup expired voice messages hourly
setInterval(() => {
  try {
    const now = Date.now();
    const expiredMessages = db.prepare(
      'SELECT id, attachment_url, attachments FROM messages WHERE voice_expires_at IS NOT NULL AND voice_expires_at < ?'
    ).all(now);
    if (expiredMessages.length === 0) return;
    const attachments = new Set(expiredMessages.flatMap(collectMessageAttachmentUrls));
    const ids = expiredMessages.map((m) => m.id);
    const placeholders = ids.map(() => '?').join(', ');
    db.prepare(`DELETE FROM messages WHERE id IN (${placeholders})`).run(...ids);
    // Check surviving references after removing the expired batch, just as manual deletion does.
    for (const url of attachments) unlinkUgcImageIfUnreferenced(url);
    pteroLog(`[CatRealm] Cleaned up ${ids.length} expired voice message(s)`);
  } catch (err) {
    pteroLog(`[CatRealm] Voice message cleanup error: ${err}`);
  }
}, 60 * 60 * 1000);

// Publish scheduled messages every 30 seconds
setInterval(() => {
  try {
    if (!ioInstance) return;
    const now = Math.floor(Date.now() / 1000);
    const due = db.prepare(`
      SELECT m.*, u.username, u.avatar,
        COALESCE(dno.display_name, u.display_name) as display_name,
        (SELECT r.color FROM roles r JOIN user_roles ur ON ur.role_id = r.id WHERE ur.user_id = m.user_id ORDER BY (COALESCE(r.color, '') != '') DESC, r.position DESC LIMIT 1) as role_color,
        (SELECT r.icon  FROM roles r JOIN user_roles ur ON ur.role_id = r.id WHERE ur.user_id = m.user_id ORDER BY r.position DESC LIMIT 1) as role_icon,
        (SELECT r.style_type   FROM roles r JOIN user_roles ur ON ur.role_id = r.id WHERE ur.user_id = m.user_id ORDER BY (COALESCE(r.color, '') != '') DESC, r.position DESC LIMIT 1) as role_style_type,
        (SELECT r.style_colors FROM roles r JOIN user_roles ur ON ur.role_id = r.id WHERE ur.user_id = m.user_id ORDER BY (COALESCE(r.color, '') != '') DESC, r.position DESC LIMIT 1) as role_style_colors
      FROM messages m
      JOIN users u ON u.id = m.user_id
      LEFT JOIN display_name_overrides dno ON dno.user_id = m.user_id
      WHERE m.scheduled_at IS NOT NULL AND m.scheduled_at <= ?
    `).all(now);

    const clearStmt = db.prepare('UPDATE messages SET scheduled_at = NULL WHERE id = ?');

    for (const msg of due) {
      const nsfwTags = db.prepare('SELECT tag FROM message_nsfw_tags WHERE message_id = ?')
        .all(msg.id).map(r => r.tag);
      let attachments = [];
      try { if (msg.attachments) attachments = JSON.parse(msg.attachments); } catch {}

      const payload = {
        id: msg.id, channel_id: msg.channel_id, thread_id: msg.thread_id || null,
        user_id: msg.user_id, username: msg.username, avatar: msg.avatar || null,
        display_name: msg.display_name || null, content: decryptMessageContent(msg.content),
        edited: 0, created_at: msg.created_at, scheduled_at: null,
        role_color: msg.role_color || null,
        role_icon: msg.role_icon || null,
        role_style_type: msg.role_style_type || 'solid',
        role_style_colors: msg.role_style_colors || null,
        attachment_url: msg.attachment_url, attachments,
        nsfw_tags: nsfwTags, message_type: msg.message_type || 'user',
        embeds_enabled: msg.embeds_enabled, voice_expires_at: msg.voice_expires_at ?? null,
      };

      clearStmt.run(msg.id);

      if (msg.thread_id) {
        ioInstance.to(`thread:${msg.thread_id}`).emit('message:new', payload);
        emitThreadActivity(payload);
      }
      else ioInstance.to(msg.channel_id).emit('message:new', payload);
    }
    if (due.length > 0) pteroLog(`[CatRealm] Published ${due.length} scheduled message(s)`);
  } catch (err) {
    pteroLog(`[CatRealm] Scheduled publish error: ${err}`);
  }
}, 30_000);

let ioInstance = null;

function collectMessageAttachmentUrls(message) {
  const urls = new Set();
  if (typeof message?.attachment_url === 'string' && message.attachment_url.startsWith('/ugc/images/')) {
    urls.add(message.attachment_url);
  }
  if (typeof message?.attachments === 'string' && message.attachments.trim()) {
    try {
      const attachments = JSON.parse(message.attachments);
      if (Array.isArray(attachments)) {
        for (const att of attachments) {
          if (typeof att?.url === 'string' && att.url.startsWith('/ugc/images/')) {
            urls.add(att.url);
          }
          const thumbnailUrl = att?.thumbnailUrl || att?.thumbnail_url;
          if (typeof thumbnailUrl === 'string' && thumbnailUrl.startsWith('/ugc/images/')) {
            urls.add(thumbnailUrl);
          }
        }
      }
    } catch {}
  }
  return Array.from(urls);
}

function unlinkUgcImageIfUnreferenced(attachmentUrl) {
  if (!attachmentUrl || !attachmentUrl.startsWith('/ugc/images/')) return;
  const refByAttachment = db.prepare(
    'SELECT COUNT(*) AS c FROM messages WHERE attachment_url = ?'
  ).get(attachmentUrl).c;
  const refByAttachments = db.prepare(
    'SELECT COUNT(*) AS c FROM messages WHERE attachments LIKE ?'
  ).get(`%${attachmentUrl}%`).c;
  if (refByAttachment > 0 || refByAttachments > 0) return;

  const baseDir = process.env.UGC_IMAGES_DIR || path.join(__dirname, '../../data/ugc/images');
  const filePath = resolveUploadForDeletion(baseDir, attachmentUrl);
  if (!filePath) return;
  try {
    fs.rmSync(filePath, { force: true });
  } catch {}
}

// Tells the whole channel that a thread or forum post has a new message. The
// message itself only goes to sockets with that thread open, so this is what lets
// everyone else show an unread badge, notify, and re-sort forum posts.
function emitThreadActivity(message) {
  try {
    const activity = recordThreadActivity(db, message);
    if (activity && ioInstance) ioInstance.to(activity.channelId).emit('thread:activity', activity);
  } catch (err) {
    pteroLog(`[CatRealm] thread activity update failed: ${err.message}`);
  }
}

// Role styling, avatar and display name a message carries for its author.
function messageAuthorFields(userId) {
  const topRole = db.prepare(`
    SELECT r.icon FROM roles r JOIN user_roles ur ON ur.role_id = r.id
    WHERE ur.user_id = ? ORDER BY r.position DESC LIMIT 1
  `).get(userId);
  const colorRole = db.prepare(COLOR_ROLE_SQL).get(userId);
  const userInfo = db.prepare(`
    SELECT u.avatar, COALESCE(dno.display_name, u.display_name) as display_name
    FROM users u LEFT JOIN display_name_overrides dno ON dno.user_id = u.id
    WHERE u.id = ?
  `).get(userId);
  return {
    role_color: colorRole?.color || null,
    role_icon: topRole?.icon || null,
    role_style_type: colorRole?.style_type || 'solid',
    role_style_colors: colorRole?.style_colors || null,
    avatar: userInfo?.avatar || null,
    display_name: userInfo?.display_name || null,
  };
}

// @mention push relay — only runs if CENTRAL_SERVER_URL + PUSH_RELAY_SECRET configured.
// `bot` is the sending bot, if any: it needs each user's "mentions" consent to ping them.
function relayMentions({ authorId, authorUsername, authorAvatar, bot = null, channelId, messageId, createdAt, content }) {
  if (!content || !content.includes('@')) return;
  void (async () => {
    try {
      const allMembers = db.prepare('SELECT id, username, central_id FROM users').all();
      const mentioned = allMembers.filter((m) => {
        if (m.id === authorId) return false;
        const isMentioned = (
          new RegExp(`(^|\\s)@${escapeRegex(m.username)}(\\b|$)`, 'i').test(content) ||
          new RegExp(`(^|\\s)@${escapeRegex(m.id)}(\\b|$)`, 'i').test(content) ||
          content.includes(`<@${m.id}>`)
        );
        if (!isMentioned) return false;
        return !(bot && !botHasScope(db, bot.id, m.id, BOT_SCOPES.MENTIONS));
      });
      if (mentioned.length === 0) return;
      const ch = db.prepare('SELECT name FROM channels WHERE id = ?').get(channelId);
      const shared = {
        channelId, channelName: ch?.name ?? channelId, senderUsername: authorUsername,
        senderAvatarUrl: authorAvatar || null, contentPreview: content,
      };
      const signedRelayRecipients = await relayMentionNotifications({
        ...shared, recipientLocalUserIds: mentioned.map((m) => m.id), messageId, messageCreatedAt: createdAt,
        // Central always records the mention; it only uses this to decide on the phone push.
        activeLocalUserIds: mentioned.filter((m) => isUserForegrounded(m.id)).map((m) => m.id),
      });
      // Use central_id when available — the central push server indexes tokens by
      // central user ID, not the local UUID the self-hosted server assigns.
      await relayMentionPush({
        ...shared,
        recipientUserIds: mentioned.filter((m) => !signedRelayRecipients.has(m.id)).map((m) => m.central_id || m.id),
      });
    } catch (err) {
      pteroLog(`[PushRelay] Mention detection error: ${err.message}`);
    }
  })();
}

function emitMessage(channelId, message) {
  if (!ioInstance) return;
  ioInstance.to(channelId).emit('message:new', message);
}

function emitServerInfoUpdate(info) {
  if (!ioInstance) return;
  ioInstance.emit('server:info', info);
}

// Ack status for socket actions, derived from the legacy `error` strings so
// both channels stay in sync.
function socketErrorStatus(error) {
  if (/rate limit|slowmode/i.test(error)) return 'rate_limited';
  if (/not found/i.test(error)) return 'not_found';
  if (/^(missing permission|not allowed|cannot )/i.test(error)) return 'denied';
  return 'invalid';
}

function emitPermissionsChanged() {
  if (!ioInstance) return;
  for (const [, socket] of ioInstance.sockets.sockets) {
    if (!socket.authUser?.id) continue;
    const dbUser = db.prepare('SELECT id, username, role, is_owner FROM users WHERE id = ?').get(socket.authUser.id);
    if (!dbUser) continue;
    const authUser = {
      ...socket.authUser,
      ...dbUser,
      is_owner: dbUser.is_owner ? 1 : 0,
      permissions: computePermissionsForUser(dbUser.id, dbUser.role, dbUser.is_owner, db),
      permission_keys: computePermissionKeysForUser(dbUser.id, dbUser.role, dbUser.is_owner, db),
    };
    const { user, session } = applyRoleViewToUser(authUser, db);
    socket.authUser = authUser;
    socket.user = user;
    socket.viewAsRole = session;
  }
  refreshAllOnlineRoleMetadata();
  ioInstance.emit('permissions:changed');
  broadcastChannelUpdate();
}

function emitServerImportStatus(status, data) {
  if (!ioInstance) return;
  ioInstance.emit('server:import:status', { status, ...data });
}

// Realm-wide state events (role/member changes) for clients and bots.
function emitServerEvent(event, payload) {
  ioInstance?.emit(event, payload);
}

function kickUserFromServer(userId, payload = {}) {
  if (!ioInstance || !userId) return 0;
  const entry = onlineUsers.get(userId);
  if (!entry?.sockets?.size) return 0;
  let count = 0;
  for (const socketId of Array.from(entry.sockets)) {
    const socket = ioInstance.sockets.sockets.get(socketId);
    if (!socket) continue;
    try {
      socket.emit('server:kicked', { removeServer: true, ...payload });
    } catch (_err) {
      // Best-effort notify before disconnect.
    }
    socket.disconnect(true);
    count += 1;
  }
  return count;
}

function detectExternalExpressionUsage(text) {
  if (typeof text !== 'string' || !text.includes(':')) {
    return { usesExternalEmote: false, usesExternalSticker: false };
  }
  let usesExternalEmote = false;
  let usesExternalSticker = false;
  let serverOrigin = null;
  try { serverOrigin = new URL(process.env.SERVER_URL).origin; } catch (_err) {}
  COMPACT_EXTERNAL_TOKEN_REGEX.lastIndex = 0;
  for (const match of text.matchAll(COMPACT_EXTERNAL_TOKEN_REGEX)) {
    let tokenOrigin = null;
    try { tokenOrigin = new URL(match[1]).origin; } catch (_err) {}
    if (serverOrigin && tokenOrigin === serverOrigin) continue;
    if (match?.[2] === 'sticker') usesExternalSticker = true;
    else usesExternalEmote = true;
    if (usesExternalEmote && usesExternalSticker) break;
  }
  COMPACT_OWNER_TOKEN_REGEX.lastIndex = 0;
  for (const match of text.matchAll(COMPACT_OWNER_TOKEN_REGEX)) {
    if (match?.[1] === 'sticker') usesExternalSticker = true;
    else usesExternalEmote = true;
    if (usesExternalEmote && usesExternalSticker) break;
  }
  return { usesExternalEmote, usesExternalSticker };
}

// Helper function to filter channels based on user's NSFW preferences
function filterChannelsForUser(user, channels) {
  const canManageNsfwChannels = hasPermission(user, PERMISSIONS.MANAGE_CHANNELS);
  if (!canManageNsfwChannels) {
    let allowNsfw = false;
    const prefs = db.prepare('SELECT * FROM user_content_social_prefs WHERE user_id = ?').get(user.id);
    if (prefs) {
      try {
        const parsed = JSON.parse(prefs.preferences);
        allowNsfw = parsed?.allowNsfw === true;
      } catch (_err) {
        // Keep secure default for malformed preferences.
        allowNsfw = false;
      }
    }
    const visibleChannels = [];
    for (const ch of channels) {
      if (!hasChannelPermission(user, ch.id, PERMISSIONS.VIEW_CHANNELS, db)) continue;
      if (!allowNsfw && ch.nsfw) continue;
      visibleChannels.push({
        ...ch,
        effective_permissions: computeUserChannelPermissions(user, ch.id, db),
        effective_permission_keys: computeUserChannelPermissionKeys(user, ch.id, db),
      });
    }
    return visibleChannels;
  }
  return channels
    .filter((ch) => hasChannelPermission(user, ch.id, PERMISSIONS.VIEW_CHANNELS, db))
    .map((ch) => ({
      ...ch,
      effective_permissions: computeUserChannelPermissions(user, ch.id, db),
      effective_permission_keys: computeUserChannelPermissionKeys(user, ch.id, db),
    }));
}

function canSendToChannel(user, channelId, channelType, threadId) {
  // Tracker and board channels hold issues/cards, not chat messages.
  if (channelType === 'tracker' || channelType === 'board') return false;
  if (threadId) return hasChannelPermission(user, channelId, PERMISSIONS.SEND_MESSAGES_IN_THREADS, db);
  if (channelType === 'forum') return hasChannelPermission(user, channelId, PERMISSIONS.SEND_MESSAGES_IN_POSTS, db);
  return hasChannelPermission(user, channelId, PERMISSIONS.SEND_MESSAGES, db);
}

function canReadChannelHistory(user, channelId) {
  return hasChannelPermission(user, channelId, PERMISSIONS.READ_CHAT_HISTORY, db);
}

function setupSocketHandlers(io) {
  ioInstance = io;

  // ── Auth middleware for sockets ──────────────────────────────────────────────
  io.use((socket, next) => {
    const token = socket.handshake.auth?.token;
    if (!token) return next(new Error('No token'));
    if (isBotToken(token)) {
      try {
        const { bot } = resolveBotToken(db, token);
        const dbUser = db.prepare('SELECT id, username, role, is_owner, is_member, is_bot FROM users WHERE id = ?').get(bot.user_id);
        if (!dbUser) return next(new Error('Invalid token'));
        if (Number(dbUser.is_member ?? 1) !== 1) return next(new Error('Removed from server'));
        const authUser = {
          id: dbUser.id,
          username: dbUser.username,
          role: dbUser.role,
          is_owner: 0,
          is_bot: 1,
          account_type: 'bot',
          permissions: computePermissionsForUser(dbUser.id, dbUser.role, dbUser.is_owner, db),
          permission_keys: computePermissionKeysForUser(dbUser.id, dbUser.role, dbUser.is_owner, db),
        };
        socket.authUser = authUser;
        socket.user = authUser;
        socket.bot = bot;
        return next();
      } catch (err) {
        return next(new Error(err.message || 'Invalid bot token'));
      }
    }
    try {
      const payload = jwt.verify(token, JWT_SECRET);
      if (payload.type === 'central' || payload.type === 'realm_assertion') {
        return next(new Error('Exchange a scoped Realm assertion first'));
      }
      const authUntil = payload.account_type === 'central' ? centralAuthUntil(payload) : null;
      if (payload.account_type === 'central' && !authUntil) return next(new Error('Central Realm authorization expired'));
      const row = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.id);
      if (!row) return next(new Error('Invalid token'));
      if (payload.account_type !== 'central') {
        const localFallback = payload.local_fallback === true;
        const enrolledForFallback = !!row.central_id && row.account_type === 'central'
          && ((row.local_auth_method === 'password' && !!row.password)
            || (row.local_auth_method === 'totp' && !!row.local_totp_secret));
        if ((localFallback && !enrolledForFallback)
          || (!localFallback && row.account_type === 'central')
          || (SERVER_MODE === 'central_only' && !localFallback)
          || Number(payload.local_auth_version ?? 0) !== Number(row.local_auth_version ?? 0)) {
          return next(new Error('Local Realm session expired'));
        }
      }
      const dbUser = {
        id: row.id, username: row.username, role: row.role,
        is_owner: row.is_owner, is_member: row.is_member,
      };
      if (db.prepare('SELECT 1 FROM bans WHERE user_id = ?').get(dbUser.id)) {
        return next(new Error('Banned from server'));
      }
      if (Number(dbUser.is_member ?? 1) !== 1) return next(new Error('Removed from server'));
      const authUser = {
        ...payload,
        ...(authUntil ? { central_auth_until: authUntil } : {}),
        id: dbUser.id,
        username: dbUser.username,
        role: dbUser.role,
        is_owner: dbUser.is_owner ? 1 : 0,
        permissions: computePermissionsForUser(dbUser.id, dbUser.role, dbUser.is_owner, db),
        permission_keys: computePermissionKeysForUser(dbUser.id, dbUser.role, dbUser.is_owner, db),
      };
      const { user, session } = applyRoleViewToUser(authUser, db);
      socket.authUser = authUser;
      socket.user = user;
      socket.viewAsRole = session;
      next();
    } catch {
      next(new Error('Invalid token'));
    }
  });

  io.on('connection', (socket) => {
    let user = socket.user;
    let authUser = socket.authUser || socket.user;
    if (authUser.account_type === 'central') {
      disconnectCentralSocketAtExpiry(socket, authUser.central_auth_until);
    }
    // Permission changes replace socket.user; handlers must read that fresh
    // identity, including when an administrator enters/exits role preview.
    socket.use((_packet, next) => {
      user = socket.user;
      authUser = socket.authUser || socket.user;
      next();
    });
    pteroLog(`[CatRealm] ${authUser.username} connected`);

    // Register as online
    const clientType = socket.handshake.auth?.clientType === 'mobile' ? 'mobile' : 'desktop';
    socket.clientType = clientType;

    // Desktop defaults to foreground; central desktop clients can later mark background
    // Realm sockets inactive via client:background. Mobile defaults to background until it
    // reports otherwise from AppState.
    if (clientType !== 'mobile') socketForeground.add(socket.id);

    socket.on('client:foreground', () => { socketForeground.add(socket.id); });
    socket.on('client:background', () => { socketForeground.delete(socket.id); });

    const existingEntry = onlineUsers.get(authUser.id);
    if (existingEntry) {
      existingEntry.sockets.add(socket.id);
      existingEntry.clientSockets.set(socket.id, clientType);
      existingEntry.lastActivityAt = Date.now();
      // Reconnect wakes a sleeping user (e.g. mobile reopening app)
      if (existingEntry.status === 'sleeping') {
        existingEntry.status = 'online';
        db.prepare('UPDATE users SET status = ? WHERE id = ?').run('online', authUser.id);
      }
    } else {
      const topRole = db.prepare(`
        SELECT r.color, r.hoist, r.icon, r.name, r.position, r.style_type, r.style_colors FROM roles r
        JOIN user_roles ur ON ur.role_id = r.id
        WHERE ur.user_id = ?
        ORDER BY r.position DESC
        LIMIT 1
      `).get(authUser.id);
      const colorRole = db.prepare(COLOR_ROLE_SQL).get(authUser.id);
      const userRow = db.prepare(`
        SELECT u.avatar, u.status, u.display_name, u.custom_status_text, u.activity_type, u.activity_text, u.activity_started_at, u.account_type,
          COALESCE(dno.display_name, u.display_name) as effective_display_name
        FROM users u
        LEFT JOIN display_name_overrides dno ON dno.user_id = u.id
        WHERE u.id = ?
      `).get(authUser.id);
      const accountType = userRow?.account_type || (authUser.is_bot ? 'bot' : 'local');
      const storedStatus = userRow?.status || 'online';
      const presenceStatus = accountType === 'bot' && storedStatus === 'sleeping' ? 'online' : storedStatus;
      if (accountType === 'bot' && storedStatus === 'sleeping') {
        db.prepare('UPDATE users SET status = ? WHERE id = ?').run('online', authUser.id);
      }

      onlineUsers.set(authUser.id, {
        username: authUser.username,
        role: authUser.role,
        is_owner: authUser.is_owner ? 1 : 0,
        is_bot: authUser.is_bot ? 1 : 0,
        role_color: colorRole?.color || null,
        role_hoist: topRole?.hoist || 0,
        role_icon: topRole?.icon || null,
        role_name: topRole?.name || null,
        role_position: topRole?.position || 0,
        role_style_type: colorRole?.style_type || 'solid',
        role_style_colors: colorRole?.style_colors || null,
        avatar: userRow?.avatar || null,
        status: presenceStatus,
        display_name: userRow?.effective_display_name || null,
        custom_status_text: userRow?.custom_status_text || null,
        activity_type: userRow?.activity_type || null,
        activity_text: userRow?.activity_text || null,
        activity_started_at: userRow?.activity_started_at || null,
        account_type: accountType,
        verified: authUser.verified || false,
        lastActivityAt: Date.now(),
        sockets: new Set([socket.id]),
        clientSockets: new Map([[socket.id, clientType]]),
      });
    }
    io.emit('presence:update', buildOnlineList());

    // Join channel rooms based on user's NSFW preferences and send channel list
    const allChannels = db.prepare('SELECT * FROM channels ORDER BY position').all();
    const userChannels = filterChannelsForUser(user, allChannels);
    for (const ch of userChannels) {
      if (canReadChannelHistory(user, ch.id)) socket.join(ch.id);
    }

    // Send initial data to the newly connected client
    socket.emit('channel:list', userChannels);

    // Send categories
    const categories = db.prepare('SELECT * FROM categories ORDER BY position').all();
    socket.emit('category:list', categories);

    // Send current theater room states so sidebar shows occupants immediately
    for (const [chId, room] of theaterRooms.entries()) {
      socket.emit('theater:room-users', {
        channelId: chId,
        users: Array.from(room.values()).map((e) => e.user),
        startedAt: theaterRoomStartedAt.get(chId) ?? null,
      });
    }

    // Send server info
    const { getSetting } = require('../settings');
    const serverName = getSetting('server_name', process.env.SERVER_NAME || 'CatRealm Server');
    const serverDescription = getSetting('server_description', process.env.SERVER_DESCRIPTION || '');
    const mode = process.env.SERVER_MODE || 'decentralized';
    const registrationOpen = getSetting('registration_open', process.env.REGISTRATION_OPEN !== 'false' ? 'true' : 'false');
    const mentionAlias = getSetting('mention_alias', '@everyone');
    const serverIcon = getSetting('server_icon', null);
    const serverBanner = getSetting('server_banner', null);
    const welcomeBoardEnabled = getSetting('welcome_board_enabled', '0') === '1';
    socket.emit('server:info', {
      name: serverName,
      description: serverDescription,
      mode,
      registrationOpen: registrationOpen === 'true',
      mentionAlias,
      defaultRoleName: db.prepare('SELECT name FROM roles WHERE is_default = 1').get()?.name || null,
      serverIcon,
      serverBanner,
      welcomeBoardEnabled,
    });

    socket.on('media:v1:capabilities', (ack) => {
      if (typeof ack === 'function') ack({ ok: true, capability: getMediaCapability(getSelfHostMediaContexts()) });
    });

    socket.on('media:v1:token', async ({ context, channelId, preferredRegion } = {}, ack) => {
      const result = await createSelfHostMediaSessionWithFallback({ context, channelId, user, preferredRegion });
      if (typeof ack === 'function') {
        ack(result.ok ? result : { ok: false, error: result.error, capability: getMediaCapability(getSelfHostMediaContexts()) });
      }
    });

    // ── Voice: join/leave/presence ────────────────────────────────────────────────
    socket.on('voice:region:result', ({ channelId, generation, ok } = {}) => {
      if (typeof channelId !== 'string' || typeof generation !== 'string') return;
      handleVoiceRegionResult(channelId, user.id, { generation, ok });
    });

    socket.on('voice:join', ({ channelId, muted = false, deafened = false, preferredRegion, regionSwitchVersion }, ack) => {
      if (!channelId) {
        if (typeof ack === 'function') ack({ ok: false, channelId, error: 'Missing channel' });
        return socket.emit('voice:join:failed', { channelId, error: 'Missing channel' });
      }
      const channel = db.prepare('SELECT id, type FROM channels WHERE id = ?').get(channelId);
      if (!channel) {
        if (typeof ack === 'function') ack({ ok: false, channelId, error: 'Channel not found' });
        return socket.emit('voice:join:failed', { channelId, error: 'Channel not found' });
      }
      if (channel.type !== 'voice') {
        if (typeof ack === 'function') ack({ ok: false, channelId, error: 'Not a voice channel' });
        return socket.emit('voice:join:failed', { channelId, error: 'Not a voice channel' });
      }
      if (!hasChannelPermission(user, channelId, PERMISSIONS.VIEW_CHANNELS, db)) {
        const error = 'Missing permission: view_channels';
        if (typeof ack === 'function') ack({ ok: false, channelId, error });
        return socket.emit('voice:join:failed', { channelId, error });
      }
      if (!hasChannelPermission(user, channelId, PERMISSIONS.CONNECT_TO_VOICE, db)) {
        const error = 'Missing permission: connect_to_voice';
        if (typeof ack === 'function') ack({ ok: false, channelId, error });
        return socket.emit('voice:join:failed', { channelId, error });
      }
      const canUseVoiceActivity = hasChannelPermission(user, channelId, PERMISSIONS.USE_VOICE_ACTIVITY, db);
      const canUsePushToTalk = hasChannelPermission(user, channelId, PERMISSIONS.USE_PUSH_TO_TALK, db);
      if (!canUseVoiceActivity && !canUsePushToTalk) {
        muted = true;
      }

      // Check user limit
      const channelSettings = db.prepare('SELECT user_limit FROM channel_settings WHERE channel_id = ?').get(channelId);
      if (channelSettings && channelSettings.user_limit > 0) {
        const room = voiceRooms.get(channelId);
        const currentSize = room ? room.size : 0;
        // Don't count if user is already in the room (reconnection case)
        const isReconnect = room && room.has(user.id);
        if (!isReconnect && currentSize >= channelSettings.user_limit) {
          const error = `Channel full (${currentSize}/${channelSettings.user_limit})`;
          if (typeof ack === 'function') ack({ ok: false, channelId, error });
          return socket.emit('voice:join:failed', { channelId, error });
        }
      }

      const capability = getMediaCapability(getSelfHostMediaContexts());
      const centralVoiceAssignment = !capability.enabled && capability.liveKitFallbackContexts?.includes('voice')
        ? assignVoiceRegion(channelId, preferredRegion) : null;

      clearPendingVoiceDisconnect(user.id);
      pteroLog(`[CatRealm] ${authUser.username} join voice ${channelId}`);
      if (socket.currentVoiceChannel && socket.currentVoiceChannel !== channelId) {
        leaveVoiceRoom(io, socket, socket.currentVoiceChannel, user.id);
      }

      const online = onlineUsers.get(user.id);
      const voiceUser = {
        id: user.id,
        username: online?.display_name || authUser.display_name || authUser.username,
        role: authUser.role,
        isOwner: !!authUser.is_owner,
        roleColor: online?.role_color || null,
        avatar: online?.avatar || null,
        status: online?.status || 'online',
        accountType: online?.account_type || 'local',
        muted: !!muted,
        deafened: !!deafened,
      };

      let room = voiceRooms.get(channelId);
      if (!room) {
        room = new Map();
        voiceRooms.set(channelId, room);
      }
      if (!voiceRoomStartedAt.has(channelId) || room.size === 0) {
        voiceRoomStartedAt.set(channelId, Date.now());
      }
      const existingInTargetRoom = room.get(user.id);
      const replacedExistingSession = !!existingInTargetRoom && existingInTargetRoom.socketId !== socket.id;

      // Enforce one active voice session per account across all clients/devices.
      for (const [otherChannelId, otherRoom] of voiceRooms.entries()) {
        if (otherChannelId === channelId) continue;
        const otherEntry = otherRoom.get(user.id);
        if (!otherEntry || otherEntry.socketId === socket.id) continue;
        const otherSocket = io.sockets.sockets.get(otherEntry.socketId);
        if (otherSocket) {
          otherSocket.emit('voice:force-disconnect', {
            channelId: otherChannelId,
            reason: 'duplicate_client',
            message: 'Meow! You were disconnected because you connected on a different cat client!',
          });
          leaveVoiceRoom(io, otherSocket, otherChannelId, user.id);
        } else {
          otherRoom.delete(user.id);
          if (otherRoom.size === 0) {
            voiceRooms.delete(otherChannelId);
            voiceRoomStartedAt.delete(otherChannelId);
            markVoiceEmpty(otherChannelId);
            emitVoiceRoomCount(io, otherChannelId);
            io.emit('voice:room-sync', { channelId: otherChannelId, users: [], startedAt: null });
          } else {
            io.to(`voice:${otherChannelId}`).emit('voice:user-left', { channelId: otherChannelId, userId: user.id });
            emitVoiceRoomCount(io, otherChannelId);
            emitVoiceRoomSync(io, otherChannelId);
          }
        }
      }

      if (replacedExistingSession) {
        const previousSocket = io.sockets.sockets.get(existingInTargetRoom.socketId);
        if (previousSocket) {
          previousSocket.emit('voice:force-disconnect', {
            channelId,
            reason: 'duplicate_client',
            message: 'Meow! You were disconnected because you connected on a different cat client!',
          });
          previousSocket.leave(`voice:${channelId}`);
          if (previousSocket.currentVoiceChannel === channelId) {
            previousSocket.currentVoiceChannel = null;
          }
        }
      }
      setVoiceLiveState(io, channelId, user.id, false);
      room.set(user.id, { socketId: socket.id, muted: !!muted, deafened: !!deafened,
        regionSwitchVersion: regionSwitchVersion === 1 ? 1 : 0, user: voiceUser });
      if (centralVoiceAssignment) markVoiceOccupied(channelId);
      socket.currentVoiceChannel = channelId;
      socket.join(`voice:${channelId}`);

      const payload = {
        channelId,
        users: Array.from(room.values()).map((entry) => entry.user),
        liveUserIds: getVoiceLiveUserIds(channelId),
        startedAt: voiceRoomStartedAt.get(channelId) ?? Date.now(),
        you: user.id,
        ...(centralVoiceAssignment ? { region: centralVoiceAssignment.region } : {}),
      };
      socket.emit('voice:users', payload);
      socket.emit('voice:join:ok', payload);
      if (typeof ack === 'function') {
        ack({ ok: true, ...payload });
      }
      if (!replacedExistingSession) {
        socket.to(`voice:${channelId}`).emit('voice:user-joined', { channelId, user: voiceUser });
      }
      emitVoiceRoomCount(io, channelId);
      emitVoiceRoomSync(io, channelId);
    });

    socket.on('voice:ping', (ack) => {
      if (typeof ack === 'function') ack({ ok: true, ts: Date.now() });
    });

    socket.on('voice:leave', ({ channelId }) => {
      if (!channelId) return;
      clearPendingVoiceDisconnect(user.id);
      leaveVoiceRoom(io, socket, channelId, user.id);
    });

    socket.on('voice:rooms:get', (ack) => {
      if (typeof ack !== 'function') return;
      ack({ rooms: buildVoiceRoomCounts() });
    });

    socket.on('voice:live-state', ({ channelId, live }, ack) => {
      if (!channelId) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing channelId' });
        return;
      }
      const room = voiceRooms.get(channelId);
      if (!room || !room.has(user.id)) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Not in voice room' });
        return;
      }
      if (live) {
        const canSendVideo = hasChannelPermission(user, channelId, PERMISSIONS.SCREENSHARE, db)
          || hasChannelPermission(user, channelId, PERMISSIONS.CAMERA, db);
        if (!canSendVideo) {
          if (typeof ack === 'function') ack({ ok: false, error: 'Missing permission: screenshare_or_camera' });
          return;
        }
      }
      setVoiceLiveState(io, channelId, user.id, !!live);
      if (typeof ack === 'function') ack({ ok: true, channelId, live: !!live });
    });

    socket.on('theater:rooms:get', (ack) => {
      if (typeof ack !== 'function') return;
      const rooms = Array.from(theaterRooms.entries()).map(([channelId, room]) => ({
        channelId,
        users: Array.from(room.values()).map((e) => e.user),
        startedAt: theaterRoomStartedAt.get(channelId) ?? null,
      }));
      ack({ rooms });
    });

    socket.on('voice:state', ({ channelId, muted, deafened }) => {
      if (!channelId) return;
      const room = voiceRooms.get(channelId);
      if (!room) return;
      const entry = room.get(user.id);
      if (!entry) return;
      if (!muted) {
        const canUseVoiceActivity = hasChannelPermission(user, channelId, PERMISSIONS.USE_VOICE_ACTIVITY, db);
        const canUsePushToTalk = hasChannelPermission(user, channelId, PERMISSIONS.USE_PUSH_TO_TALK, db);
        if (!canUseVoiceActivity && !canUsePushToTalk) {
          muted = true;
        }
      }
      entry.muted = !!muted;
      entry.deafened = !!deafened;
      entry.user.muted = !!muted;
      entry.user.deafened = !!deafened;
      room.set(user.id, entry);
      io.to(`voice:${channelId}`).emit('voice:user-state', {
        channelId,
        userId: user.id,
        muted: !!muted,
        deafened: !!deafened,
      });
      io.to(`voice:${channelId}`).emit('voice:sync', {
        channelId,
        users: Array.from(room.values()).map((e) => e.user),
        liveUserIds: getVoiceLiveUserIds(channelId),
      });
      emitVoiceRoomSync(io, channelId);
    });

    socket.on('voice:mod:state', ({ channelId, userId, muted, deafened }, ack) => {
      if (!channelId || !userId) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing channelId or userId' });
        return;
      }
      const room = voiceRooms.get(channelId);
      if (!room) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Voice room not found' });
        return;
      }
      const entry = room.get(userId);
      if (!entry) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Member is not in this voice channel' });
        return;
      }

      const nextMuted = typeof muted === 'boolean' ? muted : entry.muted;
      const nextDeafened = typeof deafened === 'boolean' ? deafened : entry.deafened;
      if (nextMuted === entry.muted && nextDeafened === entry.deafened) {
        if (typeof ack === 'function') ack({ ok: true, unchanged: true });
        return;
      }

      if (nextMuted !== entry.muted && !hasChannelPermission(user, channelId, PERMISSIONS.SERVER_MUTE_MEMBERS, db)) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing permission: server_mute_members' });
        return;
      }
      if (nextDeafened !== entry.deafened && !hasChannelPermission(user, channelId, PERMISSIONS.SERVER_DEAFEN_MEMBERS, db)) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing permission: server_deafen_members' });
        return;
      }

      entry.muted = !!nextMuted;
      entry.deafened = !!nextDeafened;
      entry.user.muted = !!nextMuted;
      entry.user.deafened = !!nextDeafened;
      room.set(userId, entry);

      if (userId !== user.id) {
        logAuditAction(AUDIT_ACTIONS.MEMBER_VOICE_MUTE, user.id, {
          targetType: 'user',
          targetId: userId,
          channelId,
          details: { muted: !!nextMuted, deafened: !!nextDeafened },
        });
      }

      io.to(`voice:${channelId}`).emit('voice:user-state', {
        channelId,
        userId,
        muted: !!nextMuted,
        deafened: !!nextDeafened,
      });
      io.to(`voice:${channelId}`).emit('voice:sync', {
        channelId,
        users: Array.from(room.values()).map((e) => e.user),
        liveUserIds: getVoiceLiveUserIds(channelId),
      });
      emitVoiceRoomSync(io, channelId);
      if (typeof ack === 'function') ack({ ok: true });
    });

    socket.on('voice:mod:move', ({ fromChannelId, toChannelId, userId }, ack) => {
      if (!fromChannelId || !toChannelId || !userId) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing fromChannelId, toChannelId, or userId' });
        return;
      }
      if (fromChannelId === toChannelId) {
        if (typeof ack === 'function') ack({ ok: true, unchanged: true });
        return;
      }

      const fromChannel = db.prepare('SELECT id, type FROM channels WHERE id = ?').get(fromChannelId);
      const toChannel = db.prepare('SELECT id, type FROM channels WHERE id = ?').get(toChannelId);
      if (!fromChannel || !toChannel || fromChannel.type !== 'voice' || toChannel.type !== 'voice') {
        if (typeof ack === 'function') ack({ ok: false, error: 'Invalid voice channel target' });
        return;
      }
      if (!hasChannelPermission(user, fromChannelId, PERMISSIONS.MOVE_VOICE_MEMBERS, db) || !hasChannelPermission(user, toChannelId, PERMISSIONS.MOVE_VOICE_MEMBERS, db)) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing permission: move_voice_members' });
        return;
      }

      const fromRoom = voiceRooms.get(fromChannelId);
      if (!fromRoom) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Source voice room not found' });
        return;
      }
      const sourceEntry = fromRoom.get(userId);
      if (!sourceEntry) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Member is not in the source voice channel' });
        return;
      }
      const targetSocket = io.sockets.sockets.get(sourceEntry.socketId);
      if (!targetSocket) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Target client is no longer connected' });
        return;
      }

      const targetSettings = db.prepare('SELECT user_limit FROM channel_settings WHERE channel_id = ?').get(toChannelId);
      const existingTargetRoom = voiceRooms.get(toChannelId);
      const targetCount = existingTargetRoom ? existingTargetRoom.size : 0;
      const alreadyInTarget = !!existingTargetRoom?.has(userId);
      if (targetSettings && targetSettings.user_limit > 0 && !alreadyInTarget && targetCount >= targetSettings.user_limit) {
        if (typeof ack === 'function') ack({ ok: false, error: `Target voice channel is full (${targetCount}/${targetSettings.user_limit})` });
        return;
      }

      const online = onlineUsers.get(userId);
      const movedVoiceUser = {
        ...sourceEntry.user,
        username: online?.display_name || sourceEntry.user.username,
        roleColor: online?.role_color || sourceEntry.user.roleColor || null,
        avatar: online?.avatar || sourceEntry.user.avatar || null,
        status: online?.status || sourceEntry.user.status || 'online',
        muted: !!sourceEntry.muted,
        deafened: !!sourceEntry.deafened,
      };

      // `moved` lets clients play the moved sound instead of leave and join.
      leaveVoiceRoom(io, targetSocket, fromChannelId, userId, { moved: true });

      let targetRoom = voiceRooms.get(toChannelId);
      if (!targetRoom) {
        targetRoom = new Map();
        voiceRooms.set(toChannelId, targetRoom);
      }
      if (!voiceRoomStartedAt.has(toChannelId) || targetRoom.size === 0) {
        voiceRoomStartedAt.set(toChannelId, Date.now());
      }
      targetRoom.set(userId, {
        socketId: sourceEntry.socketId,
        muted: !!sourceEntry.muted,
        deafened: !!sourceEntry.deafened,
        regionSwitchVersion: sourceEntry.regionSwitchVersion || 0,
        user: movedVoiceUser,
      });
      const targetCapability = getMediaCapability(getSelfHostMediaContexts());
      if (!targetCapability.enabled && targetCapability.liveKitFallbackContexts?.includes('voice')) {
        assignVoiceRegion(toChannelId, null);
        markVoiceOccupied(toChannelId);
      }
      targetSocket.currentVoiceChannel = toChannelId;
      targetSocket.join(`voice:${toChannelId}`);

      const payload = {
        channelId: toChannelId,
        users: Array.from(targetRoom.values()).map((entry) => entry.user),
        startedAt: voiceRoomStartedAt.get(toChannelId) ?? Date.now(),
        you: userId,
      };
      targetSocket.emit('voice:users', payload);
      targetSocket.emit('voice:join:ok', { ...payload, moved: true });
      targetSocket.to(`voice:${toChannelId}`).emit('voice:user-joined', { channelId: toChannelId, user: movedVoiceUser, moved: true });
      emitVoiceRoomCount(io, toChannelId);
      emitVoiceRoomSync(io, toChannelId);
      if (userId !== user.id) {
        logAuditAction(AUDIT_ACTIONS.MEMBER_VOICE_MOVE, user.id, {
          targetType: 'user',
          targetId: userId,
          channelId: toChannelId,
          details: { from_channel_id: fromChannelId, to_channel_id: toChannelId },
        });
      }
      if (typeof ack === 'function') ack({ ok: true });
    });

    socket.on('voice:mod:disconnect', ({ channelId, userId }, ack) => {
      if (!channelId || !userId) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing channelId or userId' });
        return;
      }
      if (!hasChannelPermission(user, channelId, PERMISSIONS.MOVE_VOICE_MEMBERS, db)) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing permission: move_voice_members' });
        return;
      }
      const room = voiceRooms.get(channelId);
      if (!room) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Voice room not found' });
        return;
      }
      const entry = room.get(userId);
      if (!entry) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Member is not in this voice channel' });
        return;
      }
      const targetSocket = io.sockets.sockets.get(entry.socketId);
      if (!targetSocket) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Target client is no longer connected' });
        return;
      }
      leaveVoiceRoom(io, targetSocket, channelId, userId);
      targetSocket.emit('voice:force-disconnect', { channelId, reason: 'mod-disconnect', message: 'You were disconnected from voice by a moderator.' });
      if (userId !== user.id) {
        logAuditAction(AUDIT_ACTIONS.MEMBER_VOICE_DISCONNECT, user.id, {
          targetType: 'user',
          targetId: userId,
          channelId,
        });
      }
      if (typeof ack === 'function') ack({ ok: true });
    });

    // ── Theater ────────────────────────────────────────────────────────────────
    socket.on('theater:join', ({ channelId, voiceConnected } = {}, ack) => {
      if (!channelId) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing channelId' });
        return;
      }
      const channel = db.prepare('SELECT id, type FROM channels WHERE id = ?').get(channelId);
      if (!channel || channel.type !== 'theater') {
        if (typeof ack === 'function') ack({ ok: false, error: 'Not a theater channel' });
        return;
      }
      if (!hasChannelPermission(user, channelId, PERMISSIONS.VIEW_CHANNELS, db)) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing permission: view_channels' });
        return;
      }

      clearPendingTheaterDisconnect(user.id);
      const online = onlineUsers.get(user.id);
      const theaterUser = {
        id: user.id,
        username: online?.display_name || authUser.display_name || authUser.username,
        avatar: online?.avatar || null,
        accountType: authUser.account_type || 'local',
        clientType: socket.clientType,
        // Optional, cosmetic presence. Old clients do not report call state;
        // unknown must not be presented as a confirmed video-only viewer.
        ...(typeof voiceConnected === 'boolean' ? { voiceConnected } : {}),
        roleColor: online?.role_color || null,
        cameraEnabled: false,
        micEnabled: false,
        deafened: false,
        muted: true,
      };

      if (socket.currentTheaterChannel && socket.currentTheaterChannel !== channelId) {
        leaveTheaterRoom(io, socket, socket.currentTheaterChannel, user.id);
      }

      let room = theaterRooms.get(channelId);
      if (!room) {
        room = new Map();
        theaterRooms.set(channelId, room);
      }
      if (!theaterRoomStartedAt.has(channelId) || room.size === 0) {
        theaterRoomStartedAt.set(channelId, Date.now());
      }
      const existingInTargetRoom = room.get(user.id);
      const replacedExistingSession = !!existingInTargetRoom && existingInTargetRoom.socketId !== socket.id;

      for (const [otherChannelId, otherRoom] of theaterRooms.entries()) {
        if (otherChannelId === channelId) continue;
        const otherEntry = otherRoom.get(user.id);
        if (!otherEntry || otherEntry.socketId === socket.id) continue;
        const otherSocket = io.sockets.sockets.get(otherEntry.socketId);
        if (otherSocket) {
          leaveTheaterRoom(io, otherSocket, otherChannelId, user.id);
        } else {
          otherRoom.delete(user.id);
          emitTheaterRoomPresence(io, otherChannelId);
        }
      }

      if (replacedExistingSession) {
        const previousSocket = io.sockets.sockets.get(existingInTargetRoom.socketId);
        if (previousSocket) {
          previousSocket.leave(`theater:${channelId}`);
          if (previousSocket.currentTheaterChannel === channelId) {
            previousSocket.currentTheaterChannel = null;
          }
        }
      }

      room.set(user.id, { socketId: socket.id, user: theaterUser });
      socket.currentTheaterChannel = channelId;
      socket.join(`theater:${channelId}`);
      pteroLog(`[Theater] ${theaterUser.username} (${user.id}) joined channel ${channelId} — ${room.size} viewer(s)`);

      // Assign host if there is none or the current host is no longer in the room
      const hostCheck = db.prepare('SELECT host_user_id FROM theater_state WHERE channel_id = ?').get(channelId);
      if (!hostCheck?.host_user_id || !room.has(hostCheck.host_user_id)) {
        db.prepare(`
          INSERT INTO theater_state (channel_id, host_user_id, updated_at) VALUES (?, ?, unixepoch())
          ON CONFLICT(channel_id) DO UPDATE SET host_user_id = excluded.host_user_id
        `).run(channelId, user.id);
        io.to(`theater:${channelId}`).emit('theater:host-changed', { channelId, hostUserId: user.id });
        pteroLog(`[Theater] ${theaterUser.username} (${user.id}) assigned as host in channel ${channelId}`);
      }

      // Start sync interval if not running
      if (!theaterSyncIntervals.has(channelId)) {
        const interval = setInterval(() => {
          emitTheaterSync(io, channelId);
        }, 5000);
        theaterSyncIntervals.set(channelId, interval);
      }

      const queue = db.prepare(`
        SELECT tq.*, u.username as added_by_username
        FROM theater_queue tq LEFT JOIN users u ON u.id = tq.added_by
        WHERE tq.channel_id = ? ORDER BY tq.position ASC, tq.created_at ASC
      `).all(channelId);
      const state = buildTheaterPlaybackState(channelId);

      const payload = {
        ok: true,
        channelId,
        users: Array.from(room.values()).map((e) => e.user),
        queue,
        state: state || null,
        startedAt: theaterRoomStartedAt.get(channelId) ?? null,
        you: user.id,
      };
      if (typeof ack === 'function') ack(payload);
      socket.emit('theater:users', { channelId, users: payload.users, you: user.id, startedAt: payload.startedAt });
      if (!replacedExistingSession) {
        socket.to(`theater:${channelId}`).emit('theater:user-joined', { channelId, user: theaterUser });
      }
      emitTheaterRoomPresence(io, channelId);
    });

    socket.on('theater:leave', ({ channelId }) => {
      if (!channelId) return;
      clearPendingTheaterDisconnect(user.id);
      pteroLog(`[Theater] ${authUser.username || user.id} left channel ${channelId}`);
      leaveTheaterRoom(io, socket, channelId, user.id);
    });

    socket.on('theater:kick', ({ channelId, userId }) => {
      if (!channelId || !userId) return;
      if (!hasChannelPermission(user, channelId, PERMISSIONS.MANAGE_CHANNELS, db)) {
        socket.emit('error', 'Missing permission: manage_channels');
        return;
      }
      const room = theaterRooms.get(channelId);
      if (!room || !room.has(userId)) return;
      const entry = room.get(userId);
      const targetSocket = entry?.socketId ? io.sockets.sockets.get(entry.socketId) : null;
      if (targetSocket) {
        targetSocket.emit('theater:kicked', { channelId });
        leaveTheaterRoom(io, targetSocket, channelId, userId);
      } else {
        room.delete(userId);
        emitTheaterRoomPresence(io, channelId);
      }
      pteroLog(`[Theater] ${authUser.username || user.id} kicked ${userId} from channel ${channelId}`);
    });

    socket.on('theater:voice-state', (payload) => {
      const { channelId, voiceConnected } = payload ?? {};
      if (typeof channelId !== 'string' || typeof voiceConnected !== 'boolean') return;
      const entry = theaterRooms.get(channelId)?.get(user.id);
      // An old/replaced socket for the same account cannot alter this session.
      if (!entry || entry.socketId !== socket.id || socket.currentTheaterChannel !== channelId) return;
      if (entry.user.voiceConnected === voiceConnected) return;
      entry.user.voiceConnected = voiceConnected;
      if (!voiceConnected) {
        entry.user.micEnabled = false;
        entry.user.cameraEnabled = false;
        entry.user.deafened = false;
        entry.user.muted = true;
      }
      io.to(`theater:${channelId}`).emit('theater:user-state', {
        channelId, userId: user.id, voiceConnected,
        micEnabled: entry.user.micEnabled, cameraEnabled: entry.user.cameraEnabled,
        deafened: entry.user.deafened, muted: entry.user.muted,
      });
      emitTheaterRoomPresence(io, channelId);
    });

    socket.on('theater:camera-state', ({ channelId, cameraEnabled }) => {
      const room = theaterRooms.get(channelId);
      if (!room) return;
      const entry = room.get(user.id);
      if (!entry || entry.socketId !== socket.id || entry.user.voiceConnected === false) return;
      entry.user.cameraEnabled = !!cameraEnabled;
      io.to(`theater:${channelId}`).emit('theater:user-state', { channelId, userId: user.id, cameraEnabled: !!cameraEnabled });
      emitTheaterRoomPresence(io, channelId);
    });

    socket.on('theater:mic-state', ({ channelId, micEnabled }) => {
      const room = theaterRooms.get(channelId);
      if (!room) return;
      const entry = room.get(user.id);
      if (!entry || entry.socketId !== socket.id || entry.user.voiceConnected === false) return;
      entry.user.micEnabled = !!micEnabled;
      entry.user.muted = !entry.user.micEnabled || !!entry.user.deafened;
      io.to(`theater:${channelId}`).emit('theater:user-state', {
        channelId,
        userId: user.id,
        micEnabled: !!micEnabled,
        muted: entry.user.muted,
      });
      emitTheaterRoomPresence(io, channelId);
    });

    socket.on('theater:deafen-state', ({ channelId, deafened }) => {
      const room = theaterRooms.get(channelId);
      if (!room) return;
      const entry = room.get(user.id);
      if (!entry || entry.socketId !== socket.id || entry.user.voiceConnected === false) return;
      entry.user.deafened = !!deafened;
      entry.user.muted = !!deafened || !entry.user.micEnabled;
      io.to(`theater:${channelId}`).emit('theater:user-state', {
        channelId,
        userId: user.id,
        deafened: !!deafened,
        muted: entry.user.muted,
      });
      emitTheaterRoomPresence(io, channelId);
    });

    socket.on('theater:state', ({ channelId, playing, positionMs, currentItemId, durationMs }, ack) => {
      if (!channelId) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing channelId' });
        return;
      }
      // Permission check: must be PLAY_IN_THEATER or have MANAGE_CHANNELS, or be delegated host
      const canControl = (() => {
        if (user.is_owner || user.role === 'owner') return true;
        if (hasPermission(user, PERMISSIONS.MANAGE_CHANNELS)) return true;
        if (hasPermission(user, PERMISSIONS.ADMINISTRATOR)) return true;
        if (hasChannelPermission(user, channelId, PERMISSIONS.PLAY_IN_THEATER, db)) return true;
        const state = db.prepare('SELECT host_user_id FROM theater_state WHERE channel_id = ?').get(channelId);
        return state?.host_user_id === user.id;
      })();
      if (!canControl) {
        pteroLog(`[Theater] State change denied — ${authUser.username || user.id} lacks permission in channel ${channelId}`);
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing permission: play_in_theater' });
        return;
      }
      const stateParts = [];
      if (typeof playing === 'boolean') stateParts.push(playing ? 'play' : 'pause');
      if (typeof positionMs === 'number') stateParts.push(`seek ${Math.round(positionMs / 1000)}s`);
      if (currentItemId !== undefined) stateParts.push(`item → ${currentItemId || 'none'}`);
      if (typeof durationMs === 'number') stateParts.push(`duration ${Math.round(Math.max(0, durationMs) / 1000)}s`);
      pteroLog(`[Theater] State change by ${authUser.username || user.id} in channel ${channelId}: ${stateParts.join(', ') || 'no-op'}`);
      db.prepare(`
        INSERT INTO theater_state (channel_id, position_ms, duration_ms, playing, updated_at) VALUES (?, 0, 0, 0, unixepoch())
        ON CONFLICT(channel_id) DO NOTHING
      `).run(channelId);
      const fields = [];
      const values = [];
      const affectsPlaybackClock = typeof playing === 'boolean' || typeof positionMs === 'number' || currentItemId !== undefined;
      if (typeof playing === 'boolean') { fields.push('playing = ?'); values.push(playing ? 1 : 0); }
      if (typeof positionMs === 'number') { fields.push('position_ms = ?'); values.push(Math.max(0, positionMs)); }
      if (typeof durationMs === 'number') { fields.push('duration_ms = ?'); values.push(Math.max(0, durationMs)); }
      if (currentItemId !== undefined) {
        fields.push('current_item_id = ?');
        values.push(currentItemId || null);
      }
      if (affectsPlaybackClock) {
        fields.push('updated_at = unixepoch()');
        clearPendingTheaterAutoAdvance(channelId);
      }
      if (fields.length === 0) {
        if (typeof ack === 'function') ack({ ok: true });
        return;
      }
      values.push(channelId);
      db.prepare(`UPDATE theater_state SET ${fields.join(', ')} WHERE channel_id = ?`).run(...values);
      maybeAdvanceCompletedTheaterItem(channelId);
      emitTheaterSync(io, channelId, true);
      if (typeof ack === 'function') ack({ ok: true });
    });

    socket.on('theater:reaction', ({ channelId, emoji }) => {
      if (!channelId || !emoji || typeof emoji !== 'string') return;
      const room = theaterRooms.get(channelId);
      if (!room || !room.has(user.id)) return;

      // Check theater_reactions_enabled setting
      const settings = db.prepare('SELECT theater_reactions_enabled FROM channel_settings WHERE channel_id = ?').get(channelId);
      if (!settings?.theater_reactions_enabled) return;

      // Rate limit: max 3 per user per second
      const now = Date.now();
      let limit = theaterReactionLimits.get(user.id);
      if (!limit || now > limit.resetAt) {
        limit = { count: 0, resetAt: now + 1000 };
        theaterReactionLimits.set(user.id, limit);
      }
      if (limit.count >= 3) return;
      limit.count += 1;

      const online = onlineUsers.get(user.id);
      const username = online?.display_name || authUser.display_name || authUser.username;
      io.to(`theater:${channelId}`).emit('theater:reaction', {
        channelId,
        userId: user.id,
        username,
        emoji: emoji.slice(0, 8), // limit length
        at: now,
      });
    });

    socket.on('theater:host:grant', ({ channelId, userId }, ack) => {
      if (!channelId || !userId) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing channelId or userId' });
        return;
      }
      if (!hasPermission(user, PERMISSIONS.MANAGE_CHANNELS) && !hasPermission(user, PERMISSIONS.ADMINISTRATOR) && !(user.is_owner || user.role === 'owner')) {
        if (typeof ack === 'function') ack({ ok: false, error: 'Missing permission: manage_channels' });
        return;
      }
      const targetUser = db.prepare('SELECT username FROM users WHERE id = ?').get(userId);
      pteroLog(`[Theater] Host granted to ${targetUser?.username || userId} by ${authUser.username || user.id} in channel ${channelId}`);
      db.prepare(`
        INSERT INTO theater_state (channel_id, host_user_id, updated_at) VALUES (?, ?, unixepoch())
        ON CONFLICT(channel_id) DO UPDATE SET host_user_id = excluded.host_user_id
      `).run(channelId, userId);
      io.to(`theater:${channelId}`).emit('theater:host-changed', { channelId, hostUserId: userId });
      if (typeof ack === 'function') ack({ ok: true });
    });

    // ── Set active channel (for typing indicators only) ────────────────────────
    socket.on('channel:join', (channelId) => {
      const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(channelId);
      if (!channel) return socket.emit('error', 'Channel not found');
      if (!hasChannelPermission(user, channelId, PERMISSIONS.VIEW_CHANNELS, db)) {
        return socket.emit('error', 'Missing permission: view_channels');
      }
      socket.currentChannel = channelId;
    });

    socket.on('thread:join', (threadId) => {
      const thread = db.prepare('SELECT id, channel_id FROM threads WHERE id = ?').get(threadId);
      if (!thread) return socket.emit('error', 'Thread not found');
      if (!hasChannelPermission(user, thread.channel_id, PERMISSIONS.VIEW_CHANNELS, db)) {
        return socket.emit('error', 'Missing permission: view_channels');
      }
      if (!canReadChannelHistory(user, thread.channel_id)) {
        return socket.emit('error', 'Missing permission: read_chat_history');
      }
      socket.join(`thread:${threadId}`);
    });

    // ── Send a message ─────────────────────────────────────────────────────────
    socket.on('message:send', (payload, ack) => {
      const { channelId, content, attachment, attachments: attachmentsRaw, threadId, replyToId, forwardFromId,
        forwardMeta, nsfwTags, voice_expires_at, scheduled_at, client_nonce } =
        payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {};
      const reply = (payload) => { if (typeof ack === 'function') ack(payload); };
      const fail = (error) => { socket.emit('error', error); reply({ status: socketErrorStatus(error), error }); };
      touchActivity(user.id);
      // A retry of a send we already stored (its ack was lost to lag): answer with
      // the original instead of posting it twice. The handler is synchronous, so a
      // nonce is always recorded before the next event for it can be handled.
      const sendNonce = normalizeSendNonce(client_nonce);
      const priorSend = sendNonce ? lookupSentNonce(user.id, sendNonce) : null;
      if (priorSend) {
        if (priorSend.message) socket.emit('message:new', priorSend.message);
        return reply({ status: 'ok', messageId: priorSend.messageId, scheduled: priorSend.scheduled, duplicate: true });
      }
      if (!user.is_bot && getActiveTimeout(db, user.id)) {
        return fail('You are timed out from sending messages');
      }
      if (user.is_bot && !botEventAllowed(user.id)) {
        return fail('Bot rate limit exceeded — slow down');
      }
      if (typeof channelId !== 'string' || channelId.length > 128) return fail('Invalid channel');
      // Bound and copy client metadata before it reaches JSON.stringify or SQLite.
      const rawAttachments = Array.isArray(attachmentsRaw) && attachmentsRaw.length > 0
        ? attachmentsRaw : (attachment ? [attachment] : []);
      const normalizedAttachments = normalizeMessageAttachments(rawAttachments);
      if (normalizedAttachments.error) return fail(normalizedAttachments.error);
      const attachmentsArray = normalizedAttachments.attachments;
      const hasText = typeof content === 'string' && content.trim().length > 0;
      const hasAttachment = attachmentsArray.length > 0;
      let safetyRestricted = false;
      try {
        safetyRestricted = !!db.prepare(`SELECT 1 FROM safety_restrictions WHERE subject_user_id = ? AND status = 'active' AND expires_at > unixepoch()`).get(user.id);
      } catch {}
      if (safetyRestricted && hasAttachment) return fail('Media uploads are temporarily restricted while a child-safety report is reviewed.');
      if (safetyRestricted && /https?:\/\/[^\s<>"'`]+/i.test(String(content || ''))) return fail('Links are temporarily restricted while a child-safety report is reviewed.');
      if (!channelId || (!hasText && !hasAttachment)) return reply({ status: 'invalid', error: 'Content required' });
      if (content && content.length > 2000) return fail('Message too long (max 2000 chars)');
      if (!hasChannelPermission(user, channelId, PERMISSIONS.VIEW_CHANNELS, db)) {
        return fail('Missing permission: view_channels');
      }
      if (!canReadChannelHistory(user, channelId)) {
        return fail('Missing permission: read_chat_history');
      }
      const channel = db.prepare('SELECT id, type FROM channels WHERE id = ?').get(channelId);
      if (!channel) return fail('Channel not found');
      if (!canSendToChannel(user, channelId, channel.type, threadId)) {
        return fail('Missing permission: send_messages');
      }
      if (hasAttachment && !hasChannelPermission(user, channelId, PERMISSIONS.ATTACH_FILES, db)) {
        return fail('Missing permission: send_media');
      }
      const canEmbedLinks = hasChannelPermission(user, channelId, PERMISSIONS.EMBED_LINKS, db);
      if (threadId) {
        const thread = db.prepare('SELECT id, channel_id FROM threads WHERE id = ?').get(threadId);
        if (!thread || thread.channel_id !== channelId) return fail('Thread not found');
      }
      if (channel.type === 'media' && hasText) {
        return fail('Media channels do not allow text-only messages');
      }
      if (!user.is_bot && !humanMessageAllowed(user.id, channelId)) {
        return fail('Message rate limit exceeded — slow down');
      }

      // Check slowmode. A thread has its own (set on the thread, its channel or its category,
      // or synced with the channel's) and is paced by the sender's last message in that thread.
      const channelSettings = db.prepare('SELECT slowmode FROM channel_settings WHERE channel_id = ?').get(channelId);
      const slowmodeSeconds = threadId
        ? (threadPolicy(db, threadId)?.effective.slowmode ?? 0)
        : (channelSettings?.slowmode ?? 0);
      if (slowmodeSeconds > 0) {
        const hasBypass = hasChannelPermission(user, channelId, PERMISSIONS.BYPASS_SLOWMODE, db);
        if (!hasBypass) {
          const lastMessage = threadId
            ? db.prepare(`
              SELECT created_at FROM messages
              WHERE thread_id = ? AND user_id = ? AND message_type = 'user' AND scheduled_at IS NULL
              ORDER BY created_at DESC
              LIMIT 1
            `).get(threadId, user.id)
            : db.prepare(`
              SELECT created_at FROM messages
              WHERE channel_id = ? AND user_id = ? AND message_type = 'user' AND scheduled_at IS NULL
              ORDER BY created_at DESC
              LIMIT 1
            `).get(channelId, user.id);
          if (lastMessage) {
            const now = Math.floor(Date.now() / 1000);
            const timeSince = now - lastMessage.created_at;
            if (timeSince < slowmodeSeconds) {
              const remaining = slowmodeSeconds - timeSince;
              return fail(`Slowmode active: please wait ${remaining}s before sending another message`);
            }
          }
        }
      }

      // Validate and normalize scheduled_at
      let normalizedScheduledAt = null;
      if (scheduled_at != null) {
        if (!hasChannelPermission(user, channelId, PERMISSIONS.SCHEDULE_MESSAGES, db)) {
          return fail('Missing permission: schedule_messages');
        }
        const nowSec = Math.floor(Date.now() / 1000);
        const parsed = typeof scheduled_at === 'number' ? Math.floor(scheduled_at) : null;
        const maxSec = nowSec + 30 * 24 * 60 * 60; // 30 days
        if (!parsed || parsed < nowSec + 30 || parsed > maxSec) {
          return fail('Invalid scheduled_at');
        }
        normalizedScheduledAt = parsed;
      }

      // Validate replyToId
      let replyTo = null;
      if (replyToId) {
        replyTo = db.prepare(`
          SELECT m.id, m.user_id, m.content, m.channel_id, m.scheduled_at, u.username
          FROM messages m
          JOIN users u ON u.id = m.user_id
          WHERE m.id = ?
        `).get(replyToId);
        if (!replyTo) return fail('Reply target not found');
        if (replyTo.channel_id !== channelId || replyTo.scheduled_at != null) {
          return fail('Reply target not available in this channel');
        }
        replyTo.content = decryptMessageContent(replyTo.content);
      }

      // Validate forwardFromId / forwardMeta
      let forwardFrom = null;
      if (forwardFromId) {
        forwardFrom = db.prepare(`
          SELECT m.id, m.user_id, m.content, m.channel_id, m.scheduled_at, u.username, c.name as channel_name
          FROM messages m
          JOIN users u ON u.id = m.user_id
          JOIN channels c ON c.id = m.channel_id
          WHERE m.id = ?
        `).get(forwardFromId);
        if (!forwardFrom) return fail('Forward source not found');
        if (forwardFrom.scheduled_at != null
          || !hasChannelPermission(user, forwardFrom.channel_id, PERMISSIONS.VIEW_CHANNELS, db)
          || !canReadChannelHistory(user, forwardFrom.channel_id)) {
          return fail('Forward source not available');
        }
        forwardFrom.content = decryptMessageContent(forwardFrom.content);
      } else if (forwardMeta && typeof forwardMeta.serverName === 'string') {
        // Media-only forward: no message ID lookup required
        forwardFrom = {
          id: null,
          username: null,
          channel_name: String(forwardMeta.serverName).substring(0, 100),
          forwarded_at: typeof forwardMeta.at === 'number' ? Math.floor(forwardMeta.at) : null,
        };
      }

      const id = randomUUID();
      const now = Math.floor(Date.now() / 1000);

      let trimmed = hasText ? content.trim() : '';
      if (trimmed) {
        // Replace bare @uuid with @username where possible. <@userId> mention
        // tokens are left alone: they survive renames and drive mention pushes.
        trimmed = trimmed.replace(/(?<!<)@([0-9a-fA-F-]{36})/g, (match, id) => {
          const u = db.prepare('SELECT username FROM users WHERE id = ?').get(id);
          if (!u?.username) return match;
          return `@${u.username}`;
        });

        const externalUse = detectExternalExpressionUsage(trimmed);
        if (externalUse.usesExternalEmote && !hasChannelPermission(user, channelId, PERMISSIONS.USE_EXTERNAL_EMOTES, db)) {
          return fail('Missing permission: use_external_emotes');
        }
        if (externalUse.usesExternalSticker && !hasChannelPermission(user, channelId, PERMISSIONS.USE_EXTERNAL_STICKERS, db)) {
          return fail('Missing permission: use_external_stickers');
        }
      }
      const firstAtt = attachmentsArray[0] ?? null;
      const attachmentUrl = firstAtt ? firstAtt.url : null;
      const attachmentType = firstAtt ? firstAtt.mime : null;
      const attachmentSize = firstAtt ? firstAtt.size : null;
      const attachmentsJson = normalizedAttachments.json;
      const normalizedNsfwTags = hasAttachment && Array.isArray(nsfwTags)
        ? Array.from(new Set(
          nsfwTags
            .filter((tag) => typeof tag === 'string')
            .map((tag) => String(tag).toLowerCase().trim())
            .filter((tag) => ['blood', 'gore', 'violence', 'lewd', 'sexual', 'disturbing', 'spoiler', 'nsfw'].includes(tag))
        ))
        : [];
      const normalizedVoiceExpiresAt = (typeof voice_expires_at === 'number' && Number.isFinite(voice_expires_at))
        ? voice_expires_at
        : null;
      db.prepare(`
        INSERT INTO messages (
          id, channel_id, user_id, content, created_at,
          attachment_url, attachment_type, attachment_size, attachments, message_type, thread_id,
          reply_to_id, forward_from_id, forward_from_user, forward_from_channel, forward_from_at, embeds_enabled,
          voice_expires_at, scheduled_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        id, channelId, user.id, encryptMessageContent(trimmed), now,
        attachmentUrl, attachmentType, attachmentSize, attachmentsJson, 'user', threadId || null,
        replyToId || null,
        forwardFrom?.id || null,
        forwardFrom?.username || null,
        forwardFrom?.channel_name || null,
        forwardFrom?.forwarded_at ?? null,
        canEmbedLinks ? 1 : 0,
        normalizedVoiceExpiresAt,
        normalizedScheduledAt
      );
      // The sender's own tags plus whatever the channel or category marks automatically.
      const finalNsfwTags = hasAttachment ? tagMediaMessage(db, id, channelId, normalizedNsfwTags) : [];

      const message = {
        id,
        channel_id: channelId,
        user_id:    user.id,
        username:   authUser.username,
        content:    trimmed,
        edited:     0,
        is_owner:   authUser.is_owner ? 1 : 0,
        ...messageAuthorFields(user.id),
        verified: authUser.verified || false,
        is_bot: authUser.is_bot ? 1 : 0,
        attachment_url: attachmentUrl,
        attachment_type: attachmentType,
        attachment_size: attachmentSize,
        attachments: attachmentsArray,
        nsfw_tags: finalNsfwTags,
        message_type: 'user',
        thread_id: threadId || null,
        created_at: now,
        reply_to_id: replyToId || null,
        reply_to: replyTo ? {
          id: replyTo.id,
          user_id: replyTo.user_id,
          content: replyTo.content.substring(0, 100),
          username: replyTo.username,
          channel_id: replyTo.channel_id,
        } : null,
        forward_from_id: forwardFrom?.id || null,
        forward_from_user: forwardFrom?.username || null,
        forward_from_channel: forwardFrom?.channel_name || null,
        forward_from_at: forwardFrom?.forwarded_at ?? null,
        embeds_enabled: canEmbedLinks ? 1 : 0,
        voice_expires_at: normalizedVoiceExpiresAt,
        // Echo the sender's idempotency token so their client can reconcile the
        // optimistic ("ghost") message it rendered locally. Not persisted.
        client_nonce: sendNonce,
      };
      rememberSentNonce(user.id, sendNonce, {
        messageId: id,
        scheduled: !!normalizedScheduledAt,
        message: normalizedScheduledAt ? null : message,
      });

      if (normalizedScheduledAt) {
        socket.emit('message:scheduled', { ...message, scheduled_at: normalizedScheduledAt });
      } else {
        if (threadId) {
          io.to(`thread:${threadId}`).emit('message:new', message);
          emitThreadActivity(message);
        } else {
          io.to(channelId).emit('message:new', message);
        }
        queueMessageCreatedEvent(message);

        relayMentions({
          authorId: user.id, authorUsername: authUser.username, authorAvatar: message.avatar,
          bot: authUser.is_bot ? socket.bot : null, channelId, messageId: id, createdAt: now, content: trimmed,
        });
      }

      reply({ status: 'ok', messageId: id, scheduled: !!normalizedScheduledAt });

      // Auto-reaction (if configured)
      if (channelSettings && channelSettings.default_reaction) {
        // TODO: Implement reactions system
        // For now, this would emit a reaction event once reactions are implemented
        // io.to(channelId).emit('reaction:add', { messageId: id, emoji: channelSettings.default_reaction, userId: 'system' });
      }
    });

    // ── Invoke a bot slash command ─────────────────────────────────────────────
    socket.on('interaction:invoke', (payload, ack) => {
      const { botId, command, channelId, threadId, replyToId, targetMessageId, options, nonce } =
        payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {};
      const reply = (payload) => { if (typeof ack === 'function') ack({ nonce: nonce || null, ...payload }); };
      if (user.is_bot) return reply({ status: 'denied', error: 'Bots cannot invoke commands' });
      if (getActiveTimeout(db, user.id)) return reply({ status: 'denied', error: 'You are timed out from sending messages' });
      touchActivity(user.id);
      if (typeof botId !== 'string' || typeof command !== 'string' || typeof channelId !== 'string') {
        return reply({ status: 'invalid', error: 'Missing botId/command/channelId' });
      }
      const bot = db.prepare('SELECT * FROM bots WHERE id = ?').get(botId);
      if (!bot || Number(bot.enabled) !== 1) return reply({ status: 'unknown_bot' });
      const commandRow = db.prepare('SELECT * FROM bot_commands WHERE bot_id = ? AND name = ?').get(botId, command.toLowerCase());
      if (!commandRow) return reply({ status: 'unknown_command' });
      if (!canUseBotCommand(user, commandRow.default_permission, hasPermission)) {
        return reply({ status: 'missing_permission', error: `Requires ${commandRow.default_permission}` });
      }
      const channel = db.prepare('SELECT id, type FROM channels WHERE id = ?').get(channelId);
      if (!channel) return reply({ status: 'invalid', error: 'Channel not found' });
      if (!hasChannelPermission(user, channelId, PERMISSIONS.VIEW_CHANNELS, db)
        || !canSendToChannel(user, channelId, channel.type, threadId)) {
        return reply({ status: 'denied', error: 'Missing channel permission' });
      }

      const botUserRow = db.prepare('SELECT id, username, display_name, avatar FROM users WHERE id = ?').get(bot.user_id);
      const consent = getBotConsent(db, bot.id, user.id);
      if (!consent) {
        // First interaction — the client opens the consent modal, then re-invokes.
        return reply({
          status: 'consent_required',
          bot: {
            id: bot.id,
            userId: bot.user_id,
            username: botUserRow?.username || null,
            displayName: botUserRow?.display_name || null,
            avatar: botUserRow?.avatar || null,
          },
          requestedScopes: JSON.parse(bot.requested_scopes || '[]'),
        });
      }
      if (consent.decision !== 'allowed' || consent.scopes?.interactions !== true) {
        return reply({ status: 'denied', error: 'You have denied this bot' });
      }

      const botPresence = onlineUsers.get(bot.user_id);
      if (!botPresence?.sockets?.size) return reply({ status: 'bot_offline' });

      // Sanitize options: flat map of primitive values only.
      const safeOptions = {};
      if (options && typeof options === 'object' && !Array.isArray(options)) {
        for (const [key, value] of Object.entries(options)) {
          if (!/^[a-z0-9_-]{1,32}$/i.test(key)) continue;
          if (['string', 'number', 'boolean'].includes(typeof value)) {
            safeOptions[key] = typeof value === 'string' ? value.slice(0, 1000) : value;
          }
        }
      }
      // Enforce declared choices and resolve role names/ids; undeclared keys pass through.
      // (Older plugin rows may hold unvalidated option entries, hence the filter.)
      let declaredOptions = [];
      try { declaredOptions = JSON.parse(commandRow.options || '[]'); } catch { /* treat as none */ }
      declaredOptions = Array.isArray(declaredOptions) ? declaredOptions.filter((o) => o && typeof o.name === 'string') : [];
      const roles = declaredOptions.some((o) => o.type === 'role') ? db.prepare('SELECT id, name FROM roles').all() : [];
      for (const key of Object.keys(safeOptions)) {
        const option = declaredOptions.find((o) => o.name === key.toLowerCase());
        if (!option) continue;
        const resolved = resolveOptionValue(option, safeOptions[key], roles);
        if (resolved.error) return reply({ status: 'invalid', error: resolved.error });
        safeOptions[key] = resolved.value;
      }

      // Only pass through messages the invoker can actually see here.
      const findVisibleMessage = (messageId) => (typeof messageId === 'string'
        ? db.prepare(`
          SELECT id FROM messages
          WHERE id = ? AND channel_id = ? AND COALESCE(thread_id, '') = ? AND (scheduled_at IS NULL OR user_id = ?)
        `).get(messageId, channelId, threadId || '', user.id)
        : null);
      const replyTarget = findVisibleMessage(replyToId);
      const commandType = commandRow.command_type || 'chat';
      const targetMessage = commandType === 'message' ? findVisibleMessage(targetMessageId) : null;
      if (commandType === 'message' && !targetMessage) {
        return reply({ status: 'invalid', error: 'Message actions need a message in this channel' });
      }

      const interactionId = randomUUID();
      const timer = setTimeout(() => {
        if (!pendingInteractions.delete(interactionId)) return;
        emitToUserSockets(user.id, 'interaction:failed', { id: interactionId, reason: 'timeout' });
      }, INTERACTION_TTL_MS);
      timer.unref?.();
      pendingInteractions.set(interactionId, {
        botId: bot.id,
        botUserId: bot.user_id,
        userId: user.id,
        channelId,
        threadId: threadId || null,
        command: commandRow.name,
        createdAt: Date.now(),
        timer,
      });

      // Server-level permissions (bigint string) + roles so bots can gate commands without admin calls.
      const invokerPayload = {
        id: user.id,
        username: authUser.username,
        isOwner: !!user.is_owner,
        permissions: String(BigInt(Math.trunc(Number(user.permissions) || 0))),
        permissionKeys: user.permission_keys || [],
        roleIds: db.prepare('SELECT role_id FROM user_roles WHERE user_id = ?').all(user.id).map((r) => r.role_id),
      };
      const invokerRow = db.prepare(`
        SELECT u.bio, u.pronouns, u.status, u.activity_type, u.activity_text,
          COALESCE(dno.display_name, u.display_name) as display_name
        FROM users u
        LEFT JOIN display_name_overrides dno ON dno.user_id = u.id
        WHERE u.id = ?
      `).get(user.id);
      invokerPayload.displayName = invokerRow?.display_name || null;
      if (botHasScope(db, bot.id, user.id, BOT_SCOPES.PROFILE)) {
        invokerPayload.bio = invokerRow?.bio || null;
        invokerPayload.pronouns = invokerRow?.pronouns || null;
        invokerPayload.status = invokerRow?.status || null;
        invokerPayload.activityType = invokerRow?.activity_type || null;
        invokerPayload.activityText = invokerRow?.activity_text || null;
      }

      for (const socketId of botPresence.sockets) {
        const botSocket = io.sockets.sockets.get(socketId);
        if (!botSocket) continue;
        botSocket.emit('interaction:create', {
          id: interactionId,
          command: commandRow.name,
          type: commandType,
          options: safeOptions,
          channelId,
          threadId: threadId || null,
          replyToId: replyTarget?.id || null,
          targetMessageId: targetMessage?.id || null,
          user: invokerPayload,
          respondBy: Date.now() + INTERACTION_TTL_MS,
        });
      }
      reply({ status: 'ok', interactionId });
    });

    // ── Bot responds to an interaction ─────────────────────────────────────────
    // Ghost message: shown only to `userId` in a channel, never persisted.
    const emitGhostMessage = (userId, { channelId, threadId, content, interactionId = null, interaction = null }) => {
      emitToUserSockets(userId, 'bot:ephemeral', {
        id: randomUUID(),
        interactionId,
        channelId,
        threadId: threadId || null,
        botUserId: user.id,
        username: authUser.username,
        displayName: onlineUsers.get(user.id)?.display_name || null,
        avatar: onlineUsers.get(user.id)?.avatar || null,
        content,
        interaction,
        created_at: Math.floor(Date.now() / 1000),
      });
    };

    // Shared by interaction:respond and interaction:followup. Returns the ack payload.
    const deliverInteractionReply = (interactionId, interaction, content, ephemeral) => {
      const trimmed = typeof content === 'string' ? content.trim() : '';
      if (!trimmed) return { status: 'invalid', error: 'Content required' };
      if (trimmed.length > 2000) return { status: 'invalid', error: 'Message too long (max 2000 chars)' };

      const interactionMeta = {
        command: interaction.command,
        invokerId: interaction.userId,
        invokerName: db.prepare(`
          SELECT COALESCE(dno.display_name, u.display_name, u.username) as name
          FROM users u LEFT JOIN display_name_overrides dno ON dno.user_id = u.id
          WHERE u.id = ?
        `).get(interaction.userId)?.name || 'unknown',
      };

      if (ephemeral === true) {
        emitGhostMessage(interaction.userId, {
          channelId: interaction.channelId,
          threadId: interaction.threadId,
          content: trimmed,
          interactionId,
          interaction: interactionMeta,
        });
        return { status: 'ok' };
      }

      const channel = db.prepare('SELECT id, type FROM channels WHERE id = ?').get(interaction.channelId);
      if (!channel) return { status: 'not_found', error: 'Channel not found' };
      if (!canSendToChannel(user, interaction.channelId, channel.type, interaction.threadId)) {
        return { status: 'denied', error: 'Missing permission: send_messages' };
      }

      const messageId = randomUUID();
      const now = Math.floor(Date.now() / 1000);
      const canEmbedLinks = hasChannelPermission(user, interaction.channelId, PERMISSIONS.EMBED_LINKS, db);
      db.prepare(`
        INSERT INTO messages (id, channel_id, user_id, content, created_at, message_type, thread_id, embeds_enabled, interaction_meta)
        VALUES (?, ?, ?, ?, ?, 'user', ?, ?, ?)
      `).run(
        messageId, interaction.channelId, user.id, encryptMessageContent(trimmed), now,
        interaction.threadId, canEmbedLinks ? 1 : 0, JSON.stringify(interactionMeta)
      );

      const botInfo = db.prepare('SELECT avatar, display_name FROM users WHERE id = ?').get(user.id);
      const message = {
        id: messageId,
        channel_id: interaction.channelId,
        user_id: user.id,
        username: authUser.username,
        content: trimmed,
        edited: 0,
        is_owner: 0,
        is_bot: 1,
        role_color: null,
        avatar: botInfo?.avatar || null,
        display_name: botInfo?.display_name || null,
        verified: false,
        attachment_url: null,
        attachment_type: null,
        attachment_size: null,
        attachments: [],
        nsfw_tags: [],
        message_type: 'user',
        thread_id: interaction.threadId,
        created_at: now,
        embeds_enabled: canEmbedLinks ? 1 : 0,
        interaction: interactionMeta,
      };
      if (interaction.threadId) {
        io.to(`thread:${interaction.threadId}`).emit('message:new', message);
        emitThreadActivity(message);
      } else {
        io.to(interaction.channelId).emit('message:new', message);
      }
      queueMessageCreatedEvent(message);
      return { status: 'ok', messageId };
    };

    socket.on('interaction:respond', ({ id, content, ephemeral } = {}, ack) => {
      const reply = (payload) => { if (typeof ack === 'function') ack(payload); };
      if (!socket.bot) return reply({ status: 'denied', error: 'Not a bot connection' });
      if (!botEventAllowed(user.id)) return reply({ status: 'rate_limited' });
      const interaction = pendingInteractions.get(id);
      if (!interaction || interaction.botId !== socket.bot.id) return reply({ status: 'unknown_interaction' });
      const result = deliverInteractionReply(id, interaction, content, ephemeral);
      // Invalid content leaves the interaction open so the bot can retry.
      if (result.status === 'invalid') return reply(result);
      clearTimeout(interaction.timer);
      pendingInteractions.delete(id);
      rememberRespondedInteraction(id, interaction);
      reply(result);
    });

    // Extra messages after the first response (public or ghost), for FOLLOWUP_TTL_MS.
    socket.on('interaction:followup', ({ id, content, ephemeral } = {}, ack) => {
      const reply = (payload) => { if (typeof ack === 'function') ack(payload); };
      if (!socket.bot) return reply({ status: 'denied', error: 'Not a bot connection' });
      if (!botEventAllowed(user.id)) return reply({ status: 'rate_limited' });
      const interaction = respondedInteractions.get(id);
      if (!interaction || interaction.botId !== socket.bot.id || interaction.expiresAt <= Date.now()) {
        return reply({ status: 'unknown_interaction' });
      }
      reply(deliverInteractionReply(id, interaction, content, ephemeral));
    });

    // Ghost message outside an interaction (e.g. reacting to a role panel).
    // The bot must be able to post in the channel, the user must be able to see
    // it, and the user must not have denied the bot.
    socket.on('bot:ephemeral:send', ({ userId, channelId, threadId, content } = {}, ack) => {
      const reply = (payload) => { if (typeof ack === 'function') ack(payload); };
      if (!socket.bot) return reply({ status: 'denied', error: 'Not a bot connection' });
      if (!botEventAllowed(user.id)) return reply({ status: 'rate_limited' });
      const trimmed = typeof content === 'string' ? content.trim() : '';
      if (!trimmed || typeof userId !== 'string' || typeof channelId !== 'string') {
        return reply({ status: 'invalid', error: 'userId, channelId and content required' });
      }
      if (trimmed.length > 2000) return reply({ status: 'invalid', error: 'Message too long (max 2000 chars)' });
      const channel = db.prepare('SELECT id, type FROM channels WHERE id = ?').get(channelId);
      if (!channel) return reply({ status: 'not_found', error: 'Channel not found' });
      if (threadId) {
        const thread = db.prepare('SELECT channel_id FROM threads WHERE id = ?').get(threadId);
        if (!thread || thread.channel_id !== channelId) return reply({ status: 'not_found', error: 'Thread not found' });
      }
      if (!canSendToChannel(user, channelId, channel.type, threadId || null)) {
        return reply({ status: 'denied', error: 'Missing permission: send_messages' });
      }
      const targetRow = db.prepare('SELECT * FROM users WHERE id = ? AND COALESCE(is_member, 1) = 1').get(userId);
      if (!targetRow || Number(targetRow.is_bot) === 1) return reply({ status: 'not_found', error: 'Target user not found' });
      const target = { ...targetRow, permissions: computePermissionsForUser(targetRow.id, targetRow.role, targetRow.is_owner, db) };
      if (!hasChannelPermission(target, channelId, PERMISSIONS.VIEW_CHANNELS, db)) {
        return reply({ status: 'denied', error: 'Target user cannot view this channel' });
      }
      if (getBotConsent(db, socket.bot.id, userId)?.decision === 'denied') {
        return reply({ status: 'denied', error: 'User has denied this bot' });
      }
      if (!onlineUsers.get(userId)?.sockets?.size) return reply({ status: 'user_offline' });
      emitGhostMessage(userId, { channelId, threadId, content: trimmed });
      reply({ status: 'ok' });
    });

    // ── Bot DMs (persisted, surfaced in the client's "Bot DMs" channel) ────────
    socket.on('bot:dm:send', ({ userId, content }, ack) => {
      const reply = (payload) => { if (typeof ack === 'function') ack(payload); };
      if (!socket.bot) return reply({ status: 'denied', error: 'Not a bot connection' });
      if (!botEventAllowed(user.id)) return reply({ status: 'rate_limited' });
      const trimmed = typeof content === 'string' ? content.trim() : '';
      if (!trimmed || typeof userId !== 'string') return reply({ status: 'invalid', error: 'userId and content required' });
      if (trimmed.length > 2000) return reply({ status: 'invalid', error: 'Message too long (max 2000 chars)' });
      const target = db.prepare('SELECT id, is_member, is_bot FROM users WHERE id = ?').get(userId);
      if (!target || Number(target.is_member ?? 1) !== 1 || Number(target.is_bot) === 1) {
        return reply({ status: 'invalid', error: 'Target user not found' });
      }
      if (!botHasScope(db, socket.bot.id, userId, BOT_SCOPES.PRIVATE_MESSAGES)) {
        return reply({ status: 'consent_required', error: 'User has not allowed private messages from this bot' });
      }
      const id = randomUUID();
      const now = Math.floor(Date.now() / 1000);
      db.prepare(`
        INSERT INTO bot_dm_messages (id, bot_id, user_id, sender, content, created_at, read)
        VALUES (?, ?, ?, 'bot', ?, ?, 0)
      `).run(id, socket.bot.id, userId, encryptMessageContent(trimmed), now);
      emitToUserSockets(userId, 'bot:dm', {
        id,
        botId: socket.bot.id,
        botUserId: user.id,
        username: authUser.username,
        displayName: onlineUsers.get(user.id)?.display_name || null,
        avatar: onlineUsers.get(user.id)?.avatar || null,
        sender: 'bot',
        content: trimmed,
        created_at: now,
      });
      reply({ status: 'ok', id });
    });

    socket.on('bot:dm:reply', ({ botId, content }, ack) => {
      const reply = (payload) => { if (typeof ack === 'function') ack(payload); };
      if (user.is_bot) return reply({ status: 'denied' });
      touchActivity(user.id);
      const trimmed = typeof content === 'string' ? content.trim() : '';
      if (!trimmed || typeof botId !== 'string') return reply({ status: 'invalid', error: 'botId and content required' });
      if (trimmed.length > 2000) return reply({ status: 'invalid', error: 'Message too long (max 2000 chars)' });
      const bot = db.prepare('SELECT * FROM bots WHERE id = ?').get(botId);
      if (!bot || Number(bot.enabled) !== 1) return reply({ status: 'unknown_bot' });
      const id = randomUUID();
      const now = Math.floor(Date.now() / 1000);
      db.prepare(`
        INSERT INTO bot_dm_messages (id, bot_id, user_id, sender, content, created_at, read)
        VALUES (?, ?, ?, 'user', ?, ?, 1)
      `).run(id, botId, user.id, encryptMessageContent(trimmed), now);
      emitToUserSockets(bot.user_id, 'bot:dm:incoming', {
        id,
        botId,
        userId: user.id,
        username: authUser.username,
        content: trimmed,
        created_at: now,
      });
      reply({ status: 'ok', id });
    });

    // ── Toggle a reaction on a message ─────────────────────────────────────────
    socket.on('message:react', ({ messageId, emoji }, ack) => {
      const reply = (payload) => { if (typeof ack === 'function') ack(payload); };
      const fail = (error) => { socket.emit('error', error); reply({ status: socketErrorStatus(error), error }); };
      touchActivity(user.id);
      const token = normalizeReactionToken(emoji);
      if (!token) return fail('Invalid reaction');
      const msg = db.prepare('SELECT id, channel_id, thread_id, message_type FROM messages WHERE id = ?').get(messageId);
      if (!msg) return fail('Message not found');
      if (msg.message_type && msg.message_type !== 'user') return fail('Cannot react to system messages');
      if (!hasChannelPermission(user, msg.channel_id, PERMISSIONS.VIEW_CHANNELS, db)) return fail('Not allowed');
      if (!hasChannelPermission(user, msg.channel_id, PERMISSIONS.ADD_REACTIONS, db)) return fail('Missing permission: add_reactions');

      const existingReaction = db.prepare('SELECT 1 FROM message_reactions WHERE message_id = ? AND user_id = ? AND emoji = ?')
        .get(msg.id, user.id, token);
      if (!existingReaction) {
        const externalUse = detectExternalExpressionUsage(token);
        if (externalUse.usesExternalEmote && !hasChannelPermission(user, msg.channel_id, PERMISSIONS.USE_EXTERNAL_EMOTES, db)) {
          return fail('Missing permission: use_external_emotes');
        }
        if (externalUse.usesExternalSticker && !hasChannelPermission(user, msg.channel_id, PERMISSIONS.USE_EXTERNAL_STICKERS, db)) {
          return fail('Missing permission: use_external_stickers');
        }
      }

      const { reacted, reactions } = toggleMessageReaction(msg.id, user.id, token);
      const threadId = msg.thread_id || null;
      const room = threadId ? `thread:${threadId}` : msg.channel_id;
      io.to(room).emit('message:reaction:update', { messageId: msg.id, channelId: msg.channel_id, threadId, reactions });
      // Delta event so bots don't have to diff full summaries.
      io.to(room).emit(reacted ? 'message:reaction:add' : 'message:reaction:remove', {
        messageId: msg.id, channelId: msg.channel_id, threadId, userId: user.id, emoji: token,
      });
      reply({ status: 'ok', messageId: msg.id, reacted });
    });

    // ── Edit a message ─────────────────────────────────────────────────────────
    socket.on('message:edit', ({ messageId, content }, ack) => {
      const reply = (payload) => { if (typeof ack === 'function') ack(payload); };
      const fail = (error) => { socket.emit('error', error); reply({ status: socketErrorStatus(error), error }); };
      if (!content?.trim()) return reply({ status: 'invalid', error: 'Content required' });
      if (content.trim().length > 2000) return fail('Message too long (max 2000 chars)');
      const msg = db.prepare('SELECT * FROM messages WHERE id = ?').get(messageId);
      if (!msg) return fail('Message not found');
      if (!hasChannelPermission(user, msg.channel_id, PERMISSIONS.VIEW_CHANNELS, db)) return fail('Not allowed');
      // Message edits are sender-only. Moderation permissions allow delete, not content rewrite.
      if (msg.user_id !== user.id) return fail('Not allowed');
      const canEmbedLinks = hasChannelPermission(user, msg.channel_id, PERMISSIONS.EMBED_LINKS, db);
      const channel = db.prepare('SELECT type FROM channels WHERE id = ?').get(msg.channel_id);
      if (channel?.type === 'media') {
        return fail('Media channels do not allow text edits');
      }

      db.prepare('UPDATE messages SET content = ?, edited = 1, embeds_enabled = ? WHERE id = ?').run(encryptMessageContent(content.trim()), canEmbedLinks ? 1 : 0, messageId);
      const payload = { messageId, content: content.trim(), threadId: msg.thread_id || null, embeds_enabled: canEmbedLinks ? 1 : 0 };
      if (msg.thread_id) {
        io.to(`thread:${msg.thread_id}`).emit('message:edited', payload);
      } else {
        io.to(msg.channel_id).emit('message:edited', payload);
      }
      reply({ status: 'ok', messageId });
    });

    // ── Delete a message ───────────────────────────────────────────────────────
    socket.on('message:delete', ({ messageId }, ack) => {
      const reply = (payload) => { if (typeof ack === 'function') ack(payload); };
      const fail = (error) => { socket.emit('error', error); reply({ status: socketErrorStatus(error), error }); };
      const msg = db.prepare('SELECT * FROM messages WHERE id = ?').get(messageId);
      if (!msg) return fail('Message not found');
      if (!hasChannelPermission(user, msg.channel_id, PERMISSIONS.VIEW_CHANNELS, db)) return fail('Not allowed');
      const canDelete = msg.user_id === user.id || hasChannelPermission(user, msg.channel_id, PERMISSIONS.DELETE_MESSAGES, db);
      if (!canDelete) return fail('Not allowed');

      const attachmentUrls = collectMessageAttachmentUrls(msg);
      db.prepare('DELETE FROM messages WHERE id = ?').run(messageId);
      // Only mod deletions (deleter !== author) are audit-logged; content is
      // never recorded (metadata only) so secure-mode ciphertext stays opaque.
      if (msg.user_id !== user.id) {
        logAuditAction(AUDIT_ACTIONS.MESSAGE_DELETE, user.id, {
          targetType: 'message',
          targetId: messageId,
          channelId: msg.channel_id,
          details: {
            author_id: msg.user_id,
            thread_id: msg.thread_id || null,
            had_attachment: attachmentUrls.length > 0,
          },
        });
      }
      for (const attachmentUrl of attachmentUrls) {
        unlinkUgcImageIfUnreferenced(attachmentUrl);
      }
      if (msg.thread_id) {
        io.to(`thread:${msg.thread_id}`).emit('message:deleted', { messageId, channelId: msg.channel_id, threadId: msg.thread_id });
      } else {
        io.to(msg.channel_id).emit('message:deleted', { messageId, channelId: msg.channel_id });
      }
      reply({ status: 'ok', messageId });
    });

    // ── Typing indicator ───────────────────────────────────────────────────────
    socket.on('typing:start', ({ channelId }) => {
      touchActivity(user.id);
      if (!hasChannelPermission(user, channelId, PERMISSIONS.VIEW_CHANNELS, db)) return;
      if (!canSendToChannel(user, channelId, db.prepare('SELECT type FROM channels WHERE id = ?').get(channelId)?.type, null)) return;
      socket.to(channelId).emit('typing:update', { channelId, userId: user.id, username: authUser.username, typing: true });
    });

    socket.on('typing:stop', ({ channelId }) => {
      if (!hasChannelPermission(user, channelId, PERMISSIONS.VIEW_CHANNELS, db)) return;
      socket.to(channelId).emit('typing:update', { channelId, userId: user.id, username: authUser.username, typing: false });
    });

    // ── Disconnect ─────────────────────────────────────────────────────────────
    socket.on('disconnect', () => {
      pteroLog(`[CatRealm] ${authUser.username} disconnected`);
      socketForeground.delete(socket.id);
      const entry = onlineUsers.get(authUser.id);
      if (entry) {
        entry.sockets.delete(socket.id);
        entry.clientSockets.delete(socket.id);
        if (entry.sockets.size === 0) {
          onlineUsers.delete(authUser.id);
        }
      }
      io.emit('presence:update', buildOnlineList());
      if (socket.currentVoiceChannel) {
        schedulePendingVoiceDisconnect(io, socket, socket.currentVoiceChannel, user.id);
      }
      if (socket.currentTheaterChannel) {
        schedulePendingTheaterDisconnect(io, socket, socket.currentTheaterChannel, user.id);
      }
    });
  });
}

function buildOnlineList() {
  return Array.from(onlineUsers.entries()).map(([id, info]) => ({
    id,
    username: info.username,
    role:     info.role,
    isOwner:  !!info.is_owner,
    roleColor: info.role_color || null,
    roleHoist: info.role_hoist || 0,
    roleIcon: info.role_icon || null,
    roleName: info.role_name || null,
    rolePosition: info.role_position || 0,
    roleStyleType: info.role_style_type || 'solid',
    roleStyleColors: info.role_style_colors || null,
    avatar: info.avatar || null,
    status: info.status || 'online',
    displayName: info.display_name || null,
    customStatusText: info.custom_status_text || null,
    activityType: info.activity_type || null,
    activityText: info.activity_text || null,
    activityStartedAt: info.activity_started_at || null,
    accountType: info.account_type || 'local',
    verified: info.verified || false,
    isBot: info.account_type === 'bot',
    clients: [...new Set((info.clientSockets || new Map()).values())],
  }));
}

function refreshAllOnlineRoleMetadata() {
  if (!ioInstance) return;
  if (onlineUsers.size === 0) return;

  const topRoleStmt = db.prepare(`
    SELECT r.color, r.hoist, r.icon, r.name, r.position, r.style_type, r.style_colors
    FROM roles r
    JOIN user_roles ur ON ur.role_id = r.id
    WHERE ur.user_id = ?
    ORDER BY r.position DESC
    LIMIT 1
  `);
  const colorRoleStmt = db.prepare(COLOR_ROLE_SQL);
  const userStmt = db.prepare(`
    SELECT
      u.username,
      u.role,
      u.is_owner,
      u.avatar,
      u.status,
      u.custom_status_text,
      u.activity_type,
      u.activity_text,
      u.activity_started_at,
      u.account_type,
      COALESCE(dno.display_name, u.display_name) as effective_display_name
    FROM users u
    LEFT JOIN display_name_overrides dno ON dno.user_id = u.id
    WHERE u.id = ?
  `);

  for (const [userId, entry] of onlineUsers.entries()) {
    const topRole = topRoleStmt.get(userId);
    const colorRole = colorRoleStmt.get(userId);
    const userRow = userStmt.get(userId);
    if (!userRow) continue;
    entry.username = userRow.username || entry.username;
    entry.role = userRow.role || entry.role;
    entry.is_owner = userRow.is_owner ? 1 : 0;
    entry.role_color = colorRole?.color || null;
    entry.role_hoist = topRole?.hoist || 0;
    entry.role_icon = topRole?.icon || null;
    entry.role_name = topRole?.name || null;
    entry.role_position = topRole?.position || 0;
    entry.role_style_type = colorRole?.style_type || 'solid';
    entry.role_style_colors = colorRole?.style_colors || null;
    entry.avatar = userRow.avatar || null;
    entry.account_type = userRow.account_type || entry.account_type || 'local';
    const storedStatus = userRow.status || 'online';
    entry.status = isBotPresenceEntry(entry) && storedStatus === 'sleeping' ? 'online' : storedStatus;
    entry.display_name = userRow.effective_display_name || null;
    entry.custom_status_text = userRow.custom_status_text || null;
    entry.activity_type = userRow.activity_type || null;
    entry.activity_text = userRow.activity_text || null;
    entry.activity_started_at = userRow.activity_started_at || null;
    onlineUsers.set(userId, entry);
  }

  ioInstance.emit('presence:update', buildOnlineList());
}
// Broadcast channel list changes to all connected clients. Pass { userId } to
// refresh only that user's sockets, e.g. after their NSFW preference changed.
function broadcastChannelUpdate({ userId } = {}) {
  if (!ioInstance) return;
  const allChannels = db.prepare('SELECT * FROM channels ORDER BY position').all();
  const categories = db.prepare('SELECT * FROM categories ORDER BY position').all();

  // Send filtered channel list to each user based on their preferences
  for (const [, socket] of ioInstance.sockets.sockets) {
    if (!socket.user) continue;
    if (userId && socket.user.id !== userId) continue;

    const userChannels = filterChannelsForUser(socket.user, allChannels);
    socket.emit('channel:list', userChannels);
    socket.emit('category:list', categories);

    const readableChannels = new Set(userChannels
      .filter((ch) => canReadChannelHistory(socket.user, ch.id))
      .map((ch) => ch.id));
    for (const room of socket.rooms) {
      if (room === socket.id || room.startsWith('voice:') || room.startsWith('theater:')) continue;
      if (room.startsWith('thread:')) {
        const thread = db.prepare('SELECT channel_id FROM threads WHERE id = ?').get(room.slice('thread:'.length));
        if (!thread || !readableChannels.has(thread.channel_id)) socket.leave(room);
      } else if (!readableChannels.has(room)) {
        socket.leave(room);
      }
    }
    for (const channelId of readableChannels) {
      socket.join(channelId);
    }
  }
}

// Lifecycle events use the same visibility rules as channel:list. Capture the
// recipients before deleting a channel, while its permission overwrites still
// exist; a deleted channel can no longer be checked for visibility afterward.
function visibleChannelSocketIds(channel) {
  if (!ioInstance || !channel) return [];
  const socketIds = [];
  for (const [socketId, socket] of ioInstance.sockets.sockets) {
    if (socket.user && filterChannelsForUser(socket.user, [channel]).length) {
      socketIds.push(socketId);
    }
  }
  return socketIds;
}

function emitChannelLifecycleEvent(event, channel, actorId, socketIds = visibleChannelSocketIds(channel)) {
  if (!ioInstance || !channel) return;
  const payload = { channelId: channel.id, categoryId: channel.category_id ?? null, actorId };
  for (const socketId of socketIds) {
    ioInstance.sockets.sockets.get(socketId)?.emit(event, payload);
  }
}

function emitToChannel(channelId, event, data) {
  if (!ioInstance) return;
  ioInstance.to(channelId).emit(event, data);
}

// Like emitToChannel, but each connected member gets its own payload: build(user)
// returns what that user may see, or null/undefined to send them nothing.
function emitToChannelEach(channelId, event, build) {
  if (!ioInstance) return;
  const room = ioInstance.sockets.adapter.rooms.get(channelId);
  if (!room) return;
  for (const socketId of room) {
    const socket = ioInstance.sockets.sockets.get(socketId);
    if (!socket?.user) continue;
    const data = build(socket.user);
    if (data !== null && data !== undefined) socket.emit(event, data);
  }
}

module.exports = setupSocketHandlers;
module.exports.broadcastChannelUpdate = broadcastChannelUpdate;
module.exports.visibleChannelSocketIds = visibleChannelSocketIds;
module.exports.emitChannelLifecycleEvent = emitChannelLifecycleEvent;
module.exports.emitMessage = emitMessage;
module.exports.emitToChannel = emitToChannel;
module.exports.emitToChannelEach = emitToChannelEach;
module.exports.messageAuthorFields = messageAuthorFields;
module.exports.relayMentions = relayMentions;
module.exports.emitServerInfoUpdate = emitServerInfoUpdate;
module.exports.emitServerImportStatus = emitServerImportStatus;
module.exports.emitPermissionsChanged = emitPermissionsChanged;
module.exports.kickUserFromServer = kickUserFromServer;
module.exports.emitServerEvent = emitServerEvent;
module.exports.disconnectUserSockets = disconnectUserSockets;
module.exports.emitToUserSockets = emitToUserSockets;
module.exports.getOnlineUserIds = () => new Set(onlineUsers.keys());
// Nudge composers to refetch the slash-command list.
module.exports.emitBotCommandsUpdated = () => {
  if (!ioInstance) return;
  ioInstance.emit('bots:commands_updated');
};
module.exports.updateOnlineUserAvatar = (userId, avatar) => {
  const entry = onlineUsers.get(userId);
  if (!entry || !ioInstance) return;
  entry.avatar = avatar || null;
  onlineUsers.set(userId, entry);
  ioInstance.emit('presence:update', buildOnlineList());
};

module.exports.updateOnlineUserStatus = (userId, status) => {
  const entry = onlineUsers.get(userId);
  if (!entry || !ioInstance) return;
  entry.status = isBotPresenceEntry(entry) && status === 'sleeping' ? 'online' : (status || 'online');
  onlineUsers.set(userId, entry);
  ioInstance.emit('presence:update', buildOnlineList());
};

module.exports.updateOnlineUserDisplayName = (userId, displayName) => {
  const entry = onlineUsers.get(userId);
  if (!entry || !ioInstance) return;
  entry.display_name = displayName || null;
  onlineUsers.set(userId, entry);
  ioInstance.emit('presence:update', buildOnlineList());
};

module.exports.updateOnlineUserCustomStatus = (userId, customStatusText) => {
  const entry = onlineUsers.get(userId);
  if (!entry || !ioInstance) return;
  entry.custom_status_text = customStatusText || null;
  onlineUsers.set(userId, entry);
  ioInstance.emit('presence:update', buildOnlineList());
};

module.exports.updateOnlineUserActivity = (userId, activityType, activityText, activityStartedAt) => {
  const entry = onlineUsers.get(userId);
  if (!entry || !ioInstance) return;
  entry.activity_type = activityType || null;
  entry.activity_text = activityText || null;
  entry.activity_started_at = activityStartedAt || null;
  onlineUsers.set(userId, entry);
  ioInstance.emit('presence:update', buildOnlineList());
};

module.exports.getActiveVoiceUserCount = () => {
  let total = 0;
  for (const room of voiceRooms.values()) {
    total += room.size;
  }
  return total;
};

module.exports.getActiveTheaterUserCount = () => {
  let total = 0;
  for (const room of theaterRooms.values()) {
    total += room.size;
  }
  return total;
};

module.exports.getActiveVoiceRoomCount = () => voiceRooms.size;
module.exports.applyVoiceRegionOverride = (channelId, region) => {
  const room = voiceRooms.get(channelId);
  if (!room?.size || !ioInstance) return { appliesNow: true, activeRegion: null };
  const current = assignVoiceRegion(channelId, null);
  if (!region || current.region === region) return { appliesNow: current.region === region, activeRegion: current.region };
  if ([...room.values()].some((entry) => entry.regionSwitchVersion !== 1)) {
    return { appliesNow: false, activeRegion: current.region, reason: 'client_upgrade' };
  }
  if (voiceLiveUsersByChannel.get(channelId)?.size) {
    return { appliesNow: false, activeRegion: current.region, reason: 'active_video' };
  }
  if (Date.now() - (voiceRegionSwitchAt.get(channelId) || 0) < 30_000) {
    return { appliesNow: false, activeRegion: current.region, reason: 'cooldown' };
  }
  const next = switchOccupiedVoiceRegion(channelId, region);
  if (!next?.changed) return { appliesNow: false, activeRegion: current.region };
  voiceRegionSwitchAt.set(channelId, Date.now());
  trackRegionSwitch(channelId, {
    previousRegion: current.region, generation: next.generation,
    onRevert: (restored) => {
      if (!ioInstance) return;
      ioInstance.to(`voice:${channelId}`).emit('voice:region:changed', {
        channelId, region: restored.region, generation: restored.generation, reverted: true,
      });
      emitVoiceRoomCount(ioInstance, channelId);
    },
  });
  ioInstance.to(`voice:${channelId}`).emit('voice:region:changed', {
    channelId, region: next.region, generation: next.generation,
  });
  emitVoiceRoomCount(ioInstance, channelId);
  return { appliesNow: true, activeRegion: next.region };
};

function handleVoiceRegionResult(channelId, userId, result) {
  const room = voiceRooms.get(channelId);
  if (room) reportRegionSwitchResult(channelId, userId, result, [...room.keys()]);
}
module.exports.broadcastTheaterQueueUpdate = (channelId) => {
  if (ioInstance) ioInstance.to(`theater:${channelId}`).emit('theater:queue-updated', { channelId });
};
module.exports.broadcastTheaterSync = (channelId) => {
  if (ioInstance) emitTheaterSync(ioInstance, channelId, true);
};
module.exports.advanceTheaterQueue = (channelId) => {
  advanceTheaterQueue(channelId);
  broadcastTheaterQueueAndSync(channelId);
};
module.exports.scheduleTheaterAutoAdvance = (channelId, currentItemId) => scheduleTheaterAutoAdvance(channelId, currentItemId);
module.exports.getPendingTheaterAutoAdvance = (channelId) => serializePendingTheaterAutoAdvance(channelId);
module.exports.clearPendingTheaterAutoAdvance = (channelId) => clearPendingTheaterAutoAdvance(channelId);

// ── Theater helpers ────────────────────────────────────────────────────────────
function emitTheaterRoomPresence(io, channelId) {
  const room = theaterRooms.get(channelId);
  io.emit('theater:room-count', { channelId, count: room ? room.size : 0 });
  io.emit('theater:room-users', {
    channelId,
    users: room ? Array.from(room.values()).map((entry) => entry.user) : [],
    startedAt: room && room.size > 0 ? (theaterRoomStartedAt.get(channelId) ?? null) : null,
  });
}

function buildTheaterPlaybackState(channelId) {
  const state = normalizeTheaterPlaybackState(
    channelId,
    db.prepare('SELECT * FROM theater_state WHERE channel_id = ?').get(channelId),
  );
  if (!state) return null;
  let videoUrl = null;
  if (state.current_item_id) {
    const item = db.prepare('SELECT cached_path FROM theater_queue WHERE id = ?').get(state.current_item_id);
    if (item?.cached_path) {
      if (item.cached_path.startsWith('youtube:')) {
        videoUrl = item.cached_path;
      } else {
        const basename = path.basename(item.cached_path);
        videoUrl = `/ugc/temp-theater/${channelId}/${basename}`;
      }
    }
  }
  return {
    ...state,
    updated_at: state.updated_at * 1000,
    videoUrl,
  };
}

function leaveTheaterRoom(io, socket, channelId, userId) {
  const room = theaterRooms.get(channelId);
  if (!room) {
    if (socket.currentTheaterChannel === channelId) {
      socket.currentTheaterChannel = null;
    }
    return false;
  }
  const entry = room.get(userId);
  if (!entry || entry.socketId !== socket.id) {
    socket.leave(`theater:${channelId}`);
    if (socket.currentTheaterChannel === channelId) {
      socket.currentTheaterChannel = null;
    }
    return false;
  }
  clearPendingTheaterDisconnect(userId);
  room.delete(userId);
  socket.leave(`theater:${channelId}`);
  io.to(`theater:${channelId}`).emit('theater:user-left', { channelId, userId });
  if (room.size === 0) {
    theaterRooms.delete(channelId);
    // Stop sync interval
    const interval = theaterSyncIntervals.get(channelId);
    if (interval) {
      clearInterval(interval);
      theaterSyncIntervals.delete(channelId);
    }
    // Clear state and cleanup cache
    clearPendingTheaterAutoAdvance(channelId);
    db.prepare('UPDATE theater_state SET playing = 0 WHERE channel_id = ?').run(channelId);
    const { deleteChannelCache } = require('../lib/theaterDownload');
    deleteChannelCache(channelId).catch(() => {});
    // Mark all queue items as pending to prevent stale ready state
    db.prepare("UPDATE theater_queue SET cache_status = 'pending', cache_progress = 0, cached_path = NULL WHERE channel_id = ?").run(channelId);
    db.prepare('DELETE FROM theater_queue WHERE channel_id = ?').run(channelId);
    db.prepare('DELETE FROM theater_state WHERE channel_id = ?').run(channelId);
    db.prepare('DELETE FROM theater_skip_votes WHERE channel_id = ?').run(channelId);
    theaterRoomStartedAt.delete(channelId);
    emitTheaterRoomPresence(io, channelId);
  } else {
    // If the leaving user was the host, migrate host to the next user in the room
    const currentState = db.prepare('SELECT host_user_id FROM theater_state WHERE channel_id = ?').get(channelId);
    if (currentState?.host_user_id === userId) {
      const nextHostId = room.keys().next().value;
      if (nextHostId) {
        db.prepare(`
          INSERT INTO theater_state (channel_id, host_user_id, updated_at) VALUES (?, ?, unixepoch())
          ON CONFLICT(channel_id) DO UPDATE SET host_user_id = excluded.host_user_id
        `).run(channelId, nextHostId);
        io.to(`theater:${channelId}`).emit('theater:host-changed', { channelId, hostUserId: nextHostId });
        pteroLog(`[Theater] Host migrated to ${nextHostId} in channel ${channelId} after ${userId} left`);
      }
    }
    emitTheaterRoomPresence(io, channelId);
  }
  if (socket.currentTheaterChannel === channelId) {
    socket.currentTheaterChannel = null;
  }
  return true;
}

function emitTheaterSync(io, channelId, logSync = false) {
  const state = normalizeTheaterPlaybackState(
    channelId,
    db.prepare('SELECT * FROM theater_state WHERE channel_id = ?').get(channelId),
  );
  if (!state) {
    io.to(`theater:${channelId}`).emit('theater:sync', {
      channelId,
      currentItemId: null,
      positionMs: 0,
      playing: false,
      updatedAt: Date.now(),
      videoUrl: null,
    });
    return;
  }
  let videoUrl = null;
  if (state.current_item_id) {
    const item = db.prepare('SELECT cached_path FROM theater_queue WHERE id = ?').get(state.current_item_id);
    if (item?.cached_path) {
      if (item.cached_path.startsWith('youtube:')) {
        videoUrl = item.cached_path;
      } else {
        const path = require('path');
        const basename = path.basename(item.cached_path);
        videoUrl = `/ugc/temp-theater/${channelId}/${basename}`;
      }
    }
  }
  if (logSync) pteroLog(`[Theater] Sync broadcast for channel ${channelId}: ${state.playing ? 'PLAYING' : 'PAUSED'} at ${Math.round(state.position_ms / 1000)}s, item=${state.current_item_id || 'none'}, videoUrl=${videoUrl || 'none'}`);
  io.to(`theater:${channelId}`).emit('theater:sync', {
    channelId,
    currentItemId: state.current_item_id,
    positionMs: state.position_ms,
    durationMs: state.duration_ms || 0,
    playing: !!state.playing,
    updatedAt: state.updated_at * 1000,
    hostUserId: state.host_user_id,
    videoUrl,
    pendingAutoAdvance: serializePendingTheaterAutoAdvance(channelId),
  });
}

function normalizeTheaterPlaybackState(channelId, state) {
  if (!state) return null;

  const nowMs = Date.now();
  const durationMs = Math.max(0, Number(state.duration_ms) || 0);
  let positionMs = Math.max(0, Number(state.position_ms) || 0);
  let playing = !!state.playing;
  let updatedAtSec = Math.max(0, Number(state.updated_at) || Math.floor(nowMs / 1000));
  let changed = false;

  if (durationMs > 0 && positionMs > durationMs) {
    positionMs = durationMs;
    changed = true;
  }

  if (durationMs > 0) {
    const updatedAtMs = updatedAtSec * 1000;
    const expectedMs = positionMs + (playing ? Math.max(0, nowMs - updatedAtMs) : 0);
    if (expectedMs >= Math.max(0, durationMs - 1000)) {
      if (maybeAdvanceCompletedTheaterItem(channelId, state)) {
        return db.prepare('SELECT * FROM theater_state WHERE channel_id = ?').get(channelId);
      }
      playing = false;
      positionMs = durationMs;
      updatedAtSec = Math.floor(nowMs / 1000);
      changed = true;
    }
  }

  if (!changed) return state;

  db.prepare('UPDATE theater_state SET position_ms = ?, playing = ?, updated_at = ? WHERE channel_id = ?')
    .run(positionMs, playing ? 1 : 0, updatedAtSec, channelId);

  return db.prepare('SELECT * FROM theater_state WHERE channel_id = ?').get(channelId);
}

function advanceTheaterQueue(channelId) {
  clearPendingTheaterAutoAdvance(channelId);
  const state = db.prepare('SELECT * FROM theater_state WHERE channel_id = ?').get(channelId);
  const currentItemId = state?.current_item_id;

  // Remove the current item from the queue before advancing.
  if (currentItemId) {
    const currentItem = db.prepare('SELECT title FROM theater_queue WHERE id = ?').get(currentItemId);
    pteroLog(`[Theater] Advancing queue in channel ${channelId} — removing "${currentItem?.title || currentItemId}" from queue`);
    db.prepare('DELETE FROM theater_skip_votes WHERE channel_id = ?').run(channelId);
    db.prepare('DELETE FROM theater_queue WHERE id = ?').run(currentItemId);
  }

  // Find next ready item
  const nextItem = db.prepare(`
    SELECT id FROM theater_queue
    WHERE channel_id = ? AND cache_status = 'ready' AND id != COALESCE(?, '')
    ORDER BY position ASC, created_at ASC
    LIMIT 1
  `).get(channelId, currentItemId || null);

  db.prepare(`
    INSERT INTO theater_state (channel_id, current_item_id, position_ms, duration_ms, playing, updated_at)
    VALUES (?, ?, 0, 0, ?, unixepoch())
    ON CONFLICT(channel_id) DO UPDATE SET
      current_item_id = excluded.current_item_id,
      position_ms = 0,
      duration_ms = 0,
      playing = excluded.playing,
      updated_at = unixepoch()
  `).run(channelId, nextItem?.id || null, nextItem ? 1 : 0);
}

function maybeAdvanceCompletedTheaterItem(channelId, stateOverride = null) {
  const state = stateOverride || db.prepare('SELECT * FROM theater_state WHERE channel_id = ?').get(channelId);
  if (!state?.current_item_id) return false;

  const durationMs = Math.max(0, Number(state.duration_ms) || 0);
  if (durationMs <= 0) return false;

  const positionMs = Math.max(0, Number(state.position_ms) || 0);
  const updatedAtMs = Math.max(0, Number(state.updated_at) || 0) * 1000;
  const expectedMs = positionMs + (state.playing ? Math.max(0, Date.now() - updatedAtMs) : 0);
  if (expectedMs < Math.max(0, durationMs - 1000)) return false;

  if (!isTheaterAutoAdvanceEnabled(channelId)) return false;

  if (scheduleTheaterAutoAdvance(channelId, state.current_item_id || null)) {
    return true;
  }

  advanceTheaterQueue(channelId);
  broadcastTheaterQueueAndSync(channelId);
  return true;
}

function isTheaterAutoAdvanceEnabled(channelId) {
  const settings = db.prepare('SELECT theater_auto_advance FROM channel_settings WHERE channel_id = ?').get(channelId);
  return settings?.theater_auto_advance !== 0;
}

function getNextReadyTheaterItem(channelId, currentItemId) {
  return db.prepare(`
    SELECT tq.id, tq.title, u.username as added_by_username
    FROM theater_queue tq
    LEFT JOIN users u ON u.id = tq.added_by
    WHERE tq.channel_id = ? AND tq.cache_status = 'ready' AND tq.id != COALESCE(?, '')
    ORDER BY tq.position ASC, tq.created_at ASC
    LIMIT 1
  `).get(channelId, currentItemId || null);
}

function scheduleTheaterAutoAdvance(channelId, currentItemId) {
  const existing = pendingTheaterAutoAdvances.get(channelId);
  if (existing && existing.currentItemId === currentItemId) return true;

  clearPendingTheaterAutoAdvance(channelId);
  const nextItem = getNextReadyTheaterItem(channelId, currentItemId);
  if (!nextItem) return false;

  const startedAt = Date.now();
  const pending = {
    currentItemId,
    nextItemId: nextItem.id,
    nextTitle: nextItem.title || 'Untitled video',
    nextAddedByUsername: nextItem.added_by_username || null,
    startedAt,
    endsAt: startedAt + THEATER_AUTO_ADVANCE_DELAY_MS,
    timer: setTimeout(() => {
      completePendingTheaterAutoAdvance(channelId, currentItemId);
    }, THEATER_AUTO_ADVANCE_DELAY_MS),
  };
  pendingTheaterAutoAdvances.set(channelId, pending);
  pteroLog(`[Theater] Auto-advance countdown started in channel ${channelId}: next="${pending.nextTitle}" in ${THEATER_AUTO_ADVANCE_DELAY_MS / 1000}s`);
  if (ioInstance) emitTheaterSync(ioInstance, channelId, true);
  return true;
}

function completePendingTheaterAutoAdvance(channelId, currentItemId) {
  const pending = pendingTheaterAutoAdvances.get(channelId);
  if (!pending || pending.currentItemId !== currentItemId) return;
  pendingTheaterAutoAdvances.delete(channelId);
  const state = db.prepare('SELECT current_item_id FROM theater_state WHERE channel_id = ?').get(channelId);
  if ((state?.current_item_id || null) !== currentItemId) return;
  pteroLog(`[Theater] Auto-advance countdown complete in channel ${channelId}`);
  advanceTheaterQueue(channelId);
  broadcastTheaterQueueAndSync(channelId);
}

function clearPendingTheaterAutoAdvance(channelId) {
  const pending = pendingTheaterAutoAdvances.get(channelId);
  if (!pending) return;
  clearTimeout(pending.timer);
  pendingTheaterAutoAdvances.delete(channelId);
}

function serializePendingTheaterAutoAdvance(channelId) {
  const pending = pendingTheaterAutoAdvances.get(channelId);
  if (!pending) return null;
  return {
    currentItemId: pending.currentItemId,
    nextItemId: pending.nextItemId,
    nextTitle: pending.nextTitle,
    nextAddedByUsername: pending.nextAddedByUsername,
    startedAt: pending.startedAt,
    endsAt: pending.endsAt,
  };
}

function broadcastTheaterQueueUpdate(channelId) {
  if (ioInstance) ioInstance.to(`theater:${channelId}`).emit('theater:queue-updated', { channelId });
}

function broadcastTheaterQueueAndSync(channelId) {
  broadcastTheaterQueueUpdate(channelId);
  if (ioInstance) emitTheaterSync(ioInstance, channelId, true);
}

function leaveVoiceRoom(io, socket, channelId, userId, { moved = false } = {}) {
  const room = voiceRooms.get(channelId);
  if (!room) {
    if (socket.currentVoiceChannel === channelId) {
      socket.currentVoiceChannel = null;
    }
    return false;
  }
  const entry = room.get(userId);
  if (!entry || entry.socketId !== socket.id) {
    socket.leave(`voice:${channelId}`);
    if (socket.currentVoiceChannel === channelId) {
      socket.currentVoiceChannel = null;
    }
    return false;
  }
  clearPendingVoiceDisconnect(userId);
  room.delete(userId);
  setVoiceLiveState(io, channelId, userId, false);
  socket.leave(`voice:${channelId}`);
  io.to(`voice:${channelId}`).emit('voice:user-left', moved ? { channelId, userId, moved } : { channelId, userId });
  if (room.size > 0) {
    emitVoiceRoomCount(io, channelId);
    emitVoiceRoomSync(io, channelId);
  }
  if (room.size === 0) {
    voiceRooms.delete(channelId);
    voiceRoomStartedAt.delete(channelId);
    voiceRegionSwitchAt.delete(channelId);
    clearRegionSwitch(channelId);
    markVoiceEmpty(channelId);
    emitVoiceRoomCount(io, channelId);
    io.emit('voice:room-sync', { channelId, users: [], startedAt: null });
  }
  if (socket.currentVoiceChannel === channelId) {
    socket.currentVoiceChannel = null;
  }
  return true;
}

function emitVoiceRoomCount(io, channelId) {
  const room = voiceRooms.get(channelId);
  io.emit('voice:room-count', {
    channelId,
    count: room ? room.size : 0,
    startedAt: room && room.size > 0 ? (voiceRoomStartedAt.get(channelId) ?? null) : null,
    region: getVoiceRoomRegion(channelId, room),
  });
}

// Central-fallback region of an occupied voice room, or null (own LiveKit/empty).
function getVoiceRoomRegion(channelId, room = voiceRooms.get(channelId)) {
  return room?.size ? (getVoiceRegionSession(channelId)?.region ?? null) : null;
}

function emitVoiceRoomSync(io, channelId) {
  const room = voiceRooms.get(channelId);
  io.emit('voice:room-sync', {
    channelId,
    users: room ? Array.from(room.values()).map((entry) => entry.user) : [],
    liveUserIds: getVoiceLiveUserIds(channelId),
    startedAt: room && room.size > 0 ? (voiceRoomStartedAt.get(channelId) ?? null) : null,
    region: getVoiceRoomRegion(channelId, room),
  });
}

function buildVoiceRoomCounts() {
  return Array.from(voiceRooms.entries()).map(([channelId, room]) => ({
    channelId,
    count: room.size,
    users: Array.from(room.values()).map((entry) => entry.user),
    liveUserIds: getVoiceLiveUserIds(channelId),
    startedAt: room.size > 0 ? (voiceRoomStartedAt.get(channelId) ?? null) : null,
    region: getVoiceRoomRegion(channelId, room),
  }));
}

function getVoiceLiveUserIds(channelId) {
  const liveUsers = voiceLiveUsersByChannel.get(channelId);
  if (!liveUsers || liveUsers.size === 0) return [];
  return Array.from(liveUsers);
}

function emitVoiceLiveSync(io, channelId) {
  io.emit('voice:live-sync', {
    channelId,
    userIds: getVoiceLiveUserIds(channelId),
  });
}

function setVoiceLiveState(io, channelId, userId, live) {
  if (!channelId || !userId) return;
  const room = voiceRooms.get(channelId);
  const liveUsers = voiceLiveUsersByChannel.get(channelId) ?? new Set();
  const hadUser = liveUsers.has(userId);

  if (!live || !room || !room.has(userId)) {
    if (!hadUser) return;
    liveUsers.delete(userId);
    if (liveUsers.size === 0) voiceLiveUsersByChannel.delete(channelId);
    else voiceLiveUsersByChannel.set(channelId, liveUsers);
    emitVoiceLiveSync(io, channelId);
    emitVoiceRoomSync(io, channelId);
    return;
  }

  if (hadUser) return;
  liveUsers.add(userId);
  voiceLiveUsersByChannel.set(channelId, liveUsers);
  emitVoiceLiveSync(io, channelId);
  emitVoiceRoomSync(io, channelId);
}
