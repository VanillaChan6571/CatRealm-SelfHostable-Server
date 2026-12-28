const router = require('express').Router();
const CHANNEL_TYPES = ['basic', 'media', 'voice', 'announcement', 'forum', 'theater', 'tracker', 'board'];
const { randomUUID } = require('crypto');
const path = require('path');
const db = require('../db');
const { removeLocalUploads } = require('../lib/uploadPaths');
const permissionModel = require('../permissionModel');
const {
  PERMISSIONS,
  hasPermission,
  hasChannelPermission,
  computeUserChannelPermissions,
  computeUserChannelPermissionKeys,
} = require('../permissions');
const {
  broadcastChannelUpdate,
  emitChannelLifecycleEvent,
  visibleChannelSocketIds,
  emitMessage,
  emitPermissionsChanged,
} = require('../socket/handler');
const { getSetting } = require('../settings');
const { encryptMessageContent, decryptMessageRows } = require('../messageCrypto');
const {
  WEBHOOK_SCOPE_CHANNEL,
  listWebhooks,
  createWebhook,
  updateWebhook,
  regenerateWebhookSecret,
  deleteWebhook,
  queueChannelCreatedEvent,
  queueChannelDeletedEvent,
} = require('../webhooks');
const { AUDIT_ACTIONS, logAuditAction, diffFields } = require('../lib/auditLog');
const { normalizeCategoryColor: normalizeNameColor } = require('../lib/categoryColor');

function allowsNsfw(userId) {
  const prefs = db.prepare('SELECT preferences FROM user_content_social_prefs WHERE user_id = ?').get(userId);
  if (!prefs) return false;
  try {
    const parsed = JSON.parse(prefs.preferences);
    return parsed?.allowNsfw === true;
  } catch (_err) {
    return false;
  }
}

function visibleChannelListForUser(user, channels) {
  const canManageNsfwChannels = hasPermission(user, PERMISSIONS.MANAGE_CHANNELS);
  const allowNsfw = canManageNsfwChannels ? true : allowsNsfw(user.id);
  const visible = [];
  for (const channel of channels) {
    const effectivePermissions = computeUserChannelPermissions(user, channel.id, db);
    if (!hasChannelPermission(user, channel.id, PERMISSIONS.VIEW_CHANNELS, db)) continue;
    if (!allowNsfw && channel.nsfw) continue;
    visible.push({
      ...channel,
      effective_permissions: effectivePermissions,
      effective_permission_keys: computeUserChannelPermissionKeys(user, channel.id, db),
    });
  }
  return visible;
}

function validateOverwriteTarget(targetType, targetId) {
  if (!['role', 'user'].includes(targetType)) {
    return 'targetType must be role or user';
  }
  if (typeof targetId !== 'string' || !targetId.trim()) {
    return 'targetId required';
  }
  if (targetType === 'role') {
    const role = db.prepare('SELECT id FROM roles WHERE id = ?').get(targetId);
    if (!role) return 'Role not found';
    return null;
  }
  const user = db.prepare('SELECT id FROM users WHERE id = ?').get(targetId);
  if (!user) return 'User not found';
  return null;
}

function listChannelOverwrites(channelId) {
  return db.prepare(`
    SELECT * FROM channel_permission_overwrites
    WHERE channel_id = ?
    ORDER BY created_at, target_type, target_id
  `).all(channelId).map((row) => withOverwriteKeys('channel', row));
}

function withOverwriteKeys(scope, row) {
  const keys = permissionModel.overwriteKeys(db, scope, row);
  return { ...row, allowKeys: keys.allow, denyKeys: keys.deny };
}

function isSystemRulesChannel(channel) {
  return channel?.type === 'rules';
}

// GET /api/channels - list all channels
router.get('/', (req, res) => {
  const channels = db.prepare('SELECT * FROM channels ORDER BY position ASC').all();
  res.json(visibleChannelListForUser(req.user, channels));
});

// GET /api/channels/read-state - latest message vs. the caller's read position, per visible channel.
// Clients that are not connected to this realm's socket (mobile background, other servers) use it
// to decide which channels to highlight. Unpublished scheduled messages don't count. Thread replies
// don't count either, except in forum channels, where replies to posts are the channel's activity.
router.get('/read-state', (req, res) => {
  const channels = visibleChannelListForUser(req.user, db.prepare('SELECT * FROM channels').all());
  const member = db.prepare('SELECT COALESCE(membership_started_at, created_at) AS started_at FROM users WHERE id = ?').get(req.user.id);
  const membershipStartedAt = member?.started_at ?? 0;
  const latestStmt = db.prepare(`
    SELECT created_at, user_id FROM messages
    WHERE channel_id = ? AND (thread_id IS NULL OR ? = 1) AND scheduled_at IS NULL AND message_type != 'system'
    ORDER BY created_at DESC LIMIT 1
  `);
  // Capped so a never-read busy channel stays a bounded index scan; clients show 99+.
  const countStmt = db.prepare(`
    SELECT COUNT(*) AS n FROM (
      SELECT 1 FROM messages
      WHERE channel_id = ? AND created_at > ? AND user_id != ?
        AND (thread_id IS NULL OR ? = 1) AND scheduled_at IS NULL AND message_type != 'system'
      LIMIT 100
    )
  `);
  const prefs = new Map(
    db.prepare('SELECT channel_id, muted, last_read_at FROM channel_prefs WHERE user_id = ?')
      .all(req.user.id)
      .map((row) => [row.channel_id, row]),
  );
  const forumPosts = db.prepare(`
    SELECT t.id, t.parent_message_id, COALESCE(fr.last_read_at, 0) AS last_read_at
    FROM threads t LEFT JOIN forum_post_reads fr ON fr.thread_id = t.id AND fr.user_id = ?
    WHERE t.channel_id = ?
  `);
  const forumUnread = db.prepare(`
    SELECT COUNT(*) AS n FROM messages
    WHERE channel_id = ? AND (id = ? OR thread_id = ?) AND created_at > ?
      AND user_id != ? AND scheduled_at IS NULL AND message_type != 'system'
  `);
  const state = {};
  for (const channel of channels) {
    const countReplies = channel.type === 'forum' ? 1 : 0;
    const latest = latestStmt.get(channel.id, countReplies);
    const pref = prefs.get(channel.id);
    const lastReadAt = Math.max(pref?.last_read_at ?? 0, membershipStartedAt);
    // A forum can contain several posts with independent read positions.
    const forumUnreadCount = channel.type === 'forum'
      ? forumPosts.all(req.user.id, channel.id).reduce((sum, post) => sum + forumUnread.get(
        channel.id, post.parent_message_id, post.id,
        Math.max(lastReadAt, post.last_read_at), req.user.id,
      ).n, 0)
      : 0;
    // Your own latest message means you've seen an ordinary channel up to there.
    const unread = channel.type === 'forum'
      ? forumUnreadCount > 0
      : !!latest && latest.created_at > lastReadAt && latest.user_id !== req.user.id;
    state[channel.id] = {
      lastMessageAt: latest?.created_at ?? 0,
      lastReadAt,
      muted: !!pref?.muted,
      unread,
      unreadCount: unread ? (channel.type === 'forum'
        ? Math.min(100, forumUnreadCount)
        : countStmt.get(channel.id, lastReadAt, req.user.id, countReplies).n) : 0,
    };
  }
  res.json({ channels: state });
});

// POST /api/channels - create channel (admin only)
router.post('/', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }

  const { name, description, type, categoryId, allowDisplayName } = req.body;
  if (!name) return res.status(400).json({ error: 'Channel name required' });
  const color = normalizeNameColor(req.body?.color);
  if (!color.ok) return res.status(400).json({ error: 'Invalid channel color' });

  const maxPos = db.prepare('SELECT MAX(position) as m FROM channels').get().m || 0;
  const id = randomUUID();
  const channelType = CHANNEL_TYPES.includes(type) ? type : 'basic';
  const channelName = allowDisplayName ? name.trim() : name.toLowerCase().replace(/\s+/g, '-');
  db.prepare('INSERT INTO channels (id, name, description, type, position, category_id, color) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(id, channelName, description || null, channelType, maxPos + 1, categoryId || null, color.value);

  const channel = db.prepare('SELECT * FROM channels WHERE id = ?').get(id);
  logAuditAction(AUDIT_ACTIONS.CHANNEL_CREATE, req.user.id, {
    targetType: 'channel',
    targetId: id,
    channelId: id,
    details: { name: channel.name, type: channel.type },
  });
  queueChannelCreatedEvent(channel);
  broadcastChannelUpdate();
  emitChannelLifecycleEvent('channel:created', channel, req.user.id);
  res.status(201).json(channel);
});

// DELETE /api/channels/:id - delete channel (admin only)
router.delete('/:id', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }
  const channel = db.prepare('SELECT * FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  if (isSystemRulesChannel(channel)) {
    return res.status(400).json({ error: 'Realm Rules is a system channel and cannot be deleted' });
  }
  const attachmentUrls = db.prepare(`
    SELECT a.url FROM tracker_issue_attachments a
    JOIN channel_items i ON i.id = a.item_id
    WHERE i.channel_id = ?
  `).all(channel.id).map((row) => row.url);
  const lifecycleRecipients = visibleChannelSocketIds(channel);
  queueChannelDeletedEvent(channel);
  db.prepare('DELETE FROM channels WHERE id = ?').run(req.params.id);
  removeLocalUploads(process.env.UGC_IMAGES_DIR || path.join(__dirname, '../../data/ugc/images'), attachmentUrls);
  logAuditAction(AUDIT_ACTIONS.CHANNEL_DELETE, req.user.id, {
    targetType: 'channel',
    targetId: channel.id,
    channelId: channel.id,
    details: { name: channel.name, type: channel.type },
  });
  broadcastChannelUpdate();
  emitChannelLifecycleEvent('channel:deleted', channel, req.user.id, lifecycleRecipients);
  res.json({ success: true });
});

// PATCH /api/channels/:id - edit channel
router.patch('/:id', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }
  const { name, description, type, categoryId, position, allowDisplayName, forumLayout } = req.body ?? {};
  const channel = db.prepare('SELECT * FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  const systemRulesChannel = isSystemRulesChannel(channel);
  // `color` present (even null) changes it; absent leaves it alone. Any channel,
  // the system rules channel included, can be colour-marked.
  if (Object.prototype.hasOwnProperty.call(req.body ?? {}, 'color')) {
    const color = normalizeNameColor(req.body.color);
    if (!color.ok) return res.status(400).json({ error: 'Invalid channel color' });
    db.prepare('UPDATE channels SET color = ? WHERE id = ?').run(color.value, req.params.id);
  }
  if (typeof name === 'string' && name.trim().length >= 2) {
    const nextName = systemRulesChannel
      ? name.trim()
      : allowDisplayName === true
        ? name.trim()
        : allowDisplayName === false
          ? name.toLowerCase().replace(/\s+/g, '-')
          : name.trim();
    db.prepare('UPDATE channels SET name = ? WHERE id = ?').run(nextName, req.params.id);
  }
  if (systemRulesChannel) {
    db.prepare(`
      UPDATE channels
      SET description = 'Read the realm rules',
          type = 'rules',
          category_id = NULL
      WHERE id = ?
    `).run(req.params.id);
    const updated = db.prepare('SELECT * FROM channels WHERE id = ?').get(req.params.id);
    broadcastChannelUpdate();
    return res.json(updated);
  }
  if (typeof description === 'string') {
    db.prepare('UPDATE channels SET description = ? WHERE id = ?').run(description.trim(), req.params.id);
  }
  if (typeof type === 'string' && CHANNEL_TYPES.includes(type)) {
    db.prepare('UPDATE channels SET type = ? WHERE id = ?').run(type, req.params.id);
  }
  if (typeof categoryId === 'string' || categoryId === null) {
    db.prepare('UPDATE channels SET category_id = ? WHERE id = ?').run(categoryId, req.params.id);
  }
  if (typeof req.body.nsfw === 'boolean') {
    db.prepare('UPDATE channels SET nsfw = ? WHERE id = ?').run(req.body.nsfw ? 1 : 0, req.params.id);
  }
  if (typeof position === 'number') {
    db.prepare('UPDATE channels SET position = ? WHERE id = ?').run(position, req.params.id);
  }
  if (typeof forumLayout === 'string' && ['list', 'gallery', 'user_choice'].includes(forumLayout)) {
    db.prepare('UPDATE channels SET forum_layout = ? WHERE id = ?').run(forumLayout, req.params.id);
  }
  const updated = db.prepare('SELECT * FROM channels WHERE id = ?').get(req.params.id);
  const changes = diffFields(channel, updated, ['name', 'description', 'type', 'category_id', 'nsfw', 'position', 'forum_layout', 'color']);
  if (changes) {
    logAuditAction(AUDIT_ACTIONS.CHANNEL_UPDATE, req.user.id, {
      targetType: 'channel',
      targetId: channel.id,
      channelId: channel.id,
      details: { name: updated.name, changes },
    });
  }
  broadcastChannelUpdate();
  res.json(updated);
});

// POST /api/channels/:id/duplicate
router.post('/:id/duplicate', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }
  const channel = db.prepare('SELECT * FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  if (isSystemRulesChannel(channel)) {
    return res.status(400).json({ error: 'Realm Rules is a system channel and cannot be duplicated' });
  }
  const maxPos = db.prepare('SELECT MAX(position) as m FROM channels').get().m || 0;
  const id = randomUUID();
  const name = `${channel.name}-copy`;
  db.prepare('INSERT INTO channels (id, name, description, type, position, category_id, color) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(id, name, channel.description, channel.type, maxPos + 1, channel.category_id, channel.color ?? null);
  const newChannel = db.prepare('SELECT * FROM channels WHERE id = ?').get(id);
  logAuditAction(AUDIT_ACTIONS.CHANNEL_CREATE, req.user.id, {
    targetType: 'channel',
    targetId: id,
    channelId: id,
    details: { name: newChannel.name, type: newChannel.type, duplicated_from: channel.id },
  });
  queueChannelCreatedEvent(newChannel);
  broadcastChannelUpdate();
  emitChannelLifecycleEvent('channel:created', newChannel, req.user.id);
  res.status(201).json(newChannel);
});

// GET /api/channels/:id/pins
router.get('/:id/pins', (req, res) => {
  const { id } = req.params;
  const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  if (!hasChannelPermission(req.user, id, PERMISSIONS.VIEW_CHANNELS, db)) {
    return res.status(403).json({ error: 'Missing permission: view_channels' });
  }
  if (!hasChannelPermission(req.user, id, PERMISSIONS.READ_CHAT_HISTORY, db)) {
    return res.status(403).json({ error: 'Missing permission: read_chat_history' });
  }
  const pins = db.prepare(`
    SELECT p.message_id, p.pinned_at, p.pinned_by, m.content, m.created_at, u.username
    FROM pins p
    JOIN messages m ON m.id = p.message_id
    JOIN users u ON u.id = p.pinned_by
    WHERE p.channel_id = ?
    ORDER BY p.pinned_at DESC
  `).all(id);
  res.json(decryptMessageRows(pins));
});

// POST /api/channels/:id/pins
router.post('/:id/pins', (req, res) => {
  if (!hasChannelPermission(req.user, req.params.id, PERMISSIONS.PIN_MESSAGES, db)) {
    return res.status(403).json({ error: 'Missing permission: pin_messages' });
  }
  const { messageId } = req.body ?? {};
  if (!messageId) return res.status(400).json({ error: 'messageId required' });
  const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  const msg = db.prepare('SELECT id, channel_id FROM messages WHERE id = ?').get(messageId);
  if (!msg || msg.channel_id !== req.params.id) {
    return res.status(400).json({ error: 'Message not in channel' });
  }
  const maxPins = Number(getSetting('max_pins', '300'));
  const pinCount = db.prepare('SELECT COUNT(*) as c FROM pins WHERE channel_id = ?').get(req.params.id).c;
  if (pinCount >= maxPins) return res.status(400).json({ error: 'Pin limit reached' });
  db.prepare('INSERT OR IGNORE INTO pins (channel_id, message_id, pinned_by) VALUES (?, ?, ?)')
    .run(req.params.id, messageId, req.user.id);

  // Post a system-style message
  const { randomUUID } = require('crypto');
  const now = Math.floor(Date.now() / 1000);
  const sysId = randomUUID();
  const content = `${req.user.username} pinned a message.`;
  db.prepare(`
    INSERT INTO messages (id, channel_id, user_id, content, created_at, message_type, attachment_url)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(sysId, req.params.id, req.user.id, encryptMessageContent(content), now, 'system', messageId);

  emitMessage(req.params.id, {
    id: sysId,
    channel_id: req.params.id,
    user_id: req.user.id,
    username: req.user.username,
    content,
    edited: 0,
    is_owner: req.user.is_owner ? 1 : 0,
    role_color: null,
    message_type: 'system',
    attachment_url: messageId,
    created_at: now,
  });
  res.json({ success: true });
});

// DELETE /api/channels/:id/pins/:messageId
router.delete('/:id/pins/:messageId', (req, res) => {
  if (!hasChannelPermission(req.user, req.params.id, PERMISSIONS.PIN_MESSAGES, db)) {
    return res.status(403).json({ error: 'Missing permission: pin_messages' });
  }
  db.prepare('DELETE FROM pins WHERE channel_id = ? AND message_id = ?')
    .run(req.params.id, req.params.messageId);
  res.json({ success: true });
});

// PATCH /api/channels/:id/prefs
router.patch('/:id/prefs', (req, res) => {
  const { muted, lastReadAt } = req.body ?? {};
  const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  if (!hasChannelPermission(req.user, req.params.id, PERMISSIONS.VIEW_CHANNELS, db)) {
    return res.status(403).json({ error: 'Missing permission: view_channels' });
  }
  const current = db.prepare('SELECT * FROM channel_prefs WHERE user_id = ? AND channel_id = ?').get(req.user.id, req.params.id);
  const nextMuted = typeof muted === 'boolean' ? (muted ? 1 : 0) : (current?.muted ?? 0);
  const nextRead = typeof lastReadAt === 'number' ? lastReadAt : (current?.last_read_at ?? 0);
  db.prepare(`
    INSERT INTO channel_prefs (user_id, channel_id, muted, last_read_at)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(user_id, channel_id)
    DO UPDATE SET muted = excluded.muted, last_read_at = excluded.last_read_at
  `).run(req.user.id, req.params.id, nextMuted, nextRead);
  res.json({ muted: !!nextMuted, lastReadAt: nextRead });
});

// GET /api/channels/:id/settings - Get channel settings
router.get('/:id/settings', (req, res) => {
  const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  if (!hasChannelPermission(req.user, req.params.id, PERMISSIONS.VIEW_CHANNELS, db)) {
    return res.status(403).json({ error: 'Missing permission: view_channels' });
  }

  const settings = db.prepare('SELECT * FROM channel_settings WHERE channel_id = ?').get(req.params.id);
  res.json(settings || {
    channel_id: req.params.id,
    slowmode: 0,
    default_reaction: null,
    user_limit: 0,
    bitrate: 64000,
    video_quality_mode: '720p',
    default_framerate: 60,
    voice_region_override: null,
    thread_auto_archive: 1440,
    thread_creation_cooldown: 0,
  });
});

// PATCH /api/channels/:id/voice-region - Persist a Central-fallback voice override.
router.patch('/:id/voice-region', (req, res) => {
  const channelId = req.params.id;
  const channel = db.prepare('SELECT id, type FROM channels WHERE id = ?').get(channelId);
  if (!channel || channel.type !== 'voice') return res.status(404).json({ error: 'Voice channel not found' });
  if (!hasChannelPermission(req.user, channelId, PERMISSIONS.MANAGE_CHANNELS, db)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }
  const capability = require('../lib/mediaConfig').getMediaCapability(['voice']);
  if (capability.enabled || !capability.liveKitFallbackContexts?.includes('voice')) {
    return res.status(409).json({ error: 'This realm uses its own LiveKit' });
  }
  const region = req.body?.region;
  if (region !== null && region !== 'eu' && region !== 'us-central') {
    return res.status(400).json({ error: 'Region must be Automatic, EU, or US Central' });
  }
  db.prepare('INSERT OR IGNORE INTO channel_settings (channel_id) VALUES (?)').run(channelId);
  db.prepare('UPDATE channel_settings SET voice_region_override = ? WHERE channel_id = ?').run(region, channelId);
  const { resetEmptyVoiceRegion, getVoiceRegionSession } = require('../lib/voiceRegionState');
  resetEmptyVoiceRegion(channelId);
  const currentSession = getVoiceRegionSession(channelId);
  const result = currentSession?.occupied
    ? require('../socket/handler').applyVoiceRegionOverride(channelId, region)
    : { appliesNow: true, activeRegion: null };
  res.json({ ok: true, region, ...result });
});

// PATCH /api/channels/:id/settings - Update channel settings
router.patch('/:id/settings', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }

  const {
    slowmode,
    defaultReaction,
    userLimit,
    bitrate,
    videoQualityMode,
    defaultFramerate,
    threadAutoArchive,
    threadCreationCooldown,
  } = req.body ?? {};
  const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });

  // Validate slowmode (0-21600 seconds)
  if (typeof slowmode === 'number' && (slowmode < 0 || slowmode > 21600)) {
    return res.status(400).json({ error: 'Slowmode must be between 0 and 21600 seconds' });
  }

  // Validate userLimit (0-99)
  if (typeof userLimit === 'number' && (userLimit < 0 || userLimit > 99)) {
    return res.status(400).json({ error: 'User limit must be between 0 and 99' });
  }

  // Validate bitrate (8000-384000)
  if (typeof bitrate === 'number' && (bitrate < 8000 || bitrate > 384000)) {
    return res.status(400).json({ error: 'Bitrate must be between 8000 and 384000' });
  }

  // Validate videoQualityMode
  if (typeof videoQualityMode === 'string' && !['720p', '1080p', '1440p'].includes(videoQualityMode)) {
    return res.status(400).json({ error: 'Video quality mode must be 720p, 1080p, or 1440p' });
  }

  if (typeof defaultFramerate === 'number' && ![24, 48, 60].includes(defaultFramerate)) {
    return res.status(400).json({ error: 'Default framerate must be 24, 48, or 60' });
  }

  if (typeof threadAutoArchive === 'number' && ![0, 60, 1440, 4320, 10080].includes(threadAutoArchive)) {
    return res.status(400).json({ error: 'Thread auto-archive must be 0, 60, 1440, 4320, or 10080' });
  }

  if (typeof threadCreationCooldown === 'number' && (threadCreationCooldown < 0 || threadCreationCooldown > 21600)) {
    return res.status(400).json({ error: 'Thread creation cooldown must be between 0 and 21600 seconds' });
  }

  const current = db.prepare('SELECT * FROM channel_settings WHERE channel_id = ?').get(req.params.id);
  const nextSlowmode = typeof slowmode === 'number' ? slowmode : (current?.slowmode ?? 0);
  const nextReaction = typeof defaultReaction === 'string' || defaultReaction === null ? defaultReaction : (current?.default_reaction ?? null);
  const nextUserLimit = typeof userLimit === 'number' ? userLimit : (current?.user_limit ?? 0);
  const nextBitrate = typeof bitrate === 'number' ? bitrate : (current?.bitrate ?? 64000);
  const nextVideoQuality = typeof videoQualityMode === 'string' ? videoQualityMode : (current?.video_quality_mode ?? '720p');
  const nextDefaultFramerate = typeof defaultFramerate === 'number' ? defaultFramerate : (current?.default_framerate ?? 60);
  const nextThreadAutoArchive = typeof threadAutoArchive === 'number' ? threadAutoArchive : (current?.thread_auto_archive ?? 1440);
  const nextThreadCreationCooldown = typeof threadCreationCooldown === 'number' ? threadCreationCooldown : (current?.thread_creation_cooldown ?? 0);

  db.prepare(`
    INSERT INTO channel_settings (
      channel_id,
      slowmode,
      default_reaction,
      user_limit,
      bitrate,
      video_quality_mode,
      default_framerate,
      thread_auto_archive,
      thread_creation_cooldown
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(channel_id)
    DO UPDATE SET
      slowmode = excluded.slowmode,
      default_reaction = excluded.default_reaction,
      user_limit = excluded.user_limit,
      bitrate = excluded.bitrate,
      video_quality_mode = excluded.video_quality_mode,
      default_framerate = excluded.default_framerate,
      thread_auto_archive = excluded.thread_auto_archive,
      thread_creation_cooldown = excluded.thread_creation_cooldown
  `).run(
    req.params.id,
    nextSlowmode,
    nextReaction,
    nextUserLimit,
    nextBitrate,
    nextVideoQuality,
    nextDefaultFramerate,
    nextThreadAutoArchive,
    nextThreadCreationCooldown
  );

  res.json({
    slowmode: nextSlowmode,
    defaultReaction: nextReaction,
    userLimit: nextUserLimit,
    bitrate: nextBitrate,
    videoQualityMode: nextVideoQuality,
    defaultFramerate: nextDefaultFramerate,
    threadAutoArchive: nextThreadAutoArchive,
    threadCreationCooldown: nextThreadCreationCooldown,
  });
});

// POST /api/channels/:id/permissions/sync-from-category
router.post('/:id/permissions/sync-from-category', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }

  const channel = db.prepare('SELECT id, category_id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  if (!channel.category_id) {
    return res.status(400).json({ error: 'Channel is not inside a category' });
  }

  const category = db.prepare('SELECT id FROM categories WHERE id = ?').get(channel.category_id);
  if (!category) return res.status(404).json({ error: 'Category not found' });

  const categoryOverwrites = db.prepare(`
    SELECT id, target_type, target_id, allow, deny
    FROM category_permission_overwrites
    WHERE category_id = ?
  `).all(channel.category_id).map((row) => withOverwriteKeys('category', row));

  const syncTransaction = db.transaction((channelId, overwrites) => {
    db.prepare('DELETE FROM channel_permission_overwrites WHERE channel_id = ?').run(channelId);
    const insert = db.prepare(`
      INSERT INTO channel_permission_overwrites (id, channel_id, target_type, target_id, allow, deny)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    for (const overwrite of overwrites) {
      const id = randomUUID();
      insert.run(
        id,
        channelId,
        overwrite.target_type,
        overwrite.target_id,
        Number(overwrite.allow || 0),
        Number(overwrite.deny || 0)
      );
      permissionModel.writeOverwriteKeys(db, 'channel', id, overwrite.allowKeys, overwrite.denyKeys);
    }
  });
  syncTransaction(channel.id, categoryOverwrites);

  const synced = listChannelOverwrites(channel.id);
  emitPermissionsChanged();
  res.json({ synced: true, direction: 'from-category', count: synced.length, overwrites: synced });
});

// POST /api/channels/:id/permissions/sync-to-category
router.post('/:id/permissions/sync-to-category', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }

  const channel = db.prepare('SELECT id, category_id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  if (!channel.category_id) {
    return res.status(400).json({ error: 'Channel is not inside a category' });
  }

  const category = db.prepare('SELECT id FROM categories WHERE id = ?').get(channel.category_id);
  if (!category) return res.status(404).json({ error: 'Category not found' });

  const channelOverwrites = db.prepare(`
    SELECT id, target_type, target_id, allow, deny
    FROM channel_permission_overwrites
    WHERE channel_id = ?
  `).all(channel.id).map((row) => withOverwriteKeys('channel', row));

  const syncTransaction = db.transaction((categoryId, overwrites) => {
    db.prepare('DELETE FROM category_permission_overwrites WHERE category_id = ?').run(categoryId);
    const insert = db.prepare(`
      INSERT INTO category_permission_overwrites (id, category_id, target_type, target_id, allow, deny)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    for (const overwrite of overwrites) {
      const id = randomUUID();
      insert.run(
        id,
        categoryId,
        overwrite.target_type,
        overwrite.target_id,
        Number(overwrite.allow || 0),
        Number(overwrite.deny || 0)
      );
      permissionModel.writeOverwriteKeys(db, 'category', id, overwrite.allowKeys, overwrite.denyKeys);
    }
  });
  syncTransaction(channel.category_id, channelOverwrites);

  const synced = db.prepare(`
    SELECT * FROM category_permission_overwrites
    WHERE category_id = ?
    ORDER BY created_at
  `).all(channel.category_id);
  emitPermissionsChanged();
  res.json({ synced: true, direction: 'to-category', count: synced.length, overwrites: synced });
});

// GET /api/channels/:id/permissions - List all permission overwrites
router.get('/:id/permissions', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }

  const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });

  const overwrites = db.prepare('SELECT * FROM channel_permission_overwrites WHERE channel_id = ? ORDER BY created_at').all(req.params.id);
  res.json(overwrites);
});

// PUT /api/channels/:id/permissions - Replace all permission overwrites atomically
router.put('/:id/permissions', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }

  const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });

  const overwrites = Array.isArray(req.body?.overwrites) ? req.body.overwrites : null;
  if (!overwrites) {
    return res.status(400).json({ error: 'overwrites array required' });
  }

  const seenTargets = new Set();
  const parsed = [];
  for (const overwrite of overwrites) {
    const targetType = overwrite?.targetType ?? overwrite?.target_type;
    const targetId = overwrite?.targetId ?? overwrite?.target_id;
    const validationError = validateOverwriteTarget(targetType, targetId);
    if (validationError) return res.status(400).json({ error: validationError });
    const dedupeKey = `${targetType}:${targetId}`;
    if (seenTargets.has(dedupeKey)) {
      return res.status(400).json({ error: `Duplicate overwrite target: ${dedupeKey}` });
    }
    seenTargets.add(dedupeKey);
    try { parsed.push({ ...overwrite, ...permissionModel.parseOverwriteInput(overwrite) }); }
    catch (error) { return res.status(400).json({ error: error.message }); }
  }
  if (overwrites.some((item) => item.allowKeys === undefined && item.denyKeys === undefined) &&
      permissionModel.hasNamedOnlyRules(db, 'channel', channel.id)) {
    return res.status(409).json({ error: 'Update this channel with a client that supports named permissions' });
  }

  const replaceTransaction = db.transaction((channelId, nextOverwrites) => {
    db.prepare('DELETE FROM channel_permission_overwrites WHERE channel_id = ?').run(channelId);
    const insert = db.prepare(`
      INSERT INTO channel_permission_overwrites (id, channel_id, target_type, target_id, allow, deny)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    for (const overwrite of nextOverwrites) {
      const { allow, deny, allowKeys, denyKeys } = overwrite;
      if (allowKeys.length === 0 && denyKeys.length === 0) continue;
      const id = randomUUID();
      insert.run(
        id,
        channelId,
        overwrite.targetType ?? overwrite.target_type,
        overwrite.targetId ?? overwrite.target_id,
        allow,
        deny
      );
      permissionModel.writeOverwriteKeys(db, 'channel', id, allowKeys, denyKeys);
    }
  });

  const previous = listChannelOverwrites(channel.id);
  replaceTransaction(channel.id, parsed);
  const persisted = listChannelOverwrites(channel.id);
  logAuditAction(AUDIT_ACTIONS.CHANNEL_OVERWRITE_UPDATE, req.user.id, {
    targetType: 'channel',
    targetId: channel.id,
    channelId: channel.id,
    details: {
      before: previous.map((o) => ({ target_type: o.target_type, target_id: o.target_id, allow: o.allow, deny: o.deny })),
      after: persisted.map((o) => ({ target_type: o.target_type, target_id: o.target_id, allow: o.allow, deny: o.deny })),
    },
  });
  emitPermissionsChanged();
  res.json({ success: true, overwrites: persisted });
});

// POST /api/channels/:id/permissions - Create permission overwrite
router.post('/:id/permissions', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }

  const { targetType, targetId, allow, deny } = req.body ?? {};
  if (req.body?.allowKeys !== undefined || req.body?.denyKeys !== undefined) {
    return res.status(400).json({ error: 'Use PUT /permissions for named permission rules' });
  }
  if (!targetType || !targetId) {
    return res.status(400).json({ error: 'targetType and targetId required' });
  }
  if (!['role', 'user'].includes(targetType)) {
    return res.status(400).json({ error: 'targetType must be role or user' });
  }

  const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });

  // Verify target exists
  if (targetType === 'role') {
    const role = db.prepare('SELECT id FROM roles WHERE id = ?').get(targetId);
    if (!role) return res.status(404).json({ error: 'Role not found' });
  } else {
    const user = db.prepare('SELECT id FROM users WHERE id = ?').get(targetId);
    if (!user) return res.status(404).json({ error: 'User not found' });
  }

  if (permissionModel.hasNamedOnlyRules(db, 'channel', req.params.id)) {
    return res.status(409).json({ error: 'Use a client that supports named permissions' });
  }
  let parsed;
  try { parsed = permissionModel.parseOverwriteInput({ allow, deny }); }
  catch (error) { return res.status(400).json({ error: error.message }); }
  const id = randomUUID();
  const allowBits = parsed.allow;
  const denyBits = parsed.deny;
  const existing = db.prepare(`
    SELECT * FROM channel_permission_overwrites
    WHERE channel_id = ? AND target_type = ? AND target_id = ?
    LIMIT 1
  `).get(req.params.id, targetType, targetId);
  if (existing) {
    db.prepare('UPDATE channel_permission_overwrites SET allow = ?, deny = ? WHERE id = ?')
      .run(allowBits, denyBits, existing.id);
    const updated = db.prepare('SELECT * FROM channel_permission_overwrites WHERE id = ?').get(existing.id);
    logAuditAction(AUDIT_ACTIONS.CHANNEL_OVERWRITE_UPDATE, req.user.id, {
      targetType,
      targetId,
      channelId: req.params.id,
      details: {
        before: { allow: existing.allow, deny: existing.deny },
        after: { allow: allowBits, deny: denyBits },
      },
    });
    emitPermissionsChanged();
    return res.json(updated);
  }

  db.prepare(`
    INSERT INTO channel_permission_overwrites (id, channel_id, target_type, target_id, allow, deny)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(id, req.params.id, targetType, targetId, allowBits, denyBits);

  const overwrite = db.prepare('SELECT * FROM channel_permission_overwrites WHERE id = ?').get(id);
  logAuditAction(AUDIT_ACTIONS.CHANNEL_OVERWRITE_CREATE, req.user.id, {
    targetType,
    targetId,
    channelId: req.params.id,
    details: { allow: allowBits, deny: denyBits },
  });
  emitPermissionsChanged();
  res.status(201).json(overwrite);
});

// PATCH /api/channels/:id/permissions/:overwriteId - Update permission overwrite
router.patch('/:id/permissions/:overwriteId', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }

  const { allow, deny } = req.body ?? {};
  if (req.body?.allowKeys !== undefined || req.body?.denyKeys !== undefined) {
    return res.status(400).json({ error: 'Use PUT /permissions for named permission rules' });
  }
  const overwrite = db.prepare('SELECT * FROM channel_permission_overwrites WHERE id = ? AND channel_id = ?').get(req.params.overwriteId, req.params.id);
  if (!overwrite) return res.status(404).json({ error: 'Overwrite not found' });
  if (permissionModel.hasNamedOnlyRules(db, 'channel', req.params.id)) {
    return res.status(409).json({ error: 'Use a client that supports named permissions' });
  }
  let parsed;
  try { parsed = permissionModel.parseOverwriteInput({ allow: allow ?? overwrite.allow, deny: deny ?? overwrite.deny }); }
  catch (error) { return res.status(400).json({ error: error.message }); }

  db.prepare('UPDATE channel_permission_overwrites SET allow = ?, deny = ? WHERE id = ?')
    .run(parsed.allow, parsed.deny, req.params.overwriteId);

  const updated = db.prepare('SELECT * FROM channel_permission_overwrites WHERE id = ?').get(req.params.overwriteId);
  logAuditAction(AUDIT_ACTIONS.CHANNEL_OVERWRITE_UPDATE, req.user.id, {
    targetType: overwrite.target_type,
    targetId: overwrite.target_id,
    channelId: req.params.id,
    details: {
      before: { allow: overwrite.allow, deny: overwrite.deny },
      after: { allow: updated.allow, deny: updated.deny },
    },
  });
  emitPermissionsChanged();
  res.json(updated);
});

// DELETE /api/channels/:id/permissions/:overwriteId - Remove permission overwrite
router.delete('/:id/permissions/:overwriteId', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }

  const overwrite = db.prepare('SELECT * FROM channel_permission_overwrites WHERE id = ? AND channel_id = ?').get(req.params.overwriteId, req.params.id);
  if (overwrite) {
    const keys = permissionModel.overwriteKeys(db, 'channel', overwrite);
    if ([...keys.allow, ...keys.deny].some((key) => permissionModel.LEGACY_POSITIONS[key] === undefined)) {
      return res.status(409).json({ error: 'Use PUT /permissions to update named permission rules' });
    }
  }
  db.prepare('DELETE FROM channel_permission_overwrites WHERE id = ? AND channel_id = ?').run(req.params.overwriteId, req.params.id);
  if (overwrite) {
    logAuditAction(AUDIT_ACTIONS.CHANNEL_OVERWRITE_DELETE, req.user.id, {
      targetType: overwrite.target_type,
      targetId: overwrite.target_id,
      channelId: req.params.id,
      details: { allow: overwrite.allow, deny: overwrite.deny },
    });
  }
  emitPermissionsChanged();
  res.json({ success: true });
});

// GET /api/channels/:id/webhooks
router.get('/:id/webhooks', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_WEBHOOKS)) {
    return res.status(403).json({ error: 'Missing permission: manage_webhooks' });
  }
  const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  res.json(listWebhooks(WEBHOOK_SCOPE_CHANNEL, req.params.id, req));
});

// POST /api/channels/:id/webhooks
router.post('/:id/webhooks', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_WEBHOOKS)) {
    return res.status(403).json({ error: 'Missing permission: manage_webhooks' });
  }
  const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  try {
    const created = createWebhook({
      req,
      scopeType: WEBHOOK_SCOPE_CHANNEL,
      scopeId: req.params.id,
      authMode: req.body?.authMode,
      name: req.body?.name,
      inboundEnabled: !!req.body?.inboundEnabled,
      outboundEnabled: !!req.body?.outboundEnabled,
      actionFlags: req.body?.actionFlags,
      ipLockEnabled: req.body?.ipLockEnabled,
      callbackUrl: req.body?.callbackUrl,
      createdBy: req.user.id,
    });
    logAuditAction(AUDIT_ACTIONS.WEBHOOK_CREATE, req.user.id, {
      targetType: 'webhook',
      targetId: created.id,
      channelId: req.params.id,
      details: { name: created.name },
    });
    res.status(201).json(created);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message || 'Failed to create webhook' });
  }
});

// PATCH /api/channels/:id/webhooks/:webhookId
router.patch('/:id/webhooks/:webhookId', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_WEBHOOKS)) {
    return res.status(403).json({ error: 'Missing permission: manage_webhooks' });
  }
  const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  try {
    const updated = updateWebhook({
      req,
      scopeType: WEBHOOK_SCOPE_CHANNEL,
      scopeId: req.params.id,
      webhookId: req.params.webhookId,
      body: req.body ?? {},
    });
    logAuditAction(AUDIT_ACTIONS.WEBHOOK_UPDATE, req.user.id, {
      targetType: 'webhook',
      targetId: req.params.webhookId,
      channelId: req.params.id,
      details: { name: updated?.name },
    });
    res.json(updated);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message || 'Failed to update webhook' });
  }
});

// POST /api/channels/:id/webhooks/:webhookId/regenerate-secret
router.post('/:id/webhooks/:webhookId/regenerate-secret', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_WEBHOOKS)) {
    return res.status(403).json({ error: 'Missing permission: manage_webhooks' });
  }
  const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  try {
    const result = regenerateWebhookSecret({
      req,
      scopeType: WEBHOOK_SCOPE_CHANNEL,
      scopeId: req.params.id,
      webhookId: req.params.webhookId,
    });
    logAuditAction(AUDIT_ACTIONS.WEBHOOK_UPDATE, req.user.id, {
      targetType: 'webhook',
      targetId: req.params.webhookId,
      channelId: req.params.id,
      details: { secret_regenerated: true },
    });
    res.json(result);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message || 'Failed to regenerate webhook secret' });
  }
});

// DELETE /api/channels/:id/webhooks/:webhookId
router.delete('/:id/webhooks/:webhookId', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_WEBHOOKS)) {
    return res.status(403).json({ error: 'Missing permission: manage_webhooks' });
  }
  const channel = db.prepare('SELECT id FROM channels WHERE id = ?').get(req.params.id);
  if (!channel) return res.status(404).json({ error: 'Channel not found' });
  const deleted = deleteWebhook(WEBHOOK_SCOPE_CHANNEL, req.params.id, req.params.webhookId);
  if (!deleted) return res.status(404).json({ error: 'Webhook not found' });
  logAuditAction(AUDIT_ACTIONS.WEBHOOK_DELETE, req.user.id, {
    targetType: 'webhook',
    targetId: req.params.webhookId,
    channelId: req.params.id,
  });
  res.json({ success: true });
});

module.exports = router;
