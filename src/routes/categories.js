const router = require('express').Router();
const { randomUUID } = require('crypto');
const db = require('../db');
const permissionModel = require('../permissionModel');
const { PERMISSIONS, hasPermission } = require('../permissions');
const { broadcastChannelUpdate, emitPermissionsChanged, emitServerEvent } = require('../socket/handler');
const {
  WEBHOOK_SCOPE_CATEGORY,
  listWebhooks,
  createWebhook,
  updateWebhook,
  regenerateWebhookSecret,
  deleteWebhook,
} = require('../webhooks');
const { AUDIT_ACTIONS, logAuditAction, diffFields } = require('../lib/auditLog');
const { normalizeCategoryColor } = require('../lib/categoryColor');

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

function listCategoryOverwrites(categoryId) {
  return db.prepare(`
    SELECT * FROM category_permission_overwrites
    WHERE category_id = ?
    ORDER BY created_at, target_type, target_id
  `).all(categoryId).map((row) => {
    const keys = permissionModel.overwriteKeys(db, 'category', row);
    return { ...row, allowKeys: keys.allow, denyKeys: keys.deny };
  });
}

// GET /api/categories
router.get('/', (_req, res) => {
  const categories = db.prepare('SELECT * FROM categories ORDER BY position ASC').all();
  res.json(categories);
});

// POST /api/categories
router.post('/', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }
  const { name } = req.body ?? {};
  if (typeof name !== 'string' || name.trim().length < 2) {
    return res.status(400).json({ error: 'Category name required' });
  }
  const color = normalizeCategoryColor(req.body?.color);
  if (!color.ok) return res.status(400).json({ error: 'Invalid category color' });
  const maxPos = db.prepare('SELECT MAX(position) as m FROM categories').get().m || 0;
  const id = randomUUID();
  db.prepare('INSERT INTO categories (id, name, position, color) VALUES (?, ?, ?, ?)')
    .run(id, name.trim(), maxPos + 1, color.value);
  const category = db.prepare('SELECT * FROM categories WHERE id = ?').get(id);
  logAuditAction(AUDIT_ACTIONS.CATEGORY_CREATE, req.user.id, {
    targetType: 'category',
    targetId: id,
    details: { name: category.name },
  });
  broadcastChannelUpdate();
  emitServerEvent('category:created', { categoryId: category.id, actorId: req.user.id });
  res.status(201).json(category);
});

// PATCH /api/categories/:id
router.patch('/:id', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }
  const { name, position } = req.body ?? {};
  const category = db.prepare('SELECT * FROM categories WHERE id = ?').get(req.params.id);
  if (!category) return res.status(404).json({ error: 'Category not found' });
  // `color` present (even null) changes it; absent leaves it alone.
  const hasColor = Object.prototype.hasOwnProperty.call(req.body ?? {}, 'color');
  const color = hasColor ? normalizeCategoryColor(req.body.color) : null;
  if (color && !color.ok) return res.status(400).json({ error: 'Invalid category color' });
  if (color) {
    db.prepare('UPDATE categories SET color = ? WHERE id = ?').run(color.value, req.params.id);
  }
  if (typeof name === 'string' && name.trim().length >= 2) {
    db.prepare('UPDATE categories SET name = ? WHERE id = ?').run(name.trim(), req.params.id);
  }
  if (typeof position === 'number') {
    db.prepare('UPDATE categories SET position = ? WHERE id = ?').run(position, req.params.id);
  }
  const updated = db.prepare('SELECT * FROM categories WHERE id = ?').get(req.params.id);
  const changes = diffFields(category, updated, ['name', 'position', 'color']);
  if (changes) {
    logAuditAction(AUDIT_ACTIONS.CATEGORY_UPDATE, req.user.id, {
      targetType: 'category',
      targetId: category.id,
      details: { name: updated.name, changes },
    });
  }
  broadcastChannelUpdate();
  res.json(updated);
});

// DELETE /api/categories/:id
router.delete('/:id', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }
  const category = db.prepare('SELECT * FROM categories WHERE id = ?').get(req.params.id);
  db.prepare('UPDATE channels SET category_id = NULL WHERE category_id = ?').run(req.params.id);
  db.prepare('DELETE FROM categories WHERE id = ?').run(req.params.id);
  if (category) {
    logAuditAction(AUDIT_ACTIONS.CATEGORY_DELETE, req.user.id, {
      targetType: 'category',
      targetId: category.id,
      details: { name: category.name },
    });
    emitServerEvent('category:deleted', { categoryId: category.id, actorId: req.user.id });
  }
  emitPermissionsChanged();
  res.json({ success: true });
});

// GET /api/categories/:id/webhooks
router.get('/:id/webhooks', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_WEBHOOKS)) {
    return res.status(403).json({ error: 'Missing permission: manage_webhooks' });
  }
  const category = db.prepare('SELECT id FROM categories WHERE id = ?').get(req.params.id);
  if (!category) return res.status(404).json({ error: 'Category not found' });
  res.json(listWebhooks(WEBHOOK_SCOPE_CATEGORY, req.params.id, req));
});

// POST /api/categories/:id/webhooks
router.post('/:id/webhooks', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_WEBHOOKS)) {
    return res.status(403).json({ error: 'Missing permission: manage_webhooks' });
  }
  const category = db.prepare('SELECT id FROM categories WHERE id = ?').get(req.params.id);
  if (!category) return res.status(404).json({ error: 'Category not found' });
  try {
    const created = createWebhook({
      req,
      scopeType: WEBHOOK_SCOPE_CATEGORY,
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
      details: { name: created.name, category_id: req.params.id },
    });
    res.status(201).json(created);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message || 'Failed to create webhook' });
  }
});

// PATCH /api/categories/:id/webhooks/:webhookId
router.patch('/:id/webhooks/:webhookId', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_WEBHOOKS)) {
    return res.status(403).json({ error: 'Missing permission: manage_webhooks' });
  }
  const category = db.prepare('SELECT id FROM categories WHERE id = ?').get(req.params.id);
  if (!category) return res.status(404).json({ error: 'Category not found' });
  try {
    const updated = updateWebhook({
      req,
      scopeType: WEBHOOK_SCOPE_CATEGORY,
      scopeId: req.params.id,
      webhookId: req.params.webhookId,
      body: req.body ?? {},
    });
    logAuditAction(AUDIT_ACTIONS.WEBHOOK_UPDATE, req.user.id, {
      targetType: 'webhook',
      targetId: req.params.webhookId,
      details: { name: updated?.name, category_id: req.params.id },
    });
    res.json(updated);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message || 'Failed to update webhook' });
  }
});

// POST /api/categories/:id/webhooks/:webhookId/regenerate-secret
router.post('/:id/webhooks/:webhookId/regenerate-secret', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_WEBHOOKS)) {
    return res.status(403).json({ error: 'Missing permission: manage_webhooks' });
  }
  const category = db.prepare('SELECT id FROM categories WHERE id = ?').get(req.params.id);
  if (!category) return res.status(404).json({ error: 'Category not found' });
  try {
    const result = regenerateWebhookSecret({
      req,
      scopeType: WEBHOOK_SCOPE_CATEGORY,
      scopeId: req.params.id,
      webhookId: req.params.webhookId,
    });
    logAuditAction(AUDIT_ACTIONS.WEBHOOK_UPDATE, req.user.id, {
      targetType: 'webhook',
      targetId: req.params.webhookId,
      details: { secret_regenerated: true, category_id: req.params.id },
    });
    res.json(result);
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message || 'Failed to regenerate webhook secret' });
  }
});

// DELETE /api/categories/:id/webhooks/:webhookId
router.delete('/:id/webhooks/:webhookId', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_WEBHOOKS)) {
    return res.status(403).json({ error: 'Missing permission: manage_webhooks' });
  }
  const category = db.prepare('SELECT id FROM categories WHERE id = ?').get(req.params.id);
  if (!category) return res.status(404).json({ error: 'Category not found' });
  const deleted = deleteWebhook(WEBHOOK_SCOPE_CATEGORY, req.params.id, req.params.webhookId);
  if (!deleted) return res.status(404).json({ error: 'Webhook not found' });
  logAuditAction(AUDIT_ACTIONS.WEBHOOK_DELETE, req.user.id, {
    targetType: 'webhook',
    targetId: req.params.webhookId,
    details: { category_id: req.params.id },
  });
  res.json({ success: true });
});

// GET /api/categories/:id/permissions - List category permission overwrites
router.get('/:id/permissions', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }
  const category = db.prepare('SELECT id FROM categories WHERE id = ?').get(req.params.id);
  if (!category) return res.status(404).json({ error: 'Category not found' });

  res.json(listCategoryOverwrites(req.params.id));
});

// POST /api/categories/:id/permissions - Create category permission overwrite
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

  const category = db.prepare('SELECT id FROM categories WHERE id = ?').get(req.params.id);
  if (!category) return res.status(404).json({ error: 'Category not found' });

  if (targetType === 'role') {
    const role = db.prepare('SELECT id FROM roles WHERE id = ?').get(targetId);
    if (!role) return res.status(404).json({ error: 'Role not found' });
  } else {
    const user = db.prepare('SELECT id FROM users WHERE id = ?').get(targetId);
    if (!user) return res.status(404).json({ error: 'User not found' });
  }

  if (permissionModel.hasNamedOnlyRules(db, 'category', req.params.id)) {
    return res.status(409).json({ error: 'Use a client that supports named permissions' });
  }
  let parsed;
  try { parsed = permissionModel.parseOverwriteInput({ allow, deny }); }
  catch (error) { return res.status(400).json({ error: error.message }); }
  const allowBits = parsed.allow;
  const denyBits = parsed.deny;
  const existing = db.prepare(`
    SELECT * FROM category_permission_overwrites
    WHERE category_id = ? AND target_type = ? AND target_id = ?
    LIMIT 1
  `).get(req.params.id, targetType, targetId);

  if (existing) {
    db.prepare('UPDATE category_permission_overwrites SET allow = ?, deny = ? WHERE id = ?')
      .run(allowBits, denyBits, existing.id);
    const updated = db.prepare('SELECT * FROM category_permission_overwrites WHERE id = ?').get(existing.id);
    logAuditAction(AUDIT_ACTIONS.CATEGORY_OVERWRITE_UPDATE, req.user.id, {
      targetType,
      targetId,
      details: {
        category_id: req.params.id,
        before: { allow: existing.allow, deny: existing.deny },
        after: { allow: allowBits, deny: denyBits },
      },
    });
    emitPermissionsChanged();
    return res.json(updated);
  }

  const id = randomUUID();
  db.prepare(`
    INSERT INTO category_permission_overwrites (id, category_id, target_type, target_id, allow, deny)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(id, req.params.id, targetType, targetId, allowBits, denyBits);
  const overwrite = db.prepare('SELECT * FROM category_permission_overwrites WHERE id = ?').get(id);
  logAuditAction(AUDIT_ACTIONS.CATEGORY_OVERWRITE_CREATE, req.user.id, {
    targetType,
    targetId,
    details: { category_id: req.params.id, allow: allowBits, deny: denyBits },
  });
  emitPermissionsChanged();
  res.status(201).json(overwrite);
});

// PUT /api/categories/:id/permissions - Replace category permission overwrites
router.put('/:id/permissions', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }

  const categoryId = req.params.id;
  const category = db.prepare('SELECT id FROM categories WHERE id = ?').get(categoryId);
  if (!category) return res.status(404).json({ error: 'Category not found' });

  const overwrites = Array.isArray(req.body?.overwrites) ? req.body.overwrites : null;
  if (!overwrites) {
    return res.status(400).json({ error: 'overwrites array required' });
  }

  const parsed = [];
  for (const overwrite of overwrites) {
    const targetType = overwrite.targetType ?? overwrite.target_type;
    const targetId = overwrite.targetId ?? overwrite.target_id;
    const error = validateOverwriteTarget(targetType, targetId);
    if (error) return res.status(400).json({ error });
    try { parsed.push({ ...overwrite, ...permissionModel.parseOverwriteInput(overwrite) }); }
    catch (error) { return res.status(400).json({ error: error.message }); }
  }
  if (overwrites.some((item) => item.allowKeys === undefined && item.denyKeys === undefined) &&
      permissionModel.hasNamedOnlyRules(db, 'category', categoryId)) {
    return res.status(409).json({ error: 'Update this category with a client that supports named permissions' });
  }

  const insertOverwrite = db.prepare(`
    INSERT INTO category_permission_overwrites (id, category_id, target_type, target_id, allow, deny)
    VALUES (?, ?, ?, ?, ?, ?)
  `);

  const transaction = db.transaction((items) => {
    db.prepare('DELETE FROM category_permission_overwrites WHERE category_id = ?').run(categoryId);
    for (const overwrite of items) {
      const targetType = overwrite.targetType ?? overwrite.target_type;
      const targetId = overwrite.targetId ?? overwrite.target_id;
      const { allow, deny, allowKeys, denyKeys } = overwrite;
      if (allowKeys.length === 0 && denyKeys.length === 0) continue;
      const id = randomUUID();
      insertOverwrite.run(id, categoryId, targetType, targetId, allow, deny);
      permissionModel.writeOverwriteKeys(db, 'category', id, allowKeys, denyKeys);
    }
  });

  const previous = listCategoryOverwrites(categoryId);
  transaction(parsed);
  const persisted = listCategoryOverwrites(categoryId);
  logAuditAction(AUDIT_ACTIONS.CATEGORY_OVERWRITE_UPDATE, req.user.id, {
    targetType: 'category',
    targetId: categoryId,
    details: {
      before: previous.map((o) => ({ target_type: o.target_type, target_id: o.target_id, allow: o.allow, deny: o.deny })),
      after: persisted.map((o) => ({ target_type: o.target_type, target_id: o.target_id, allow: o.allow, deny: o.deny })),
    },
  });
  emitPermissionsChanged();
  res.json(persisted);
});

// PATCH /api/categories/:id/permissions/:overwriteId - Update category permission overwrite
router.patch('/:id/permissions/:overwriteId', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }

  const { allow, deny } = req.body ?? {};
  if (req.body?.allowKeys !== undefined || req.body?.denyKeys !== undefined) {
    return res.status(400).json({ error: 'Use PUT /permissions for named permission rules' });
  }
  const overwrite = db.prepare(`
    SELECT * FROM category_permission_overwrites
    WHERE id = ? AND category_id = ?
  `).get(req.params.overwriteId, req.params.id);
  if (!overwrite) return res.status(404).json({ error: 'Overwrite not found' });
  if (permissionModel.hasNamedOnlyRules(db, 'category', req.params.id)) {
    return res.status(409).json({ error: 'Use a client that supports named permissions' });
  }
  let parsed;
  try { parsed = permissionModel.parseOverwriteInput({ allow: allow ?? overwrite.allow, deny: deny ?? overwrite.deny }); }
  catch (error) { return res.status(400).json({ error: error.message }); }

  db.prepare('UPDATE category_permission_overwrites SET allow = ?, deny = ? WHERE id = ?')
    .run(parsed.allow, parsed.deny, req.params.overwriteId);

  const updated = db.prepare('SELECT * FROM category_permission_overwrites WHERE id = ?').get(req.params.overwriteId);
  logAuditAction(AUDIT_ACTIONS.CATEGORY_OVERWRITE_UPDATE, req.user.id, {
    targetType: overwrite.target_type,
    targetId: overwrite.target_id,
    details: {
      category_id: req.params.id,
      before: { allow: overwrite.allow, deny: overwrite.deny },
      after: { allow: updated.allow, deny: updated.deny },
    },
  });
  emitPermissionsChanged();
  res.json(updated);
});

// DELETE /api/categories/:id/permissions/:overwriteId - Remove category permission overwrite
router.delete('/:id/permissions/:overwriteId', (req, res) => {
  if (!hasPermission(req.user, PERMISSIONS.MANAGE_CHANNELS)) {
    return res.status(403).json({ error: 'Missing permission: manage_channels' });
  }
  const overwrite = db.prepare(`
    SELECT * FROM category_permission_overwrites
    WHERE id = ? AND category_id = ?
  `).get(req.params.overwriteId, req.params.id);
  if (overwrite) {
    const keys = permissionModel.overwriteKeys(db, 'category', overwrite);
    if ([...keys.allow, ...keys.deny].some((key) => permissionModel.LEGACY_POSITIONS[key] === undefined)) {
      return res.status(409).json({ error: 'Use PUT /permissions to update named permission rules' });
    }
  }
  db.prepare(`
    DELETE FROM category_permission_overwrites
    WHERE id = ? AND category_id = ?
  `).run(req.params.overwriteId, req.params.id);
  if (overwrite) {
    logAuditAction(AUDIT_ACTIONS.CATEGORY_OVERWRITE_DELETE, req.user.id, {
      targetType: overwrite.target_type,
      targetId: overwrite.target_id,
      details: { category_id: req.params.id, allow: overwrite.allow, deny: overwrite.deny },
    });
  }
  emitPermissionsChanged();
  res.json({ success: true });
});

module.exports = router;
