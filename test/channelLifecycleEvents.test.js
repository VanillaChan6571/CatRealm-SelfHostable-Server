const test = require('node:test');
const assert = require('node:assert/strict');
const { PERMISSIONS } = require('../src/permissions');
const { loadModule, makeDatabase, getUser, makeSocketHarness } = require('./helpers');

function setup(t) {
  const db = makeDatabase();
  t.after(() => db.close());
  db.exec(`
    ALTER TABLE channels ADD COLUMN description TEXT;
    ALTER TABLE channels ADD COLUMN color TEXT;
    ALTER TABLE categories ADD COLUMN name TEXT;
    ALTER TABLE categories ADD COLUMN color TEXT;
    CREATE TABLE tracker_issue_attachments (url TEXT, item_id TEXT);
    CREATE TABLE channel_items (id TEXT, channel_id TEXT);
    UPDATE users SET is_owner = 1, role = 'owner' WHERE id = 'alice';
  `);
  const harness = makeSocketHarness(db, {
    extraUsers: ['bob'],
    overrides: {
      '../messageCrypto': { encryptMessageContent: (value) => value, decryptMessageContent: (value) => value },
      '../lib/voiceRegionState': {},
    },
  });
  const audit = { AUDIT_ACTIONS: { CHANNEL_CREATE: 'channel:create', CHANNEL_DELETE: 'channel:delete', CATEGORY_CREATE: 'category:create', CATEGORY_DELETE: 'category:delete' }, logAuditAction() {} };
  const channels = loadModule('src/routes/channels.js', {
    '../db': db,
    '../socket/handler': harness.api,
    '../webhooks': { queueChannelCreatedEvent() {}, queueChannelDeletedEvent() {} },
    '../settings': { getSetting: (_key, fallback) => fallback },
    '../messageCrypto': { encryptMessageContent: (value) => value, decryptMessageRows: (rows) => rows },
    '../lib/uploadPaths': { removeLocalUploads() {} },
    '../lib/auditLog': audit,
  });
  const categories = loadModule('src/routes/categories.js', {
    '../db': db,
    '../socket/handler': harness.api,
    '../webhooks': {},
    '../lib/auditLog': audit,
  });
  function call(router, method, path, { params = {}, body = {} } = {}) {
    const route = router.stack.find((layer) => layer.route?.path === path && layer.route.methods[method]);
    assert.ok(route, `${method} ${path} exists`);
    const response = {
      statusCode: 200,
      status(code) { this.statusCode = code; return this; },
      json(payload) { this.body = payload; return this; },
    };
    route.route.stack.at(-1).handle({ user: getUser(db, 'alice'), params, body }, response);
    return response;
  }
  function lifecycleEvents(event) {
    return harness.events.filter((item) => item.event === event);
  }
  return { db, harness, channels, categories, call, lifecycleEvents };
}

test('channel lifecycle events follow channel-list permissions, NSFW visibility, and actor identity', (t) => {
  const { db, harness, channels, categories, call, lifecycleEvents } = setup(t);

  const publicChannel = call(channels, 'post', '/', { body: { name: 'Lounge' } });
  assert.equal(publicChannel.statusCode, 201);
  assert.deepEqual(lifecycleEvents('channel:created').map(({ socket, data }) => ({ socket, ...data })), [
    { socket: undefined, channelId: publicChannel.body.id, categoryId: null, actorId: 'alice' },
    { socket: 'socket-bob', channelId: publicChannel.body.id, categoryId: null, actorId: 'alice' },
  ]);

  const duplicate = call(channels, 'post', '/:id/duplicate', { params: { id: publicChannel.body.id } });
  assert.equal(duplicate.statusCode, 201);
  assert.deepEqual(lifecycleEvents('channel:created').slice(-2).map(({ data }) => data.channelId), [duplicate.body.id, duplicate.body.id]);

  const secret = call(categories, 'post', '/', { body: { name: 'Secret' } });
  assert.equal(secret.statusCode, 201);
  db.prepare('INSERT INTO category_permission_overwrites (category_id, target_type, target_id, deny) VALUES (?, ?, ?, ?)')
    .run(secret.body.id, 'role', 'member', PERMISSIONS.VIEW_CHANNELS);
  const privateChannel = call(channels, 'post', '/', { body: { name: 'Private Lounge', categoryId: secret.body.id } });
  assert.equal(privateChannel.statusCode, 201);
  const privateCreated = lifecycleEvents('channel:created').filter(({ data }) => data.channelId === privateChannel.body.id);
  assert.deepEqual(privateCreated.map(({ socket }) => socket), [undefined]);
  assert.deepEqual(JSON.parse(JSON.stringify(privateCreated[0].data)), {
    channelId: privateChannel.body.id, categoryId: secret.body.id, actorId: 'alice',
  });

  db.prepare('UPDATE channels SET nsfw = 1 WHERE id = ?').run(publicChannel.body.id);
  const nsfw = db.prepare('SELECT * FROM channels WHERE id = ?').get(publicChannel.body.id);
  assert.deepEqual(Array.from(harness.api.visibleChannelSocketIds(nsfw)), [harness.socket.id]);
  db.prepare('INSERT INTO user_content_social_prefs (user_id, preferences) VALUES (?, ?)').run('bob', '{"allowNsfw":true}');
  assert.deepEqual(Array.from(harness.api.visibleChannelSocketIds(nsfw)), [harness.socket.id, 'socket-bob']);

  const privateDeleted = call(channels, 'delete', '/:id', { params: { id: privateChannel.body.id } });
  assert.equal(privateDeleted.statusCode, 200);
  const deletedEvents = lifecycleEvents('channel:deleted').filter(({ data }) => data.channelId === privateChannel.body.id);
  assert.deepEqual(deletedEvents.map(({ socket }) => socket), [undefined]);
  assert.deepEqual(JSON.parse(JSON.stringify(deletedEvents[0].data)), {
    channelId: privateChannel.body.id, categoryId: secret.body.id, actorId: 'alice',
  });
});

test('category lifecycle events are realm-wide and only emitted for actual create/delete', (t) => {
  const { db, harness, categories, call, lifecycleEvents } = setup(t);
  const created = call(categories, 'post', '/', { body: { name: 'Games' } });
  assert.equal(created.statusCode, 201);
  assert.deepEqual(JSON.parse(JSON.stringify(lifecycleEvents('category:created')[0].data)), {
    categoryId: created.body.id, actorId: 'alice',
  });

  db.prepare('UPDATE channels SET category_id = ? WHERE id = ?').run(created.body.id, 'public');
  const deleted = call(categories, 'delete', '/:id', { params: { id: created.body.id } });
  assert.equal(deleted.statusCode, 200);
  assert.deepEqual(JSON.parse(JSON.stringify(lifecycleEvents('category:deleted')[0].data)), {
    categoryId: created.body.id, actorId: 'alice',
  });
  assert.equal(db.prepare('SELECT id FROM categories WHERE id = ?').get(created.body.id), undefined);
  const categorySnapshots = lifecycleEvents('category:list').slice(-2);
  assert.equal(categorySnapshots.length, 2);
  assert.ok(categorySnapshots.every(({ data }) => data.every(({ id }) => id !== created.body.id)));
  const channelSnapshots = lifecycleEvents('channel:list').slice(-2);
  assert.equal(channelSnapshots.length, 2);
  assert.ok(channelSnapshots.every(({ data }) => data.find(({ id }) => id === 'public')?.category_id === null));

  call(categories, 'delete', '/:id', { params: { id: created.body.id } });
  assert.equal(lifecycleEvents('category:deleted').length, 1);
});
