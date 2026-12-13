const test = require('node:test');
const assert = require('node:assert/strict');
const { loadModule, makeDatabase } = require('./helpers');

test('forum HTTP posts enforce timeout, attachment permission and metadata bounds', (t) => {
  const db = makeDatabase();
  t.after(() => db.close());
  db.prepare("UPDATE channels SET type = 'forum' WHERE id = 'public'").run();
  const routes = {};
  const router = new Proxy({}, {
    get: (_target, method) => (path, ...handlers) => { routes[`${String(method)} ${path}`] = handlers.at(-1); },
  });
  let mayAttach = false;
  loadModule('src/routes/messages.js', {
    express: { Router: () => router },
    '../db': db,
    '../permissions': { PERMISSIONS: { VIEW_CHANNELS: 'view', SEND_MESSAGES: 'send', ATTACH_FILES: 'attach' },
      hasChannelPermission: (_user, _channelId, permission) => permission !== 'attach' || mayAttach },
    '../messageCrypto': { encryptMessageContent: (value) => value,
      decryptMessageRows: (rows) => rows, isSecureModeEnabled: () => false },
    '../middleware/rateLimits': { searchLimiter: (_req, _res, next) => next() },
    '../reactions': {},
    '../socket/handler': { emitToChannel() {} },
    '../channelPolicy': { tagMediaMessage: () => [] },
    '../safety': { attachSafetyArtifacts: (rows) => rows },
  });
  const send = (attachments) => {
    const response = { statusCode: 200, body: null,
      status(code) { this.statusCode = code; return this; },
      json(body) { this.body = body; return this; } };
    routes['post /forum']({ user: { id: 'alice' }, body: {
      channelId: 'public', content: 'Forum body', attachments,
    } }, response);
    return response;
  };
  const attachment = { url: '/ugc/images/cat.png', mime: 'image/png', size: 42 };
  db.prepare('INSERT INTO timeouts (user_id, expires_at) VALUES (?, ?)')
    .run('alice', Math.floor(Date.now() / 1000) + 60);
  assert.equal(send([]).statusCode, 403);
  db.prepare('DELETE FROM timeouts WHERE user_id = ?').run('alice');
  assert.equal(send(Array(11).fill(attachment)).statusCode, 400);
  assert.equal(send([attachment]).statusCode, 403);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM messages WHERE user_id = 'alice'").get().n, 0);
  mayAttach = true;
  assert.equal(send([attachment]).statusCode, 201);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM messages WHERE user_id = 'alice'").get().n, 1);
});
