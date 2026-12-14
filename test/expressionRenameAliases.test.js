const test = require('node:test');
const assert = require('node:assert/strict');
const { createRequire } = require('node:module');
const path = require('node:path');
const Database = require('better-sqlite3');
const express = require('express');
const { loadModule } = require('./helpers');

async function makeHarness(t) {
  const db = new Database(':memory:');
  db.pragma('foreign_keys = ON');
  db.exec(`
    CREATE TABLE expressions (id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL,
      file_url TEXT NOT NULL, variants_json TEXT, mime_type TEXT NOT NULL,
      file_size INTEGER NOT NULL, created_by TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (unixepoch()));
    CREATE UNIQUE INDEX idx_expressions_name_type ON expressions(name COLLATE NOCASE, type);
    CREATE TABLE expression_name_aliases (
      expression_id TEXT NOT NULL REFERENCES expressions(id) ON DELETE CASCADE,
      family TEXT NOT NULL CHECK(family IN ('emote', 'sticker')),
      name TEXT NOT NULL COLLATE NOCASE,
      created_at INTEGER NOT NULL DEFAULT (unixepoch()),
      PRIMARY KEY (family, name));
  `);
  const add = db.prepare(`INSERT INTO expressions
    (id, name, type, file_url, mime_type, file_size, created_by) VALUES (?, ?, ?, ?, 'image/png', 100, 'admin')`);
  add.run('emote-1', 'original', 'emotes', '/ugc/expressions/emotes/emote-1.png');
  add.run('emote-2', 'animated', 'anim-emotes', '/ugc/expressions/anim-emotes/emote-2.gif');
  const events = [];
  const audits = [];
  const removedFiles = [];
  const filename = path.resolve(__dirname, '../src/routes/expressions.js');
  const nativeRequire = createRequire(filename);
  const socketPath = path.resolve(__dirname, '../src/socket/handler.js');
  const fakeMulter = () => ({ single: () => (req, _res, next) => {
    req.file = { filename: 'uploaded.png', mimetype: 'image/png', size: 100,
      path: '/tmp/expression-rename-test.png' };
    req.expressionMeta = { id: 'uploaded', name: req.body.name, ext: '.png' };
    next();
  } });
  fakeMulter.diskStorage = () => ({});
  const fakeFs = {
    existsSync: () => true,
    mkdirSync() {},
    unlink: (file, done) => { removedFiles.push(file); done?.(); },
  };
  function routeRequire(id) {
    if (id === '../db') return db;
    if (id === 'fs') return fakeFs;
    if (id === 'multer') return fakeMulter;
    if (id === '../lib/sharp') return null;
    if (id === '../settings') return { getSetting: (_key, fallback) => fallback };
    if (id === '../lib/auditLog') return {
      AUDIT_ACTIONS: { EXPRESSION_CREATE: 'create', EXPRESSION_UPDATE: 'update', EXPRESSION_DELETE: 'delete' },
      logAuditAction: (...args) => audits.push(args),
    };
    if (id === '../middleware/auth') return { authenticateToken: (req, _res, next) => {
      req.user = req.get('x-user') === 'admin'
        ? { id: 'admin', permission_keys: ['MANAGE_CUSTOM_EMOTES'] }
        : { id: 'member', permission_keys: [] };
      next();
    } };
    return nativeRequire(id);
  }
  routeRequire.cache = { [socketPath]: { exports: {
    emitServerEvent: (event, payload) => events.push({ event, payload }),
  } } };
  const router = loadModule('src/routes/expressions.js', {}, { require: routeRequire });
  const app = express();
  app.use(express.json());
  app.use('/api/expressions', router);
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  t.after(() => { server.close(); db.close(); });
  const base = `http://127.0.0.1:${server.address().port}`;
  async function request(method, suffix, body, user = 'admin') {
    const response = await fetch(`${base}/api/expressions${suffix}`, {
      method,
      headers: { 'content-type': 'application/json', 'x-user': user },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  }
  return { db, request, events, audits, removedFiles };
}

test('authorized emote rename keeps historical names available in list, manifest and detail', async (t) => {
  const { db, request, events, audits } = await makeHarness(t);
  assert.equal((await request('PATCH', '/emote-1', { name: 'changed' }, 'member')).status, 403);
  assert.equal(db.prepare('SELECT name FROM expressions WHERE id = ?').get('emote-1').name, 'original');

  const renamed = await request('PATCH', '/emote-1', { name: 'changed' });
  assert.equal(renamed.status, 200);
  assert.equal(renamed.body.id, 'emote-1');
  assert.equal(renamed.body.name, 'changed');
  assert.deepEqual(renamed.body.aliases, ['original']);
  assert.equal(renamed.body.file_url, '/ugc/expressions/emotes/emote-1.png');
  assert.deepEqual((await request('GET', '/')).body.find((item) => item.id === 'emote-1').aliases, ['original']);
  assert.deepEqual((await request('GET', '/manifest')).body.emotes[0].aliases, ['original']);
  assert.deepEqual((await request('GET', '/emote-1')).body.aliases, ['original']);
  assert.equal(events.at(-1).event, 'expressions:changed');
  assert.deepEqual(audits.at(-1).slice(0, 2), ['update', 'admin']);
});

test('old emote names stay reserved across animated emotes and are released on delete', async (t) => {
  const { db, request, removedFiles } = await makeHarness(t);
  assert.equal((await request('PATCH', '/emote-1', { name: 'changed' })).status, 200);
  assert.equal((await request('PATCH', '/emote-2', { name: 'original' })).status, 409);
  assert.equal((await request('POST', '/anim-emotes', { name: 'original' })).status, 409);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM expressions').get().n, 2);
  assert.ok(removedFiles.includes('/tmp/expression-rename-test.png'));

  const reverted = await request('PATCH', '/emote-1', { name: 'original' });
  assert.equal(reverted.status, 200);
  assert.deepEqual(reverted.body.aliases, ['changed']);
  assert.equal((await request('PATCH', '/emote-2', { name: 'changed' })).status, 409);

  assert.equal((await request('DELETE', '/emote-1')).status, 200);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM expression_name_aliases').get().n, 0);
  assert.equal((await request('PATCH', '/emote-2', { name: 'changed' })).status, 200);
});
