const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const Database = require('better-sqlite3');
const { loadModule } = require('./helpers');

test('registry mutations bind method, path and body to a fresh signed nonce', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const canonicalJson = (value) => value && typeof value === 'object' && !Array.isArray(value)
    ? `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`
    : JSON.stringify(value);
  const client = loadModule('src/lib/centralRegistryClient.js', {
    './realmIdentity': {
      canonicalJson,
      getPublicRealmIdentity: () => ({ realmInstanceId: 'realm-1' }),
      signRelayPayload: (payload) => ({ realmPublicKeyPem: publicKeyPem,
        signature: crypto.sign(null, Buffer.from(canonicalJson(payload)), privateKey).toString('base64') }),
    },
  });
  const input = { action: 'invite-accept', code: 'CATS', method: 'POST',
    path: '/api/invites/CATS/accept', body: { acceptId: 'join-1' } };
  const first = client.signedRegistryHeaders(input);
  const second = client.signedRegistryHeaders(input);
  const payload = JSON.parse(Buffer.from(first['X-CatRealm-Registry-Payload'], 'base64url'));
  assert.equal(payload.action, 'invite-accept');
  assert.equal(payload.method, 'POST');
  assert.equal(payload.path, '/api/invites/CATS/accept');
  assert.equal(payload.bodyHash, crypto.createHash('sha256').update(canonicalJson(input.body)).digest('hex'));
  assert.notEqual(payload.nonce, JSON.parse(Buffer.from(second['X-CatRealm-Registry-Payload'], 'base64url')).nonce);
  assert.equal(crypto.verify(null, Buffer.from(canonicalJson(payload)), publicKey,
    Buffer.from(first['X-CatRealm-Registry-Signature'], 'base64')), true);
});

test('failed Central invite receipts retry with the same acceptId', async (t) => {
  const db = new Database(':memory:');
  t.after(() => db.close());
  db.exec(`CREATE TABLE central_invite_accept_outbox (accept_id TEXT PRIMARY KEY, code TEXT, user_id TEXT,
    created_at INTEGER DEFAULT (unixepoch()), attempts INTEGER DEFAULT 0, last_error TEXT, terminal_at INTEGER)`);
  const requests = [];
  const outbox = loadModule('src/lib/centralInviteAcceptOutbox.js', {
    '../db': db,
    './centralRegistryClient': { requestCentralRegistry: async (request) => {
      requests.push(request);
      return requests.length === 1 ? { ok: false, status: 502, error: 'offline' } : { ok: true, status: 200 };
    } },
  });
  const acceptId = outbox.queueInviteAcceptance('CATS', 'alice');
  assert.equal(await outbox.deliverInviteAcceptance(acceptId), false);
  assert.equal(db.prepare('SELECT attempts FROM central_invite_accept_outbox WHERE accept_id = ?').get(acceptId).attempts, 1);
  await outbox.flushInviteAcceptances();
  assert.equal(db.prepare('SELECT 1 FROM central_invite_accept_outbox WHERE accept_id = ?').get(acceptId), undefined);
  assert.deepEqual(requests.map((request) => request.body.acceptId), [acceptId, acceptId]);
  assert.deepEqual(requests.map((request) => request.action), ['invite-accept', 'invite-accept']);
});

test('terminal missing-invite receipts remain inspectable without starving newer joins', async (t) => {
  const db = new Database(':memory:');
  t.after(() => db.close());
  db.exec(`CREATE TABLE central_invite_accept_outbox (accept_id TEXT PRIMARY KEY, code TEXT, user_id TEXT,
    created_at INTEGER DEFAULT (unixepoch()), attempts INTEGER DEFAULT 0, last_error TEXT, terminal_at INTEGER)`);
  const requests = [];
  const outbox = loadModule('src/lib/centralInviteAcceptOutbox.js', {
    '../db': db,
    './centralRegistryClient': { requestCentralRegistry: async (request) => {
      requests.push(request);
      return request.code === 'LIVE'
        ? { ok: true, status: 200 }
        : { ok: false, status: 404, error: 'Invite not found' };
    } },
  });
  for (let index = 0; index < 25; index++) outbox.queueInviteAcceptance(`DEAD${index}`, 'alice');
  const liveId = outbox.queueInviteAcceptance('LIVE', 'alice');
  await outbox.flushInviteAcceptances();
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM central_invite_accept_outbox WHERE terminal_at IS NOT NULL').get().n, 25);
  const terminal = db.prepare('SELECT attempts, last_error, terminal_at FROM central_invite_accept_outbox WHERE code = ?').get('DEAD0');
  assert.equal(terminal.attempts, 1);
  assert.equal(terminal.last_error, 'Invite not found');
  assert.ok(terminal.terminal_at > 0);
  await outbox.flushInviteAcceptances();
  assert.equal(db.prepare('SELECT 1 FROM central_invite_accept_outbox WHERE accept_id = ?').get(liveId), undefined);
  assert.equal(requests.length, 26, 'terminal rows are not retried ahead of a newer receipt');
});
