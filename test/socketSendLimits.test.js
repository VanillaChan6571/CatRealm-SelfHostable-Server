const test = require('node:test');
const assert = require('node:assert/strict');
const { makeDatabase, makeSocketHarness } = require('./helpers');

test('human socket sends have per-channel and per-user budgets', (t) => {
  const db = makeDatabase();
  t.after(() => db.close());
  for (let i = 0; i < 4; i++) db.prepare('INSERT INTO channels (id, name) VALUES (?, ?)').run(`extra-${i}`, `Extra ${i}`);
  const socket = makeSocketHarness(db);
  const send = (channelId, content) => {
    let result;
    socket.dispatch('message:send', { channelId, content }, (ack) => { result = ack; });
    return result;
  };
  for (let i = 0; i < 8; i++) assert.equal(send('public', `public ${i}`).status, 'ok');
  assert.equal(send('public', 'over channel budget').status, 'rate_limited');
  for (let i = 0; i < 8; i++) assert.equal(send('private', `private ${i}`).status, 'ok');
  for (let i = 0; i < 8; i++) assert.equal(send('extra-0', `extra0 ${i}`).status, 'ok');
  for (let i = 0; i < 6; i++) assert.equal(send('extra-1', `extra1 ${i}`).status, 'ok');
  assert.equal(send('extra-1', 'over user budget').status, 'rate_limited');
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM messages WHERE user_id = 'alice'").get().n, 30);
});

test('socket send rejects excessive or invalid attachment metadata before persistence', (t) => {
  const db = makeDatabase();
  t.after(() => db.close());
  const socket = makeSocketHarness(db);
  const send = (attachments) => {
    let result;
    socket.dispatch('message:send', { channelId: 'public', attachments }, (ack) => { result = ack; });
    return result;
  };
  const attachment = { url: 'https://files.example/cat.png', mime: 'image/png', size: 42 };
  assert.match(send(Array(11).fill(attachment)).error, /Too many attachments/);
  assert.match(send([{ ...attachment, size: Number.MAX_SAFE_INTEGER }]).error, /Invalid attachment metadata/);
  assert.match(send([{ ...attachment, url: `https://files.example/${'x'.repeat(2100)}` }]).error, /Invalid attachment metadata/);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM messages WHERE user_id = 'alice'").get().n, 0);
  assert.equal(send([attachment]).status, 'ok');
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM messages WHERE user_id = 'alice'").get().n, 1);
});

test('malformed socket send and interaction payloads fail without throwing', (t) => {
  const db = makeDatabase();
  t.after(() => db.close());
  const socket = makeSocketHarness(db);
  let sendResult;
  assert.doesNotThrow(() => socket.dispatch('message:send', null, (ack) => { sendResult = ack; }));
  assert.equal(sendResult.status, 'invalid');
  let interactionResult;
  assert.doesNotThrow(() => socket.dispatch('interaction:invoke', null, (ack) => { interactionResult = ack; }));
  assert.equal(interactionResult.status, 'invalid');
});
