const test = require('node:test');
const assert = require('node:assert/strict');
const { makeDatabase, makeSocketHarness } = require('./helpers');

test('an already connected member cannot send or invoke bots during a timeout, then can send after expiry', (t) => {
  const db = makeDatabase();
  t.after(() => db.close());
  const socket = makeSocketHarness(db);
  const send = (content) => {
    let result;
    socket.dispatch('message:send', { channelId: 'public', content }, (ack) => { result = ack; });
    return result;
  };
  const count = () => db.prepare("SELECT COUNT(*) AS n FROM messages WHERE user_id = 'alice'").get().n;

  assert.equal(send('before timeout').status, 'ok');
  assert.equal(count(), 1);
  db.prepare('INSERT INTO timeouts (user_id, expires_at) VALUES (?, ?)')
    .run('alice', Math.floor(Date.now() / 1000) + 60);
  assert.match(send('during timeout').error, /timed out/);
  assert.equal(count(), 1);
  let interaction;
  socket.dispatch('interaction:invoke', { botId: 'bot', command: 'ping', channelId: 'public' },
    (ack) => { interaction = ack; });
  assert.equal(interaction.status, 'denied');
  assert.match(interaction.error, /timed out/);

  db.prepare('UPDATE timeouts SET expires_at = ? WHERE user_id = ?')
    .run(Math.floor(Date.now() / 1000) - 1, 'alice');
  assert.equal(send('after timeout').status, 'ok');
  assert.equal(count(), 2);
});
