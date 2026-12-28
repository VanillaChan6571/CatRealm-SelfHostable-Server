const test = require('node:test');
const assert = require('node:assert/strict');
const { makeDatabase, makeSocketHarness } = require('./helpers');

function setup(t) {
  const db = makeDatabase();
  t.after(() => db.close());
  db.exec(`
    ALTER TABLE channel_settings ADD COLUMN user_limit INTEGER DEFAULT 0;
    INSERT INTO channels (id, name, type) VALUES ('lounge', 'Lounge', 'voice'), ('games', 'Games', 'voice');
    UPDATE users SET is_owner = 1, role = 'owner' WHERE id IN ('alice', 'bob');
  `);
  const harness = makeSocketHarness(db, {
    extraUsers: ['bob'],
    overrides: {
      '../lib/mediaConfig': { getMediaCapability: () => ({ enabled: true }) },
      '../routes/media': { getSelfHostMediaContexts: () => [] },
    },
  });
  harness.dispatchAs('bob', 'voice:join', { channelId: 'lounge' });
  return harness;
}
const last = (h, event) => h.events.findLast(e => e.event === event);

test('a moderator move marks its leave and join events as moved', t => {
  const h = setup(t);
  h.events.length = 0;
  let reply;
  h.dispatch('voice:mod:move', { fromChannelId: 'lounge', toChannelId: 'games', userId: 'bob' }, data => { reply = data; });
  assert.equal(reply.ok, true, reply.error);

  const left = last(h, 'voice:user-left');
  assert.equal(left.room, 'voice:lounge');
  assert.equal(left.data.userId, 'bob');
  assert.equal(left.data.moved, true);

  const joined = last(h, 'voice:user-joined');
  assert.equal(joined.room, 'voice:games');
  assert.equal(joined.data.user.id, 'bob');
  assert.equal(joined.data.moved, true);

  const ok = last(h, 'voice:join:ok');
  assert.equal(ok.socket, 'socket-bob');
  assert.equal(ok.data.channelId, 'games');
  assert.equal(ok.data.moved, true);
});

test('ordinary joins, switches and leaves are not marked as moved', t => {
  const h = setup(t);
  h.dispatchAs('bob', 'voice:join', { channelId: 'games' });
  h.dispatchAs('bob', 'voice:leave', { channelId: 'games' });
  const events = h.events.filter(e => ['voice:join:ok', 'voice:user-joined', 'voice:user-left'].includes(e.event));
  assert(events.some(e => e.event === 'voice:join:ok' && e.data.channelId === 'games'));
  assert.equal(events.filter(e => e.event === 'voice:user-left').length, 2);
  assert(events.every(e => !('moved' in e.data)));
});
