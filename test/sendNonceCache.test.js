const test = require('node:test');
const assert = require('node:assert/strict');
const cache = require('../src/lib/sendNonceCache');

test.beforeEach(() => cache.clearSentNonces());

test('a retried nonce returns the original send', () => {
  cache.rememberSentNonce('u1', 'n1', { messageId: 'm1', scheduled: false, message: { id: 'm1' } }, 1000);
  assert.equal(cache.lookupSentNonce('u1', 'n1', 2000)?.messageId, 'm1');
});

test('nonces are scoped per user', () => {
  cache.rememberSentNonce('u1', 'n1', { messageId: 'm1' }, 1000);
  assert.equal(cache.lookupSentNonce('u2', 'n1', 1000), null);
});

test('nonces expire after the retry window', () => {
  cache.rememberSentNonce('u1', 'n1', { messageId: 'm1' }, 0);
  assert.equal(cache.lookupSentNonce('u1', 'n1', cache.NONCE_TTL_MS + 1), null);
});

test('the cache is bounded', () => {
  for (let i = 0; i <= cache.MAX_ENTRIES; i++) cache.rememberSentNonce('u1', `n${i}`, { messageId: `m${i}` }, 1000);
  assert.equal(cache.lookupSentNonce('u1', 'n0', 1000), null);
  assert.equal(cache.lookupSentNonce('u1', `n${cache.MAX_ENTRIES}`, 1000)?.messageId, `m${cache.MAX_ENTRIES}`);
});

test('only short string nonces are accepted', () => {
  assert.equal(cache.normalizeSendNonce('abc'), 'abc');
  assert.equal(cache.normalizeSendNonce(''), null);
  assert.equal(cache.normalizeSendNonce('x'.repeat(65)), null);
  assert.equal(cache.normalizeSendNonce(42), null);
});
