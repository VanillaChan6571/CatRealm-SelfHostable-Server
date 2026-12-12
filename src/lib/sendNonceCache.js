// Remembers recent message:send client nonces per user so a client retry of a
// send whose ack was lost (lag, reconnect) returns the original message instead
// of storing it twice. In-memory only: it covers the retry window, not restarts.

const NONCE_TTL_MS = 10 * 60 * 1000;
const MAX_ENTRIES = 5000;

const entries = new Map(); // `${userId}\n${nonce}` -> { at, messageId, scheduled, message }

function normalizeSendNonce(nonce) {
  return typeof nonce === 'string' && nonce.length > 0 && nonce.length <= 64 ? nonce : null;
}

function entryKey(userId, nonce) {
  return `${userId}\n${nonce}`;
}

function pruneExpired(now) {
  // Map iterates in insertion order, so expired entries sit at the front.
  for (const [key, entry] of entries) {
    if (now - entry.at < NONCE_TTL_MS) break;
    entries.delete(key);
  }
}

function lookupSentNonce(userId, nonce, now = Date.now()) {
  if (!userId || !nonce) return null;
  pruneExpired(now);
  return entries.get(entryKey(userId, nonce)) ?? null;
}

function rememberSentNonce(userId, nonce, result, now = Date.now()) {
  if (!userId || !nonce) return;
  pruneExpired(now);
  const key = entryKey(userId, nonce);
  entries.delete(key);
  entries.set(key, { at: now, ...result });
  while (entries.size > MAX_ENTRIES) {
    entries.delete(entries.keys().next().value);
  }
}

function clearSentNonces() {
  entries.clear();
}

module.exports = {
  NONCE_TTL_MS,
  MAX_ENTRIES,
  normalizeSendNonce,
  lookupSentNonce,
  rememberSentNonce,
  clearSentNonces,
};
