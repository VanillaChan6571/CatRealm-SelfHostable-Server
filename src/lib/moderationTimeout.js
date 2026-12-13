function getActiveTimeout(db, userId, nowSeconds = Math.floor(Date.now() / 1000)) {
  if (!userId) return null;
  return db.prepare('SELECT expires_at FROM timeouts WHERE user_id = ? AND expires_at > ?')
    .get(userId, nowSeconds) || null;
}

module.exports = { getActiveTimeout };
