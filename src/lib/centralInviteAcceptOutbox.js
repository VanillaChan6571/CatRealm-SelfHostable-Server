'use strict';

const { randomUUID } = require('crypto');
const db = require('../db');
const { requestCentralRegistry } = require('./centralRegistryClient');

const RETRY_INTERVAL_MS = 60 * 1000;
const MAX_BATCH = 25;
const inFlight = new Map();
let retryTimer = null;
let flushing = null;

function queueInviteAcceptance(code, userId) {
  const acceptId = randomUUID();
  db.prepare('INSERT INTO central_invite_accept_outbox (accept_id, code, user_id) VALUES (?, ?, ?)')
    .run(acceptId, code, userId);
  return acceptId;
}

function deliverInviteAcceptance(acceptId) {
  if (inFlight.has(acceptId)) return inFlight.get(acceptId);
  const operation = (async () => {
    const row = db.prepare('SELECT accept_id, code, terminal_at FROM central_invite_accept_outbox WHERE accept_id = ?').get(acceptId);
    if (!row) return true;
    if (row.terminal_at) return false;
    let result;
    try {
      result = await requestCentralRegistry({
        authServerUrl: process.env.AUTH_SERVER_URL || 'https://auth.catrealm.app',
        path: `/api/invites/${encodeURIComponent(row.code)}/accept`,
        method: 'POST',
        action: 'invite-accept',
        code: row.code,
        body: { acceptId: row.accept_id },
        timeoutMs: 5000,
      });
    } catch (error) {
      result = { ok: false, status: 502, error: error?.message || 'Central registry request failed' };
    }
    if (result.ok) {
      db.prepare('DELETE FROM central_invite_accept_outbox WHERE accept_id = ?').run(acceptId);
      return true;
    }
    const terminal = result.status === 404 || result.status === 410;
    db.prepare(`UPDATE central_invite_accept_outbox
      SET attempts = attempts + 1, last_error = ?, terminal_at = CASE WHEN ? THEN unixepoch() ELSE terminal_at END
      WHERE accept_id = ?`)
      .run(String(result.error || `HTTP ${result.status}`).slice(0, 250), terminal ? 1 : 0, acceptId);
    return false;
  })().finally(() => inFlight.delete(acceptId));
  inFlight.set(acceptId, operation);
  return operation;
}

function flushInviteAcceptances() {
  if (flushing) return flushing;
  flushing = (async () => {
    const rows = db.prepare(`SELECT accept_id FROM central_invite_accept_outbox
      WHERE terminal_at IS NULL ORDER BY attempts, created_at, rowid LIMIT ?`).all(MAX_BATCH);
    for (const row of rows) await deliverInviteAcceptance(row.accept_id);
  })().finally(() => { flushing = null; });
  return flushing;
}

function startInviteAcceptRetry() {
  if (retryTimer) return;
  retryTimer = setInterval(() => { void flushInviteAcceptances().catch(() => {}); }, RETRY_INTERVAL_MS);
  retryTimer.unref?.();
  void flushInviteAcceptances().catch(() => {});
}

module.exports = { queueInviteAcceptance, deliverInviteAcceptance, flushInviteAcceptances, startInviteAcceptRetry };
