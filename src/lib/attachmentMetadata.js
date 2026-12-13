'use strict';

const { localUploadSuffix } = require('./uploadPaths');

function normalizeMessageAttachments(rawAttachments) {
  if (!Array.isArray(rawAttachments)) return { error: 'Invalid attachment metadata' };
  if (rawAttachments.length > 10) return { error: 'Too many attachments (max 10)' };
  const attachments = [];
  let declaredBytes = 0;
  for (const item of rawAttachments) {
    if (!item || typeof item !== 'object' || typeof item.url !== 'string' ||
        item.url.length === 0 || item.url.length > 2048 ||
        (item.mime != null && (typeof item.mime !== 'string' || item.mime.length > 128)) ||
        (item.size != null && (!Number.isSafeInteger(item.size) || item.size < 0 || item.size > 980 * 1024 * 1024)) ||
        (item.thumbnailUrl != null && (typeof item.thumbnailUrl !== 'string' || item.thumbnailUrl.length > 2048))) {
      return { error: 'Invalid attachment metadata' };
    }
    declaredBytes += item.size || 0;
    if (declaredBytes > 2 * 1024 * 1024 * 1024) return { error: 'Attachments exceed message size limit' };
    const attachment = { url: item.url, mime: item.mime ?? null, size: item.size ?? null,
      ...(item.thumbnailUrl ? { thumbnailUrl: item.thumbnailUrl } : {}) };
    if ([attachment.url, attachment.thumbnailUrl].some((url) =>
      typeof url === 'string' && url.startsWith('/ugc/images/') && !localUploadSuffix(url))) {
      return { error: 'Invalid attachment URL' };
    }
    attachments.push(attachment);
  }
  const json = attachments.length ? JSON.stringify(attachments) : null;
  if (json && Buffer.byteLength(json, 'utf8') > 8192) return { error: 'Attachment metadata too large' };
  return { attachments, json };
}

module.exports = { normalizeMessageAttachments };
