const router = require('express').Router();
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const multer = require('multer');
const db = require('../db');
const { PERMISSIONS, hasChannelPermission } = require('../permissions');
const { getSetting } = require('../settings');

function isMediaLinkRestricted(userId) {
  if (typeof db.prepare !== 'function') return false;
  try {
    return !!db.prepare(`SELECT 1 FROM safety_restrictions WHERE subject_user_id = ? AND status = 'active' AND expires_at > unixepoch()`).get(userId);
  } catch { return false; }
}
const {
  classifyChatUploadForCompression,
  compressChatImageInline,
  enqueueChatVideoCompression,
} = require('../mediaCompression');

const sharp = require('../lib/sharp');

const UGC_IMAGES_DIR = process.env.UGC_IMAGES_DIR || path.join(__dirname, '../../data/ugc/images');
if (!fs.existsSync(UGC_IMAGES_DIR)) fs.mkdirSync(UGC_IMAGES_DIR, { recursive: true });
const UGC_THUMBS_DIR = path.join(UGC_IMAGES_DIR, 'thumbs');
if (!fs.existsSync(UGC_THUMBS_DIR)) fs.mkdirSync(UGC_THUMBS_DIR, { recursive: true });

const HARD_CHAT_UPLOAD_BYTES = 980 * 1024 * 1024;
const USER_UPLOAD_HOURLY_BYTES = 2 * 1024 * 1024 * 1024;
const USER_UPLOAD_CONCURRENCY = 2;
const uploadBudgets = new Map();
let lastBudgetSweep = 0;

function configuredChatUploadLimit() {
  const configuredMb = Number(getSetting('media_max_mb', '50'));
  if (!Number.isFinite(configuredMb) || configuredMb <= 0) return 50 * 1024 * 1024;
  return Math.min(Math.floor(configuredMb * 1024 * 1024), HARD_CHAT_UPLOAD_BYTES);
}

function uploadAuthorization(user, channelId, purpose) {
  const channel = db.prepare('SELECT type FROM channels WHERE id = ?').get(channelId);
  if (!channel) return { status: 404, error: 'Channel not found' };
  if (purpose === 'board-background' || purpose === 'tracker-background') {
    const kind = purpose === 'board-background' ? 'board' : 'tracker';
    const permission = kind === 'board' ? 'MANAGE_BOARDS' : 'MANAGE_ISSUES';
    if (channel.type !== kind || !hasChannelPermission(user, channelId, permission, db)) {
      return { status: 403, error: `Missing permission: ${permission.toLowerCase()}` };
    }
  } else if (!hasChannelPermission(user, channelId, PERMISSIONS.ATTACH_FILES, db)) {
    return { status: 403, error: 'Missing permission: send_media' };
  }
  return null;
}

const MIME_TO_EXT = {
  'image/png': '.png',
  'image/jpeg': '.jpg',
  'image/webp': '.webp',
  'image/gif': '.gif',
  'image/avif': '.avif',
  'image/heic': '.heic',
  'image/heif': '.heif',
  'video/mp4': '.mp4',
  'video/quicktime': '.mov',
  'video/webm': '.webm',
  'audio/webm': '.webm',
  'audio/ogg': '.ogg',
  'audio/mpeg': '.mp3',
  'audio/wav': '.wav',
};

// Archives are stored and served as downloads only. Browsers report them under several MIME
// names (Windows often sends application/octet-stream for .rar), so they are also recognised
// by file extension, then checked against their signature bytes before being kept.
const ARCHIVES = {
  '.zip': { mime: 'application/zip', magic: [Buffer.from('PK\x03\x04', 'latin1'), Buffer.from('PK\x05\x06', 'latin1')] },
  '.rar': { mime: 'application/vnd.rar', magic: [Buffer.from('Rar!\x1a\x07', 'latin1')] },
  '.7z': { mime: 'application/x-7z-compressed', magic: [Buffer.from('7z\xbc\xaf\x27\x1c', 'latin1')] },
};
const ARCHIVE_EXT_BY_MIME = {
  'application/zip': '.zip',
  'application/x-zip-compressed': '.zip',
  'application/vnd.rar': '.rar',
  'application/x-rar-compressed': '.rar',
  'application/x-rar': '.rar',
  'application/x-7z-compressed': '.7z',
};
const GENERIC_MIME_TYPES = new Set(['application/octet-stream', 'binary/octet-stream', '']);

function uploadExtension(file) {
  const byMime = MIME_TO_EXT[file.mimetype] ?? ARCHIVE_EXT_BY_MIME[file.mimetype];
  if (byMime) return byMime;
  if (!GENERIC_MIME_TYPES.has(file.mimetype ?? '')) return null;
  const ext = path.extname(String(file.originalname || '')).toLowerCase();
  return ARCHIVES[ext] ? ext : null;
}

function hasArchiveSignature(filePath, ext) {
  const { magic } = ARCHIVES[ext];
  const head = Buffer.alloc(Math.max(...magic.map((m) => m.length)));
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
    const read = fs.readSync(fd, head, 0, head.length, 0);
    return magic.some((m) => read >= m.length && head.subarray(0, m.length).equals(m));
  } catch (_err) {
    return false;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

/** Display name for a download: the original base name, stripped to safe characters. */
function safeDisplayName(originalname, ext) {
  const base = path.basename(String(originalname || '')).replace(/[^\p{L}\p{N} ._()-]/gu, '').trim().slice(0, 120);
  return base.toLowerCase().endsWith(ext) ? base : `${base || 'archive'}${ext}`;
}

const THUMBNAIL_IMAGE_MIME_TYPES = new Set([
  'image/jpeg',
  'image/png',
  'image/webp',
  'image/gif',
  'image/avif',
]);

const BOARD_BACKGROUND_IMAGE_MIME_TYPES = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif']);

function isChannelBackgroundImage(file) {
  if (!BOARD_BACKGROUND_IMAGE_MIME_TYPES.has(file.mimetype)) return false;
  const head = Buffer.alloc(12);
  let fd;
  try {
    fd = fs.openSync(file.path, 'r');
    const read = fs.readSync(fd, head, 0, head.length, 0);
    if (file.mimetype === 'image/png') return read >= 8 && head.subarray(0, 8).equals(Buffer.from('89504e470d0a1a0a', 'hex'));
    if (file.mimetype === 'image/jpeg') return read >= 3 && head.subarray(0, 3).equals(Buffer.from('ffd8ff', 'hex'));
    if (file.mimetype === 'image/webp') return read >= 12 && head.toString('ascii', 0, 4) === 'RIFF' && head.toString('ascii', 8, 12) === 'WEBP';
    return read >= 6 && ['GIF87a', 'GIF89a'].includes(head.toString('ascii', 0, 6));
  } catch (_err) {
    return false;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

async function generateChatThumbnail(file) {
  if (!sharp || !file?.path || !THUMBNAIL_IMAGE_MIME_TYPES.has(file.mimetype)) return null;
  // A thumbnail is one still frame: animated GIF/WebP/AVIF keep only the
  // original, or "Enable Image Thumbnailing" shows them frozen.
  try {
    const { pages } = await sharp(file.path, { animated: true }).metadata();
    if ((pages ?? 1) > 1) return null;
  } catch {
    return null;
  }
  const base = path.basename(file.filename, path.extname(file.filename));
  const thumbFilename = `${base}.webp`;
  const thumbPath = path.join(UGC_THUMBS_DIR, thumbFilename);
  try {
    await sharp(file.path, { animated: false })
      .rotate()
      .resize({ width: 1024, height: 1024, fit: 'inside', withoutEnlargement: true })
      .webp({ quality: 72 })
      .toFile(thumbPath);
    return `/ugc/images/thumbs/${thumbFilename}`;
  } catch (_err) {
    try { fs.unlinkSync(thumbPath); } catch {}
    return null;
  }
}

// Multi-realm mode shares this directory across all realms: filenames are
// UUIDs so realms never collide, but any future orphan-sweep/GC must check
// every realm's database before deleting a file, not just this process's DB.
const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UGC_IMAGES_DIR),
  filename: (_req, file, cb) => {
    const ext = uploadExtension(file);
    if (!ext) return cb(new Error('Invalid file type'));
    // Unguessable name: served files have no auth, so the URL must not be enumerable.
    cb(null, `${crypto.randomUUID()}${ext}`);
  },
});

function authorizeChatUpload(req, res, next) {
  if (!req.user?.id) return res.status(401).json({ error: 'Unauthorized' });
  if (isMediaLinkRestricted(req.user.id)) return res.status(403).json({ code: 'SAFETY_MEDIA_RESTRICTED', error: 'Media uploads are temporarily restricted while a child-safety report is reviewed.' });
  // Multipart fields may arrive after the file. Require authorization metadata
  // in the URL so denied requests never enter Multer's disk storage.
  const channelId = typeof req.query?.channelId === 'string' ? req.query.channelId.trim() : '';
  const purpose = typeof req.query?.purpose === 'string' ? req.query.purpose : '';
  if (!channelId || channelId.length > 128 || (purpose && !['board-background', 'tracker-background'].includes(purpose))) {
    return res.status(400).json({ error: 'A valid channelId and purpose are required in the upload URL' });
  }
  const denied = uploadAuthorization(req.user, channelId, purpose);
  if (denied) return res.status(denied.status).json({ error: denied.error });

  const now = Date.now();
  if (now - lastBudgetSweep >= 60 * 1000) {
    for (const [key, value] of uploadBudgets) {
      if (value.active === 0 && now - value.windowStart >= 60 * 60 * 1000) uploadBudgets.delete(key);
    }
    lastBudgetSweep = now;
  }
  const maxBytes = configuredChatUploadLimit();
  let budget = uploadBudgets.get(req.user.id);
  if (!budget || (budget.active === 0 && now - budget.windowStart >= 60 * 60 * 1000)) {
    budget = { windowStart: now, usedBytes: 0, reservedBytes: 0, active: 0 };
    uploadBudgets.set(req.user.id, budget);
  }
  if (budget.active >= USER_UPLOAD_CONCURRENCY ||
      budget.usedBytes + budget.reservedBytes + maxBytes > USER_UPLOAD_HOURLY_BYTES) {
    return res.status(429).json({ error: 'Upload budget exceeded; try again later' });
  }
  budget.active += 1;
  budget.reservedBytes += maxBytes;
  const socketBytesAtStart = req.socket?.bytesRead || 0;
  let receivedBytes = 0;
  req.on('data', (chunk) => { receivedBytes += chunk.length; });
  let released = false;
  req.releaseUploadSlot = (bytes = 0) => {
    if (released) return;
    released = true;
    budget.active -= 1;
    budget.reservedBytes -= maxBytes;
    budget.usedBytes += Math.min(maxBytes, Math.max(0, bytes, receivedBytes));
  };
  res.once('close', () => req.releaseUploadSlot((req.socket?.bytesRead || 0) - socketBytesAtStart));
  req.uploadContext = { channelId, purpose, maxBytes };
  next();
}

function ingestChatUpload(req, res, next) {
  multer({
    storage,
    limits: { fileSize: req.uploadContext.maxBytes, files: 1, fields: 2, parts: 3, fieldSize: 256 },
    fileFilter: (_req, file, cb) => {
      if (!uploadExtension(file)) return cb(new Error('Invalid file type'));
      cb(null, true);
    },
  }).single('file')(req, res, (error) => {
    req.releaseUploadSlot(req.file?.size || 0);
    if (error) {
      if (req.file?.path) fs.unlink(req.file.path, () => {});
      if (error.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: 'File exceeds configured upload limit' });
      return next(error);
    }
    next();
  });
}

// POST /api/uploads/chat
router.post('/chat', authorizeChatUpload, ingestChatUpload, async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'File required' });

  const cleanupUploadedFile = () => {
    if (req.file?.path) {
      try { fs.unlinkSync(req.file.path); } catch {}
    }
  };

  const { channelId, purpose } = req.uploadContext;
  if ((req.body?.channelId && req.body.channelId !== channelId) ||
      (req.body?.purpose && req.body.purpose !== purpose)) {
    cleanupUploadedFile();
    return res.status(400).json({ error: 'Upload metadata does not match the authorized channel' });
  }
  const denied = uploadAuthorization(req.user, channelId, purpose);
  if (denied || isMediaLinkRestricted(req.user.id)) {
    cleanupUploadedFile();
    return res.status(403).json({ error: denied?.error || 'Media uploads are restricted' });
  }
  if (purpose) {
    if (!isChannelBackgroundImage(req.file)) {
      cleanupUploadedFile();
      return res.status(400).json({ error: 'Channel background must be a PNG, JPEG, WebP, or GIF image' });
    }
  }

  const archiveExt = path.extname(req.file.filename).toLowerCase();
  if (ARCHIVES[archiveExt]) {
    // The declared type is the client's word; only keep files that really are archives.
    if (!hasArchiveSignature(req.file.path, archiveExt)) {
      cleanupUploadedFile();
      return res.status(400).json({ error: 'Invalid file type' });
    }
    return res.json({
      url: `/ugc/images/${req.file.filename}`,
      mime: ARCHIVES[archiveExt].mime,
      size: req.file.size,
      name: safeDisplayName(req.file.originalname, archiveExt),
    });
  }

  let finalSize = req.file.size;
  const isAudio = req.file.mimetype.startsWith('audio/');
  const compressionType = isAudio ? { kind: 'none' } : classifyChatUploadForCompression(req.file);
  if (compressionType.kind === 'image') {
    const result = await compressChatImageInline(req.file);
    if (typeof result?.sizeAfter === 'number' && Number.isFinite(result.sizeAfter) && result.sizeAfter > 0) {
      finalSize = result.sizeAfter;
    }
  } else if (compressionType.kind === 'video') {
    enqueueChatVideoCompression(req.file);
  }

  const thumbnailUrl = await generateChatThumbnail(req.file);

  res.json({
    url: `/ugc/images/${req.file.filename}`,
    mime: req.file.mimetype,
    size: finalSize,
    ...(thumbnailUrl ? { thumbnailUrl } : {}),
  });
});

module.exports = router;
