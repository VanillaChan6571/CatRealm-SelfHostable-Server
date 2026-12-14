const Database = require('better-sqlite3');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const pteroLog = require('./logger');
const fs = require('fs');

function resolveDbPath() {
  const raw = process.env.DB_PATH || path.join(__dirname, '../data/catrealm.db');
  if (
    typeof raw === 'string' &&
    raw.startsWith('/mnt/server/') &&
    !fs.existsSync('/mnt/server') &&
    fs.existsSync('/home/container')
  ) {
    const remapped = raw.replace(/^\/mnt\/server(?=\/|$)/, '/home/container');
    pteroLog(`[CatRealm] DB_PATH fallback: ${raw} -> ${remapped} (missing /mnt/server mount)`);
    return remapped;
  }
  return raw;
}

const DB_PATH = resolveDbPath();
const dataDir = path.dirname(DB_PATH);
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });

const db = new Database(DB_PATH);

// Enable WAL mode for better performance
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
for (const databaseFile of [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`]) {
  try {
    fs.chmodSync(databaseFile, 0o600);
  } catch (error) {
    if (error.code !== 'ENOENT') {
      pteroLog(`[CatRealm] Could not restrict database permissions on ${databaseFile}: ${error.message}`);
    }
  }
}

function isTruthy(value, fallback = false) {
  if (value === undefined || value === null || value === '') return fallback;
  return /^(1|true|yes|on)$/i.test(String(value).trim());
}

// Multi-realm children persist generated secrets to their own env file
// (data/realms/<port>.env) instead of the shared .env, which belongs to the
// supervisor.
function activeEnvFilePath() {
  const realmEnvFile = (process.env.CATREALM_REALM_ENV_FILE || '').trim();
  if (realmEnvFile) return realmEnvFile;
  return path.join(__dirname, '../.env');
}

function ensureEnvFile() {
  const envPath = activeEnvFilePath();
  if (fs.existsSync(envPath)) {
    fs.chmodSync(envPath, 0o600);
    return envPath;
  }
  if ((process.env.CATREALM_REALM_ENV_FILE || '').trim()) {
    fs.mkdirSync(path.dirname(envPath), { recursive: true });
    fs.writeFileSync(envPath, '', { mode: 0o600 });
    return envPath;
  }
  const envExamplePath = path.join(__dirname, '../.env.example');
  if (fs.existsSync(envExamplePath)) {
    fs.copyFileSync(envExamplePath, envPath);
  }
  return envPath;
}

function readEnvFileValue(rawKey) {
  const envPath = activeEnvFilePath();
  if (!fs.existsSync(envPath)) return undefined;
  const envContents = fs.readFileSync(envPath, 'utf8');
  const escapedKey = rawKey.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = envContents.match(new RegExp(`^\\s*${escapedKey}\\s*=\\s*(.*)\\s*$`, 'm'));
  if (!match) return undefined;
  return (match[1] || '').trim();
}

function getEnvValue(keys) {
  for (const key of keys) {
    const envValue = process.env[key];
    if (envValue !== undefined && envValue !== null && String(envValue).trim() !== '') {
      return String(envValue).trim();
    }
  }
  for (const key of keys) {
    const fileValue = readEnvFileValue(key);
    if (fileValue !== undefined && fileValue !== null && String(fileValue).trim() !== '') {
      return String(fileValue).trim();
    }
  }
  return '';
}

function persistEnvValue(key, value) {
  const envPath = ensureEnvFile();
  let envContents = '';
  if (fs.existsSync(envPath)) {
    envContents = fs.readFileSync(envPath, 'utf8');
  }

  const escapedKey = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pattern = new RegExp(`^${escapedKey}=.*$`, 'm');
  if (pattern.test(envContents)) {
    envContents = envContents.replace(pattern, `${key}=${value}`);
  } else {
    envContents = `${envContents.trimEnd()}\n${key}=${value}\n`;
  }

  fs.writeFileSync(envPath, envContents, 'utf8');
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

// ── Schema ─────────────────────────────────────────────────────────────────────
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id          TEXT PRIMARY KEY,
    username    TEXT UNIQUE NOT NULL,
    password    TEXT NOT NULL,
    role        TEXT NOT NULL DEFAULT 'member',  -- 'owner' | 'admin' | 'member'
    avatar      TEXT,
    banner      TEXT,
    created_at  INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS channels (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT,
    type        TEXT NOT NULL DEFAULT 'text',    -- 'text' | 'announcement'
    position    INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS categories (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    position    INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS threads (
    id              TEXT PRIMARY KEY,
    channel_id      TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    parent_message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    created_by      TEXT NOT NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at      INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS messages (
    id          TEXT PRIMARY KEY,
    channel_id  TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content     TEXT NOT NULL,
    edited      INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE INDEX IF NOT EXISTS idx_messages_channel ON messages(channel_id, created_at);

  CREATE TABLE IF NOT EXISTS message_reactions (
    message_id  TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    emoji       TEXT NOT NULL,
    created_at  INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (message_id, user_id, emoji)
  );

  CREATE INDEX IF NOT EXISTS idx_message_reactions_message ON message_reactions(message_id, created_at);

  CREATE TABLE IF NOT EXISTS admin_tokens (
    token       TEXT PRIMARY KEY,
    created_at  INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS server_settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS realm_notification_whitelist (
    grant_id              TEXT PRIMARY KEY,
    central_user_id       TEXT NOT NULL,
    local_user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    realm_instance_id     TEXT NOT NULL,
    central_grant_payload TEXT NOT NULL,
    created_at            INTEGER NOT NULL DEFAULT (unixepoch()),
    revoked_at            INTEGER,
    superseded_at         INTEGER
  );
  CREATE INDEX IF NOT EXISTS idx_realm_notification_whitelist_lookup
    ON realm_notification_whitelist(central_user_id, local_user_id, revoked_at, superseded_at);

  CREATE TABLE IF NOT EXISTS role_categories (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    position    INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS roles (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    color       TEXT,
    permissions INTEGER NOT NULL DEFAULT 0,
    position    INTEGER NOT NULL DEFAULT 0,
    is_default  INTEGER NOT NULL DEFAULT 0,
    category_id TEXT REFERENCES role_categories(id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS user_roles (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
  );

  CREATE TABLE IF NOT EXISTS pins (
    channel_id  TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    message_id  TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    pinned_by   TEXT NOT NULL REFERENCES users(id) ON DELETE SET NULL,
    pinned_at   INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (channel_id, message_id)
  );

  CREATE TABLE IF NOT EXISTS channel_prefs (
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    channel_id  TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    muted       INTEGER NOT NULL DEFAULT 0,
    last_read_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, channel_id)
  );

  CREATE TABLE IF NOT EXISTS forum_post_reads (
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    thread_id    TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
    last_read_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, thread_id)
  );

  CREATE TABLE IF NOT EXISTS display_name_overrides (
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    display_name TEXT NOT NULL,
    PRIMARY KEY (user_id)
  );

  CREATE TABLE IF NOT EXISTS friend_nicknames (
    user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    nickname       TEXT NOT NULL,
    PRIMARY KEY (user_id, target_user_id)
  );

  CREATE TABLE IF NOT EXISTS channel_settings (
    channel_id TEXT PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE,
    slowmode INTEGER NOT NULL DEFAULT 0,
    default_reaction TEXT,
    user_limit INTEGER DEFAULT 0,
    bitrate INTEGER DEFAULT 64000,
    video_quality_mode TEXT DEFAULT '720p',
    default_framerate INTEGER DEFAULT 60,
    voice_region_override TEXT CHECK(voice_region_override IN ('eu', 'us-central') OR voice_region_override IS NULL),
    thread_auto_archive INTEGER DEFAULT 1440,
    thread_creation_cooldown INTEGER DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS channel_permission_overwrites (
    id TEXT PRIMARY KEY,
    channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    target_type TEXT NOT NULL CHECK(target_type IN ('role', 'user')),
    target_id TEXT NOT NULL,
    allow INTEGER NOT NULL DEFAULT 0,
    deny INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE INDEX IF NOT EXISTS idx_overwrites_channel ON channel_permission_overwrites(channel_id);
  CREATE INDEX IF NOT EXISTS idx_overwrites_target ON channel_permission_overwrites(target_id);

  CREATE TABLE IF NOT EXISTS category_permission_overwrites (
    id TEXT PRIMARY KEY,
    category_id TEXT NOT NULL REFERENCES categories(id) ON DELETE CASCADE,
    target_type TEXT NOT NULL CHECK(target_type IN ('role', 'user')),
    target_id TEXT NOT NULL,
    allow INTEGER NOT NULL DEFAULT 0,
    deny INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE INDEX IF NOT EXISTS idx_category_overwrites_category ON category_permission_overwrites(category_id);
  CREATE INDEX IF NOT EXISTS idx_category_overwrites_target ON category_permission_overwrites(target_id);

  CREATE TABLE IF NOT EXISTS webhooks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    scope_type TEXT NOT NULL CHECK(scope_type IN ('channel', 'category')),
    scope_id TEXT NOT NULL,
    auth_mode TEXT NOT NULL DEFAULT 'secured',
    inbound_enabled INTEGER NOT NULL DEFAULT 1,
    outbound_enabled INTEGER NOT NULL DEFAULT 0,
    action_flags TEXT,
    ip_lock_enabled INTEGER NOT NULL DEFAULT 0,
    locked_ip TEXT,
    callback_url TEXT,
    secret_hash TEXT NOT NULL,
    secret_encrypted TEXT NOT NULL,
    secret_preview TEXT,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    enabled INTEGER NOT NULL DEFAULT 1,
    last_delivery_at INTEGER,
    last_delivery_status TEXT,
    last_delivery_error TEXT
  );

  CREATE INDEX IF NOT EXISTS idx_webhooks_scope ON webhooks(scope_type, scope_id);

  CREATE TABLE IF NOT EXISTS webhook_channel_links (
    webhook_id TEXT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    external_key TEXT NOT NULL,
    channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    external_label TEXT,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (webhook_id, external_key)
  );

  CREATE INDEX IF NOT EXISTS idx_webhook_links_channel ON webhook_channel_links(channel_id);

  CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id TEXT PRIMARY KEY,
    webhook_id TEXT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL DEFAULT (unixepoch()),
    status TEXT NOT NULL DEFAULT 'pending',
    response_code INTEGER,
    last_error TEXT,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_schedule ON webhook_deliveries(status, next_attempt_at);

  CREATE TABLE IF NOT EXISTS webhook_origins (
    entity_type TEXT NOT NULL CHECK(entity_type IN ('channel', 'message')),
    entity_id TEXT NOT NULL,
    webhook_id TEXT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (entity_type, entity_id)
  );

  CREATE TABLE IF NOT EXISTS welcome_questions (
    id TEXT PRIMARY KEY,
    question TEXT NOT NULL,
    allow_multiple INTEGER NOT NULL DEFAULT 0,
    required INTEGER NOT NULL DEFAULT 0,
    position INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS welcome_answers (
    id TEXT PRIMARY KEY,
    question_id TEXT NOT NULL REFERENCES welcome_questions(id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    emoji TEXT,
    role_ids TEXT NOT NULL DEFAULT '[]',
    channel_ids TEXT NOT NULL DEFAULT '[]',
    position INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS welcome_rules (
    id TEXT PRIMARY KEY,
    content TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0
  );
`);

try {
  db.prepare('ALTER TABLE users ADD COLUMN onboarding_completed INTEGER NOT NULL DEFAULT 1').run();
} catch {
  // Column already exists
}

const secureModeEnvRaw = getEnvValue(['SECURE_MODE', 'secure-mode']);
const secureModeRequested = isTruthy(secureModeEnvRaw, false);
const secureModeLockRow = db.prepare('SELECT value FROM server_settings WHERE key = ?').get('secure_mode_locked');
const secureModeLocked = secureModeLockRow?.value === '1';
let secureModeEnabled = secureModeLocked || secureModeRequested;
const secureModeJustEnabled = secureModeRequested && !secureModeLocked;

if (secureModeRequested && !secureModeLocked) {
  db.prepare(`
    INSERT INTO server_settings (key, value)
    VALUES ('secure_mode_locked', '1')
    ON CONFLICT(key) DO UPDATE SET value = excluded.value
  `).run();
  pteroLog('[CatRealm] Secure mode has been enabled and permanently locked.');
}

if (secureModeLocked && !secureModeRequested && secureModeEnvRaw !== undefined) {
  pteroLog('[CatRealm] secure-mode=0 ignored because secure mode is permanently locked.');
}

if (secureModeEnabled) {
  let secureModeKey = getEnvValue(['SECURE_MODE_KEY', 'secure-mode-key']);
  const encryptedMessageCount = db.prepare(`
    SELECT COUNT(*) as c
    FROM messages
    WHERE content LIKE 'enc:v1:%'
  `).get().c;
  const storedKeyHashRow = db.prepare('SELECT value FROM server_settings WHERE key = ?').get('secure_mode_key_hash');
  const storedKeyHash = storedKeyHashRow?.value || '';

  if (String(secureModeKey).trim().length < 16) {
    if (encryptedMessageCount > 0 || storedKeyHash) {
      throw new Error('[CatRealm] SECURE_MODE_KEY is missing/invalid while encrypted messages already exist. Restore the original key from backup.');
    }
    secureModeKey = crypto.randomBytes(48).toString('hex');
    persistEnvValue('SECURE_MODE_KEY', secureModeKey);
    pteroLog('[CatRealm] Generated SECURE_MODE_KEY and saved it to .env');
  }

  process.env.SECURE_MODE_KEY = secureModeKey;

  const keyHash = sha256Hex(secureModeKey);
  if (storedKeyHash && storedKeyHash !== keyHash) {
    throw new Error('[CatRealm] SECURE_MODE_KEY does not match the original secure-mode key. Refusing to start to prevent data corruption.');
  }
  if (!storedKeyHash) {
    db.prepare(`
      INSERT INTO server_settings (key, value)
      VALUES ('secure_mode_key_hash', ?)
      ON CONFLICT(key) DO UPDATE SET value = excluded.value
    `).run(keyHash);
  }
}

process.env.CATREALM_SECURE_MODE_EFFECTIVE = secureModeEnabled ? '1' : '0';
process.env.CATREALM_SECURE_MODE_LOCKED = (secureModeLocked || secureModeRequested) ? '1' : '0';
pteroLog(`[CatRealm] Secure mode: ${secureModeEnabled ? 'ENABLED' : 'DISABLED'} (locked=${(secureModeLocked || secureModeRequested) ? '1' : '0'})`);

if (secureModeEnabled) {
  const { encryptMessageContent } = require('./messageCrypto');
  const rows = db.prepare(`
    SELECT id, content
    FROM messages
    WHERE content NOT LIKE 'enc:v1:%'
  `).all();

  if (rows.length > 0) {
    const updateMessage = db.prepare('UPDATE messages SET content = ? WHERE id = ?');
    const migrateMessages = db.transaction((items) => {
      for (const row of items) {
        updateMessage.run(encryptMessageContent(row.content || ''), row.id);
      }
    });
    migrateMessages(rows);
  }

  if (rows.length > 0) {
    const context = secureModeJustEnabled ? 'initial enable' : 'startup self-heal';
    pteroLog(`[CatRealm] Secure mode migration complete (${context}). Encrypted ${rows.length} plaintext messages.`);
  }
}

// ── Thread Settings Migrations ───────────────────────────────────────────────
db.exec(`
  CREATE TABLE IF NOT EXISTS thread_settings (
    thread_id TEXT PRIMARY KEY REFERENCES threads(id) ON DELETE CASCADE,
    archived INTEGER NOT NULL DEFAULT 0,
    archive_at INTEGER,
    last_message_at INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS message_nsfw_tags (
    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    tag TEXT NOT NULL CHECK(tag IN ('blood', 'gore', 'violence', 'lewd', 'sexual', 'disturbing')),
    PRIMARY KEY (message_id, tag)
  );

  CREATE INDEX IF NOT EXISTS idx_message_nsfw ON message_nsfw_tags(message_id);

  CREATE TABLE IF NOT EXISTS user_nsfw_preferences (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    preferences TEXT NOT NULL,
    age_verified INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS moderation_settings (
    id              INTEGER PRIMARY KEY DEFAULT 1,
    banned_words    TEXT,
    default_slowmode INTEGER DEFAULT 0,
    timeout_defaults TEXT
  );

  CREATE TABLE IF NOT EXISTS audit_log (
    id          TEXT PRIMARY KEY,
    action_type TEXT NOT NULL,
    moderator_id TEXT REFERENCES users(id),
    target_id   TEXT,
    target_type TEXT,
    channel_id  TEXT,
    details     TEXT,
    created_at  INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS bans (
    user_id    TEXT PRIMARY KEY,
    banned_by  TEXT NOT NULL REFERENCES users(id),
    reason     TEXT,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS timeouts (
    user_id    TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    reason     TEXT,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS invites (
    code           TEXT PRIMARY KEY,
    channel_id     TEXT REFERENCES channels(id) ON DELETE SET NULL,
    creator_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    max_uses       INTEGER DEFAULT 0,
    current_uses   INTEGER NOT NULL DEFAULT 0,
    expires_at     INTEGER,
    created_at     INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE INDEX IF NOT EXISTS idx_invites_creator ON invites(creator_user_id);
  CREATE INDEX IF NOT EXISTS idx_invites_expires ON invites(expires_at);

  -- A successful local join is authoritative. Retry its signed Central usage
  -- receipt with the same accept_id until Central acknowledges it.
  CREATE TABLE IF NOT EXISTS central_invite_accept_outbox (
    accept_id  TEXT PRIMARY KEY,
    code       TEXT NOT NULL,
    user_id    TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    attempts   INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    terminal_at INTEGER
  );

  CREATE TABLE IF NOT EXISTS expressions (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    type        TEXT NOT NULL CHECK(type IN ('emotes', 'anim-emotes', 'stickers', 'anim-stickers')),
    file_url    TEXT NOT NULL,
    variants_json TEXT,
    mime_type   TEXT NOT NULL,
    file_size   INTEGER NOT NULL DEFAULT 0,
    created_by  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE UNIQUE INDEX IF NOT EXISTS idx_expressions_name_type ON expressions(name COLLATE NOCASE, type);
  CREATE INDEX IF NOT EXISTS idx_expressions_type ON expressions(type);

  -- Keep old names resolvable after a rename: message/reaction tokens identify
  -- Realm expressions by name rather than by their immutable expression ID.
  CREATE TABLE IF NOT EXISTS expression_name_aliases (
    expression_id TEXT NOT NULL REFERENCES expressions(id) ON DELETE CASCADE,
    family        TEXT NOT NULL CHECK(family IN ('emote', 'sticker')),
    name          TEXT NOT NULL COLLATE NOCASE,
    created_at    INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (family, name)
  );
  CREATE INDEX IF NOT EXISTS idx_expression_name_aliases_expression ON expression_name_aliases(expression_id);
`);

// â”€â”€ Migrations â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
const userColumns = db.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
if (!userColumns.includes('central_id')) {
  db.prepare('ALTER TABLE users ADD COLUMN central_id TEXT').run();
  pteroLog('[CatRealm] Added users.central_id column');
}
if (!userColumns.includes('is_member')) {
  db.prepare('ALTER TABLE users ADD COLUMN is_member INTEGER NOT NULL DEFAULT 1').run();
  pteroLog('[CatRealm] Added users.is_member column');
}
if (!userColumns.includes('membership_started_at')) {
  db.prepare('ALTER TABLE users ADD COLUMN membership_started_at INTEGER').run();
  db.prepare('UPDATE users SET membership_started_at = created_at WHERE membership_started_at IS NULL').run();
}
if (!userColumns.includes('account_type')) {
  db.prepare("ALTER TABLE users ADD COLUMN account_type TEXT NOT NULL DEFAULT 'local'").run();
  pteroLog('[CatRealm] Added users.account_type column');
}
if (!userColumns.includes('local_auth_method')) {
  db.prepare("ALTER TABLE users ADD COLUMN local_auth_method TEXT NOT NULL DEFAULT 'password'").run();
}
if (!userColumns.includes('local_totp_secret')) {
  db.prepare('ALTER TABLE users ADD COLUMN local_totp_secret TEXT').run();
}
if (!userColumns.includes('local_totp_last_step')) {
  db.prepare('ALTER TABLE users ADD COLUMN local_totp_last_step INTEGER').run();
}
if (!userColumns.includes('local_auth_version')) {
  db.prepare('ALTER TABLE users ADD COLUMN local_auth_version INTEGER NOT NULL DEFAULT 0').run();
}
db.exec(`
  CREATE TABLE IF NOT EXISTS local_totp_enrollments (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    secret TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS local_totp_recovery_codes (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    PRIMARY KEY (user_id, code_hash)
  );
  CREATE TABLE IF NOT EXISTS local_auth_failures (
    username TEXT PRIMARY KEY,
    attempts INTEGER NOT NULL,
    window_started_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS account_claim_totp_enrollments (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    secret TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_account_claim_totp_enrollments_user
    ON account_claim_totp_enrollments(user_id);
  CREATE TABLE IF NOT EXISTS local_username_renames (
    central_id TEXT NOT NULL,
    local_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    original_username TEXT NOT NULL COLLATE NOCASE,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (central_id, local_user_id, original_username)
  );
  CREATE INDEX IF NOT EXISTS idx_local_username_renames_original
    ON local_username_renames(original_username);
`);
const inviteOutboxColumns = db.prepare('PRAGMA table_info(central_invite_accept_outbox)').all().map((column) => column.name);
if (!inviteOutboxColumns.includes('terminal_at')) {
  db.prepare('ALTER TABLE central_invite_accept_outbox ADD COLUMN terminal_at INTEGER').run();
}
const localTotpCount = db.prepare("SELECT COUNT(*) AS count FROM users WHERE local_auth_method = 'totp'").get().count;
let localTotpKey = getEnvValue(['LOCAL_TOTP_ENCRYPTION_KEY']);
const localTotpKeyHash = db.prepare("SELECT value FROM server_settings WHERE key = 'local_totp_key_hash'").get()?.value;
if (!/^[a-f0-9]{64}$/i.test(localTotpKey)) {
  if (localTotpCount || localTotpKeyHash) {
    throw new Error('[CatRealm] LOCAL_TOTP_ENCRYPTION_KEY is missing while local TOTP accounts exist. Restore the original key from backup.');
  }
  localTotpKey = crypto.randomBytes(32).toString('hex');
  persistEnvValue('LOCAL_TOTP_ENCRYPTION_KEY', localTotpKey);
  pteroLog('[CatRealm] Generated LOCAL_TOTP_ENCRYPTION_KEY and saved it to the realm env file');
}
if (localTotpKeyHash && localTotpKeyHash !== sha256Hex(localTotpKey)) {
  throw new Error('[CatRealm] LOCAL_TOTP_ENCRYPTION_KEY does not match the realm database.');
}
if (!localTotpKeyHash) {
  db.prepare("INSERT INTO server_settings (key, value) VALUES ('local_totp_key_hash', ?)").run(sha256Hex(localTotpKey));
}
process.env.LOCAL_TOTP_ENCRYPTION_KEY = localTotpKey;
if (!userColumns.includes('bio')) {
  db.prepare('ALTER TABLE users ADD COLUMN bio TEXT').run();
  pteroLog('[CatRealm] Added users.bio column');
}
if (!userColumns.includes('is_owner')) {
  db.prepare('ALTER TABLE users ADD COLUMN is_owner INTEGER NOT NULL DEFAULT 0').run();
  pteroLog('[CatRealm] Added users.is_owner column');
}
if (!userColumns.includes('status')) {
  db.prepare("ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'online'").run();
  pteroLog('[CatRealm] Added users.status column');
}
if (!userColumns.includes('display_name')) {
  db.prepare('ALTER TABLE users ADD COLUMN display_name TEXT').run();
  pteroLog('[CatRealm] Added users.display_name column');
}
if (!userColumns.includes('activity_type')) {
  db.prepare('ALTER TABLE users ADD COLUMN activity_type TEXT').run();
  pteroLog('[CatRealm] Added users.activity_type column');
}
if (!userColumns.includes('activity_text')) {
  db.prepare('ALTER TABLE users ADD COLUMN activity_text TEXT').run();
  pteroLog('[CatRealm] Added users.activity_text column');
}
if (!userColumns.includes('activity_started_at')) {
  db.prepare('ALTER TABLE users ADD COLUMN activity_started_at INTEGER').run();
  pteroLog('[CatRealm] Added users.activity_started_at column');
}
if (!userColumns.includes('custom_status_text')) {
  db.prepare('ALTER TABLE users ADD COLUMN custom_status_text TEXT').run();
  pteroLog('[CatRealm] Added users.custom_status_text column');
}
if (!userColumns.includes('banner')) {
  db.prepare('ALTER TABLE users ADD COLUMN banner TEXT').run();
  pteroLog('[CatRealm] Added users.banner column');
}
if (!userColumns.includes('pronouns')) {
  db.prepare('ALTER TABLE users ADD COLUMN pronouns TEXT').run();
  pteroLog('[CatRealm] Added users.pronouns column (synced from central)');
}
if (!userColumns.includes('left_server')) {
  // 1 = voluntarily left (self-leave); distinguishes from kick/ban which leave it 0.
  // Row is kept so the member can rejoin with an invite later.
  db.prepare('ALTER TABLE users ADD COLUMN left_server INTEGER NOT NULL DEFAULT 0').run();
  pteroLog('[CatRealm] Added users.left_server column');
}
if (!userColumns.includes('is_bot')) {
  db.prepare('ALTER TABLE users ADD COLUMN is_bot INTEGER NOT NULL DEFAULT 0').run();
  pteroLog('[CatRealm] Added users.is_bot column');
}

// ── Bots ─────────────────────────────────────────────────────────────────────
db.exec(`
  CREATE TABLE IF NOT EXISTS bots (
    id               TEXT PRIMARY KEY,
    user_id          TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    kind             TEXT NOT NULL DEFAULT 'token' CHECK(kind IN ('token', 'plugin')),
    plugin_name      TEXT,
    token_hash       TEXT,
    token_preview    TEXT,
    requested_scopes TEXT NOT NULL DEFAULT '[]',
    enabled          INTEGER NOT NULL DEFAULT 1,
    created_by       TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at       INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at       INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS bot_commands (
    id          TEXT PRIMARY KEY,
    bot_id      TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    options     TEXT NOT NULL DEFAULT '[]',
    updated_at  INTEGER NOT NULL DEFAULT (unixepoch()),
    UNIQUE (bot_id, name)
  );

  CREATE TABLE IF NOT EXISTS bot_user_consents (
    bot_id     TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    decision   TEXT NOT NULL CHECK(decision IN ('allowed', 'denied')),
    scopes     TEXT NOT NULL DEFAULT '{}',
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (bot_id, user_id)
  );

  CREATE TABLE IF NOT EXISTS bot_dm_messages (
    id         TEXT PRIMARY KEY,
    bot_id     TEXT NOT NULL REFERENCES bots(id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sender     TEXT NOT NULL CHECK(sender IN ('bot', 'user')),
    content    TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    read       INTEGER NOT NULL DEFAULT 0
  );

  CREATE INDEX IF NOT EXISTS idx_bot_dm_conversation ON bot_dm_messages(user_id, bot_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_bot_dm_bot ON bot_dm_messages(bot_id, created_at);
`);

const botCommandColumns = db.prepare('PRAGMA table_info(bot_commands)').all().map((c) => c.name);
if (!botCommandColumns.includes('default_permission')) {
  db.prepare('ALTER TABLE bot_commands ADD COLUMN default_permission TEXT').run();
  pteroLog('[CatRealm] Added bot_commands.default_permission column');
}
if (!botCommandColumns.includes('command_type')) {
  db.prepare("ALTER TABLE bot_commands ADD COLUMN command_type TEXT NOT NULL DEFAULT 'chat'").run();
  db.prepare('ALTER TABLE bot_commands ADD COLUMN label TEXT').run();
  pteroLog('[CatRealm] Added bot_commands.command_type/label columns');
}

const webhookColumns = db.prepare('PRAGMA table_info(webhooks)').all().map((c) => c.name);
if (webhookColumns.length > 0) {
  if (!webhookColumns.includes('secret_encrypted')) {
    db.prepare("ALTER TABLE webhooks ADD COLUMN secret_encrypted TEXT NOT NULL DEFAULT ''").run();
    pteroLog('[CatRealm] Added webhooks.secret_encrypted column');
  }
  if (!webhookColumns.includes('enabled')) {
    db.prepare('ALTER TABLE webhooks ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1').run();
    pteroLog('[CatRealm] Added webhooks.enabled column');
  }
  if (!webhookColumns.includes('auth_mode')) {
    db.prepare("ALTER TABLE webhooks ADD COLUMN auth_mode TEXT NOT NULL DEFAULT 'secured'").run();
    pteroLog('[CatRealm] Added webhooks.auth_mode column');
  }
  if (!webhookColumns.includes('action_flags')) {
    db.prepare('ALTER TABLE webhooks ADD COLUMN action_flags TEXT').run();
    pteroLog('[CatRealm] Added webhooks.action_flags column');
  }
  if (!webhookColumns.includes('ip_lock_enabled')) {
    db.prepare('ALTER TABLE webhooks ADD COLUMN ip_lock_enabled INTEGER NOT NULL DEFAULT 0').run();
    pteroLog('[CatRealm] Added webhooks.ip_lock_enabled column');
  }
  if (!webhookColumns.includes('locked_ip')) {
    db.prepare('ALTER TABLE webhooks ADD COLUMN locked_ip TEXT').run();
    pteroLog('[CatRealm] Added webhooks.locked_ip column');
  }
  if (!webhookColumns.includes('last_delivery_at')) {
    db.prepare('ALTER TABLE webhooks ADD COLUMN last_delivery_at INTEGER').run();
    pteroLog('[CatRealm] Added webhooks.last_delivery_at column');
  }
  if (!webhookColumns.includes('last_delivery_status')) {
    db.prepare('ALTER TABLE webhooks ADD COLUMN last_delivery_status TEXT').run();
    pteroLog('[CatRealm] Added webhooks.last_delivery_status column');
  }
  if (!webhookColumns.includes('last_delivery_error')) {
    db.prepare('ALTER TABLE webhooks ADD COLUMN last_delivery_error TEXT').run();
    pteroLog('[CatRealm] Added webhooks.last_delivery_error column');
  }
}

const expressionColumns = db.prepare('PRAGMA table_info(expressions)').all().map((c) => c.name);
if (!expressionColumns.includes('variants_json')) {
  db.prepare('ALTER TABLE expressions ADD COLUMN variants_json TEXT').run();
  pteroLog('[CatRealm] Added expressions.variants_json column');
}

const messageColumns = db.prepare('PRAGMA table_info(messages)').all().map((c) => c.name);
if (!messageColumns.includes('attachment_url')) {
  db.prepare('ALTER TABLE messages ADD COLUMN attachment_url TEXT').run();
  pteroLog('[CatRealm] Added messages.attachment_url column');
}
if (!messageColumns.includes('attachment_type')) {
  db.prepare('ALTER TABLE messages ADD COLUMN attachment_type TEXT').run();
  pteroLog('[CatRealm] Added messages.attachment_type column');
}
if (!messageColumns.includes('attachment_size')) {
  db.prepare('ALTER TABLE messages ADD COLUMN attachment_size INTEGER').run();
  pteroLog('[CatRealm] Added messages.attachment_size column');
}
if (!messageColumns.includes('message_type')) {
  db.prepare("ALTER TABLE messages ADD COLUMN message_type TEXT NOT NULL DEFAULT 'user'").run();
  pteroLog('[CatRealm] Added messages.message_type column');
}
if (!messageColumns.includes('thread_id')) {
  db.prepare('ALTER TABLE messages ADD COLUMN thread_id TEXT').run();
  pteroLog('[CatRealm] Added messages.thread_id column');
}
db.prepare('CREATE INDEX IF NOT EXISTS idx_messages_thread_read ON messages(thread_id, created_at)').run();
if (!messageColumns.includes('reply_to_id')) {
  db.prepare('ALTER TABLE messages ADD COLUMN reply_to_id TEXT REFERENCES messages(id) ON DELETE SET NULL').run();
  pteroLog('[CatRealm] Added messages.reply_to_id column');
}
if (!messageColumns.includes('forward_from_id')) {
  db.prepare('ALTER TABLE messages ADD COLUMN forward_from_id TEXT').run();
  pteroLog('[CatRealm] Added messages.forward_from_id column');
}
if (!messageColumns.includes('forward_from_user')) {
  db.prepare('ALTER TABLE messages ADD COLUMN forward_from_user TEXT').run();
  pteroLog('[CatRealm] Added messages.forward_from_user column');
}
if (!messageColumns.includes('forward_from_channel')) {
  db.prepare('ALTER TABLE messages ADD COLUMN forward_from_channel TEXT').run();
  pteroLog('[CatRealm] Added messages.forward_from_channel column');
}
if (!messageColumns.includes('embeds_enabled')) {
  db.prepare("ALTER TABLE messages ADD COLUMN embeds_enabled INTEGER NOT NULL DEFAULT 1").run();
  pteroLog('[CatRealm] Added messages.embeds_enabled column');
}
if (!messageColumns.includes('interaction_meta')) {
  // JSON {command, invokerId, invokerName} when the message is a bot's reply
  // to a slash-command interaction.
  db.prepare('ALTER TABLE messages ADD COLUMN interaction_meta TEXT').run();
  pteroLog('[CatRealm] Added messages.interaction_meta column');
}

// Create indexes after columns exist
try {
  db.prepare('CREATE INDEX IF NOT EXISTS idx_messages_reply_to ON messages(reply_to_id)').run();
  db.prepare('CREATE INDEX IF NOT EXISTS idx_messages_forward_from ON messages(forward_from_id)').run();
  db.prepare('CREATE INDEX IF NOT EXISTS idx_display_name_overrides_user ON display_name_overrides(user_id)').run();
  db.prepare('CREATE INDEX IF NOT EXISTS idx_friend_nicknames_user ON friend_nicknames(user_id)').run();
  db.prepare('CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at DESC)').run();
} catch (err) {
  // Indexes may already exist, ignore
}

// Category colour override (see lib/categoryColor.js); null = automatic.
const categoryColumns = db.prepare('PRAGMA table_info(categories)').all().map((c) => c.name);
if (!categoryColumns.includes('color')) {
  db.prepare('ALTER TABLE categories ADD COLUMN color TEXT').run();
}

// Channel name colour set by staff; null = the normal colour.
const channelColorColumns = db.prepare('PRAGMA table_info(channels)').all().map((c) => c.name);
if (!channelColorColumns.includes('color')) {
  db.prepare('ALTER TABLE channels ADD COLUMN color TEXT').run();
}

const channelColumns = db.prepare('PRAGMA table_info(channels)').all().map((c) => c.name);
if (!channelColumns.includes('category_id')) {
  db.prepare('ALTER TABLE channels ADD COLUMN category_id TEXT').run();
  pteroLog('[CatRealm] Added channels.category_id column');
}

// ── Audit Log Migration ──────────────────────────────────────────────────────
// Rebuild audit_log: relax moderator_id NOT NULL (system/actor-less entries)
// and add target_type/channel_id. SQLite can't drop NOT NULL via ALTER TABLE,
// so rebuild the table; the notnull flag doubles as the "already migrated" guard.
const auditModeratorCol = db
  .prepare('PRAGMA table_info(audit_log)')
  .all()
  .find((c) => c.name === 'moderator_id');
if (auditModeratorCol && auditModeratorCol.notnull === 1) {
  db.pragma('foreign_keys = OFF');
  db.transaction(() => {
    db.exec(`
      CREATE TABLE audit_log_new (
        id          TEXT PRIMARY KEY,
        action_type TEXT NOT NULL,
        moderator_id TEXT REFERENCES users(id),
        target_id   TEXT,
        target_type TEXT,
        channel_id  TEXT,
        details     TEXT,
        created_at  INTEGER NOT NULL DEFAULT (unixepoch())
      );
      INSERT INTO audit_log_new (id, action_type, moderator_id, target_id, details, created_at)
        SELECT id, action_type, moderator_id, target_id, details, created_at FROM audit_log;
      DROP TABLE audit_log;
      ALTER TABLE audit_log_new RENAME TO audit_log;
    `);
  })();
  db.pragma('foreign_keys = ON');
  pteroLog('[CatRealm] Rebuilt audit_log table (nullable actor, target_type, channel_id)');
}
db.prepare('CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at DESC)').run();
db.prepare('CREATE INDEX IF NOT EXISTS idx_audit_log_action ON audit_log(action_type, created_at DESC)').run();
db.prepare('CREATE INDEX IF NOT EXISTS idx_audit_log_actor ON audit_log(moderator_id, created_at DESC)').run();
db.prepare('CREATE INDEX IF NOT EXISTS idx_audit_log_target ON audit_log(target_id, created_at DESC)').run();

const { ALL_PERMISSIONS, PERMISSIONS } = require('./permissions');
// Everyday member abilities, including voice and theater. Moderation and
// management stay with Admin. Only seeds new realms; existing roles keep
// whatever their admins configured.
const DEFAULT_MEMBER_PERMISSIONS = [
  'VIEW_CHANNELS', 'READ_CHAT_HISTORY', 'SEND_MESSAGES',
  'SEND_MESSAGES_IN_THREADS', 'SEND_MESSAGES_IN_POSTS', 'SEND_VOICE_MESSAGES',
  'CREATE_PUBLIC_THREADS', 'CREATE_POST_IN_FORUMS',
  'EMBED_LINKS', 'ATTACH_FILES', 'ADD_REACTIONS',
  'CONNECT_TO_VOICE', 'USE_VOICE_ACTIVITY', 'USE_PUSH_TO_TALK', 'CAMERA', 'SCREENSHARE',
  'CHANGE_SELF_NICKNAME',
].reduce((bits, name) => bits + PERMISSIONS[name], 0);
db.exec(`
  CREATE TABLE IF NOT EXISTS role_categories (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    position    INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL DEFAULT (unixepoch())
  )
`);
const roleColumns = db.prepare('PRAGMA table_info(roles)').all().map((c) => c.name);
const roleCount = db.prepare('SELECT COUNT(*) as c FROM roles').get().c;
if (roleCount === 0) {
  const { randomUUID } = require('crypto');
  const memberRoleId = randomUUID();
  const adminRoleId = randomUUID();
  db.prepare('INSERT INTO roles (id, name, permissions, position, is_default) VALUES (?, ?, ?, ?, ?)')
    .run(memberRoleId, 'Member', DEFAULT_MEMBER_PERMISSIONS, 0, 1);
  db.prepare('INSERT INTO roles (id, name, permissions, position, is_default) VALUES (?, ?, ?, ?, ?)')
    .run(adminRoleId, 'Admin', ALL_PERMISSIONS, 10, 0);
  pteroLog('[CatRealm] Seeded default roles');
}

const webhookUser = db.prepare('SELECT id FROM users WHERE username = ? LIMIT 1').get('__catrealm_webhook__');
if (!webhookUser) {
  const webhookUserId = crypto.randomUUID();
  const webhookPassword = bcrypt.hashSync(crypto.randomBytes(24).toString('hex'), 10);
  db.prepare(`
    INSERT INTO users (id, username, password, role, avatar, created_at, is_member, display_name)
    VALUES (?, ?, ?, 'admin', NULL, unixepoch(), 0, ?)
  `).run(webhookUserId, '__catrealm_webhook__', webhookPassword, 'Webhook');
  pteroLog('[CatRealm] Created hidden webhook system user');
} else {
  db.prepare('UPDATE users SET is_member = 0, display_name = ? WHERE id = ?').run('Webhook', webhookUser.id);
}

if (!roleColumns.includes('mentionable')) {
  db.prepare('ALTER TABLE roles ADD COLUMN mentionable INTEGER NOT NULL DEFAULT 0').run();
  pteroLog('[CatRealm] Added roles.mentionable column');
}
if (!roleColumns.includes('hoist')) {
  db.prepare('ALTER TABLE roles ADD COLUMN hoist INTEGER NOT NULL DEFAULT 0').run();
  pteroLog('[CatRealm] Added roles.hoist column');
}
if (!roleColumns.includes('icon')) {
  db.prepare('ALTER TABLE roles ADD COLUMN icon TEXT').run();
  pteroLog('[CatRealm] Added roles.icon column');
}
if (!roleColumns.includes('category_id')) {
  db.prepare('ALTER TABLE roles ADD COLUMN category_id TEXT').run();
  pteroLog('[CatRealm] Added roles.category_id column');
}
if (!roleColumns.includes('style_type')) {
  db.prepare("ALTER TABLE roles ADD COLUMN style_type TEXT DEFAULT 'solid'").run();
  pteroLog('[CatRealm] Added roles.style_type column');
}
if (!roleColumns.includes('style_colors')) {
  db.prepare('ALTER TABLE roles ADD COLUMN style_colors TEXT').run();
  pteroLog('[CatRealm] Added roles.style_colors column');
}
try {
  db.prepare('CREATE INDEX IF NOT EXISTS idx_roles_category_id ON roles(category_id)').run();
  db.prepare('CREATE INDEX IF NOT EXISTS idx_role_categories_position ON role_categories(position, name)').run();
} catch (_err) {
  // Ignore if index creation fails in legacy environments.
}

// Every member holds the default role, so it must rank lowest or it would win
// name color and role hierarchy for everyone. Renumber if it sits at/above any role.
{
  const roleRows = db.prepare('SELECT id, is_default, position FROM roles ORDER BY position DESC, name COLLATE NOCASE').all();
  const defaultRow = roleRows.find((r) => r.is_default);
  const others = roleRows.filter((r) => !r.is_default);
  if (defaultRow && others.some((r) => Number(r.position) <= Number(defaultRow.position))) {
    const setPos = db.prepare('UPDATE roles SET position = ? WHERE id = ?');
    db.transaction(() => {
      setPos.run(0, defaultRow.id);
      others.forEach((r, idx) => setPos.run(others.length - idx, r.id));
    })();
    pteroLog('[CatRealm] Normalized role positions (default role moved to bottom)');
  }
}

// Ensure all users have the default role
const defaultRole = db.prepare('SELECT id FROM roles WHERE is_default = 1').get();
if (defaultRole) {
  const usersWithout = db.prepare(`
    SELECT u.id FROM users u
    LEFT JOIN user_roles ur ON ur.user_id = u.id
    WHERE ur.role_id IS NULL
  `).all();
  for (const u of usersWithout) {
    db.prepare('INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)').run(u.id, defaultRole.id);
  }

  // Migrate legacy admin role to Admin role
  const adminRole = db.prepare('SELECT id FROM roles WHERE name = ?').get('Admin');
  if (adminRole) {
    const legacyAdmins = db.prepare(`SELECT id FROM users WHERE role = 'admin'`).all();
    for (const u of legacyAdmins) {
      db.prepare('INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)').run(u.id, adminRole.id);
    }
  }
}

// ── Seed: default channel + admin ─────────────────────────────────────────────
const { randomUUID } = require('crypto');

  const channelCount = db.prepare('SELECT COUNT(*) as c FROM channels').get().c;
  if (channelCount === 0) {
    db.prepare(`INSERT INTO channels (id, name, description, position) VALUES (?, ?, ?, ?)`)
      .run(randomUUID(), 'general', 'General chat', 0);
    pteroLog('[CatRealm] Created default #general channel');
  }

// Migrate legacy channel types to new type names
db.prepare(`UPDATE channels SET type = 'basic' WHERE type IN ('text', 'announcement')`).run();

// Add attachments JSON column to messages
if (!messageColumns.includes('attachments')) {
  db.prepare('ALTER TABLE messages ADD COLUMN attachments TEXT').run();
  pteroLog('[CatRealm] Added messages.attachments column');
}

// Add voice_expires_at column to messages
if (!messageColumns.includes('voice_expires_at')) {
  db.prepare('ALTER TABLE messages ADD COLUMN voice_expires_at INTEGER NULL').run();
  pteroLog('[CatRealm] Added messages.voice_expires_at column');
}

// Add forward_from_at column to messages (original timestamp for media-only forwards)
const messageColumnsV2 = db.prepare('PRAGMA table_info(messages)').all().map((c) => c.name);
if (!messageColumnsV2.includes('forward_from_at')) {
  db.prepare('ALTER TABLE messages ADD COLUMN forward_from_at INTEGER NULL').run();
  pteroLog('[CatRealm] Added messages.forward_from_at column');
}

const messageColumnsV3 = db.prepare('PRAGMA table_info(messages)').all().map((c) => c.name);
if (!messageColumnsV3.includes('scheduled_at')) {
  db.prepare('ALTER TABLE messages ADD COLUMN scheduled_at INTEGER NULL').run();
  db.prepare('CREATE INDEX IF NOT EXISTS idx_messages_scheduled ON messages(scheduled_at) WHERE scheduled_at IS NOT NULL').run();
  pteroLog('[CatRealm] Added messages.scheduled_at column');
}

// Add NSFW column to channels
const channelColumns2 = db.prepare('PRAGMA table_info(channels)').all().map((c) => c.name);
if (!channelColumns2.includes('nsfw')) {
  db.prepare('ALTER TABLE channels ADD COLUMN nsfw INTEGER NOT NULL DEFAULT 0').run();
  pteroLog('[CatRealm] Added channels.nsfw column');
}

const channelSettingsColumns = db.prepare('PRAGMA table_info(channel_settings)').all().map((c) => c.name);
if (!channelSettingsColumns.includes('voice_region_override')) {
  db.prepare('ALTER TABLE channel_settings ADD COLUMN voice_region_override TEXT').run();
}
if (!channelSettingsColumns.includes('default_framerate')) {
  db.prepare('ALTER TABLE channel_settings ADD COLUMN default_framerate INTEGER DEFAULT 60').run();
  pteroLog('[CatRealm] Added channel_settings.default_framerate column');
}
db.prepare(`UPDATE channel_settings SET video_quality_mode = '720p' WHERE video_quality_mode IS NULL OR video_quality_mode = 'auto'`).run();

const channelColumnsLayout = db.prepare('PRAGMA table_info(channels)').all().map((c) => c.name);
if (!channelColumnsLayout.includes('forum_layout')) {
  db.prepare("ALTER TABLE channels ADD COLUMN forum_layout TEXT NOT NULL DEFAULT 'user_choice'").run();
  pteroLog('[CatRealm] Added channels.forum_layout column');
}

const threadSettingsColumnsAll = db.prepare('PRAGMA table_info(thread_settings)').all().map((c) => c.name);
if (!threadSettingsColumnsAll.includes('cover_image')) {
  db.prepare('ALTER TABLE thread_settings ADD COLUMN cover_image TEXT').run();
  pteroLog('[CatRealm] Added thread_settings.cover_image column');
}

// Forum posts used to keep their creation time as "last activity" forever.
{
  const { backfillThreadActivity } = require('./threadActivity');
  const fixed = backfillThreadActivity(db);
  if (fixed > 0) pteroLog(`[CatRealm] Updated last activity on ${fixed} thread(s) from their newest message`);
}

// Seed default moderation settings
const modSettingsCount = db.prepare('SELECT COUNT(*) as c FROM moderation_settings').get().c;
if (modSettingsCount === 0) {
  db.prepare(`INSERT INTO moderation_settings (id, banned_words, default_slowmode, timeout_defaults) VALUES (?, ?, ?, ?)`)
    .run(1, '[]', 0, '{}');
  pteroLog('[CatRealm] Created default moderation settings');
}

// ── Theater tables ─────────────────────────────────────────────────────────────
db.exec(`
  CREATE TABLE IF NOT EXISTS theater_queue (
    id              TEXT PRIMARY KEY,
    channel_id      TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    added_by        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title           TEXT NOT NULL,
    source_url      TEXT NOT NULL,
    source_type     TEXT NOT NULL DEFAULT 'url' CHECK(source_type IN ('url', 'upload')),
    cached_path     TEXT,
    cache_status    TEXT NOT NULL DEFAULT 'pending' CHECK(cache_status IN ('pending', 'downloading', 'ready', 'error')),
    cache_progress  INTEGER NOT NULL DEFAULT 0,
    duration_seconds INTEGER,
    thumbnail_url   TEXT,
    votes           INTEGER NOT NULL DEFAULT 0,
    position        INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS theater_state (
    channel_id      TEXT PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE,
    current_item_id TEXT REFERENCES theater_queue(id) ON DELETE SET NULL,
    position_ms     INTEGER NOT NULL DEFAULT 0,
    duration_ms     INTEGER NOT NULL DEFAULT 0,
    playing         INTEGER NOT NULL DEFAULT 0,
    host_user_id    TEXT REFERENCES users(id) ON DELETE SET NULL,
    updated_at      INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS theater_skip_votes (
    channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    item_id    TEXT NOT NULL REFERENCES theater_queue(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (channel_id, user_id)
  );

  CREATE TABLE IF NOT EXISTS theater_queue_votes (
    queue_item_id TEXT NOT NULL REFERENCES theater_queue(id) ON DELETE CASCADE,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at    INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (queue_item_id, user_id)
  );

  CREATE TABLE IF NOT EXISTS theater_domain_allowlist (
    channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    domain     TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (channel_id, domain)
  );
`);

const theaterStateColumns = db.prepare('PRAGMA table_info(theater_state)').all().map((c) => c.name);
if (!theaterStateColumns.includes('duration_ms')) {
  db.prepare('ALTER TABLE theater_state ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0').run();
  pteroLog('[CatRealm] Added theater_state.duration_ms column');
}

// Add theater columns to channel_settings
const theaterSettingsCols = db.prepare('PRAGMA table_info(channel_settings)').all().map((c) => c.name);
if (!theaterSettingsCols.includes('theater_max_duration_seconds')) {
  db.prepare('ALTER TABLE channel_settings ADD COLUMN theater_max_duration_seconds INTEGER DEFAULT 14400').run();
  pteroLog('[CatRealm] Added channel_settings.theater_max_duration_seconds column');
}
if (!theaterSettingsCols.includes('theater_open_queuing')) {
  db.prepare('ALTER TABLE channel_settings ADD COLUMN theater_open_queuing INTEGER NOT NULL DEFAULT 1').run();
  pteroLog('[CatRealm] Added channel_settings.theater_open_queuing column');
}
if (!theaterSettingsCols.includes('theater_auto_advance')) {
  db.prepare('ALTER TABLE channel_settings ADD COLUMN theater_auto_advance INTEGER NOT NULL DEFAULT 1').run();
  pteroLog('[CatRealm] Added channel_settings.theater_auto_advance column');
}
if (!theaterSettingsCols.includes('theater_reactions_enabled')) {
  db.prepare('ALTER TABLE channel_settings ADD COLUMN theater_reactions_enabled INTEGER NOT NULL DEFAULT 0').run();
  pteroLog('[CatRealm] Added channel_settings.theater_reactions_enabled column');
}
if (!theaterSettingsCols.includes('theater_skip_voting_enabled')) {
  db.prepare('ALTER TABLE channel_settings ADD COLUMN theater_skip_voting_enabled INTEGER NOT NULL DEFAULT 0').run();
  pteroLog('[CatRealm] Added channel_settings.theater_skip_voting_enabled column');
}
if (!theaterSettingsCols.includes('theater_queue_voting_enabled')) {
  db.prepare('ALTER TABLE channel_settings ADD COLUMN theater_queue_voting_enabled INTEGER NOT NULL DEFAULT 0').run();
  pteroLog('[CatRealm] Added channel_settings.theater_queue_voting_enabled column');
}

// For existing theater channels that were created before open_queuing defaulted to 1,
// enable open queuing so server admins are not locked out of their own queue.
db.prepare(`
  UPDATE channel_settings SET theater_open_queuing = 1
  WHERE theater_open_queuing = 0
    AND channel_id IN (SELECT id FROM channels WHERE type = 'theater')
`).run();

// Create user_content_social_prefs table for Content & Social settings
db.exec(`
  CREATE TABLE IF NOT EXISTS user_content_social_prefs (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    preferences TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS import_tokens (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
  );

  CREATE TABLE IF NOT EXISTS safety_reports (
    id TEXT PRIMARY KEY,
    reporter_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    artifact_kind TEXT NOT NULL CHECK (artifact_kind IN ('image', 'link')),
    artifact_key TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_encrypted TEXT,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'confirmed', 'dismissed', 'escalated')),
    reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at INTEGER,
    review_note_encrypted TEXT,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    UNIQUE(reporter_user_id, channel_id, message_id, artifact_key)
  );
  CREATE INDEX IF NOT EXISTS idx_safety_reports_queue ON safety_reports(status, created_at);
  CREATE INDEX IF NOT EXISTS idx_safety_reports_subject ON safety_reports(subject_user_id, status, created_at);

  CREATE TABLE IF NOT EXISTS safety_report_events (
    id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL REFERENCES safety_reports(id) ON DELETE CASCADE,
    actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL,
    metadata_encrypted TEXT,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
  );
  CREATE INDEX IF NOT EXISTS idx_safety_report_events_report ON safety_report_events(report_id, created_at);

  CREATE TABLE IF NOT EXISTS safety_artifact_visibility (
    channel_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    artifact_key TEXT NOT NULL,
    viewer_user_id TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'reported' CHECK (state IN ('reported', 'quarantined', 'removed')),
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY(channel_id, message_id, artifact_key, viewer_user_id)
  );

  CREATE TABLE IF NOT EXISTS safety_restrictions (
    subject_user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'lifted')),
    reason TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    lifted_at INTEGER,
    lifted_by TEXT REFERENCES users(id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS safety_quarantined_uploads (
    upload_path TEXT PRIMARY KEY,
    report_id TEXT NOT NULL REFERENCES safety_reports(id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    artifact_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'cleared')),
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    cleared_at INTEGER
  );
`);

const ownerExists = db.prepare(`SELECT id FROM users WHERE role = 'owner' OR is_owner = 1`).get();
const tokenRow = db.prepare('SELECT token FROM admin_tokens').get();
if (!ownerExists && !tokenRow) {
  const token = crypto.randomBytes(16).toString('hex');
  db.prepare('INSERT INTO admin_tokens (token) VALUES (?)').run(token);
  pteroLog('╔══════════════════════════════════════════════════════════╗');
  pteroLog('║              OWNER SETUP TOKEN (one-time)               ║');
  pteroLog(`║  ${token}  ║`);
  pteroLog('║  Register an account, then use this token to claim owner ║');
  pteroLog('╚══════════════════════════════════════════════════════════╝');
} else if (!ownerExists && tokenRow) {
  pteroLog('╔══════════════════════════════════════════════════════════╗');
  pteroLog('║              OWNER SETUP TOKEN (unclaimed)              ║');
  pteroLog(`║  ${tokenRow.token}  ║`);
  pteroLog('║  Register an account, then use this token to claim owner ║');
  pteroLog('╚══════════════════════════════════════════════════════════╝');
}

// Backfill named grants and overwrite rules once, atomically. A failed decode
// aborts startup rather than silently changing access to a realm.
require('./permissionModel').migrate(db);
const unmappedPermissionCount = db.prepare('SELECT COUNT(*) AS count FROM permission_migration_unmapped').get().count;
if (unmappedPermissionCount) {
  pteroLog(`[CatRealm] ${unmappedPermissionCount} legacy permission values contain unmapped bits; retained in the database and excluded from grants`);
}

// Tracker and Board channels; needs the named permission tables above.
require('./channelItems').migrate(db);
require('./channelPolicy').migrate(db);

module.exports = db;
