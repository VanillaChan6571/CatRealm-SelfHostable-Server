const crypto = require('crypto');
const { authenticator } = require('otplib');

const totp = authenticator.clone();
totp.options = { window: 1 };
const PREFIX = 'local-totp:v1:';

function encryptionKey() {
  const value = process.env.LOCAL_TOTP_ENCRYPTION_KEY;
  if (!/^[a-f0-9]{64}$/i.test(value || '')) throw new Error('Local TOTP encryption key is unavailable');
  return Buffer.from(value, 'hex');
}

function encryptSecret(secret) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey(), iv);
  const ciphertext = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()]);
  return `${PREFIX}${iv.toString('base64url')}:${cipher.getAuthTag().toString('base64url')}:${ciphertext.toString('base64url')}`;
}

function decryptSecret(value) {
  if (typeof value !== 'string' || !value.startsWith(PREFIX)) throw new Error('Invalid local TOTP secret');
  const [iv, tag, ciphertext] = value.slice(PREFIX.length).split(':');
  if (!iv || !tag || !ciphertext) throw new Error('Invalid local TOTP secret');
  const decipher = crypto.createDecipheriv('aes-256-gcm', encryptionKey(), Buffer.from(iv, 'base64url'));
  decipher.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(ciphertext, 'base64url')), decipher.final()]).toString('utf8');
}

function generateSecret() {
  return totp.generateSecret();
}

function provisioningUri(username, realmName, secret) {
  return totp.keyuri(`${username} ${realmName}`, 'CatRealm - local', secret);
}

function matchingStep(code, secret) {
  if (typeof code !== 'string' || !/^[0-9]{6}$/.test(code)) return null;
  const delta = totp.checkDelta(code, secret);
  if (delta === null) return null;
  return Math.floor(Date.now() / 30000) + delta;
}

function generateRecoveryCodes() {
  return Array.from({ length: 8 }, () => crypto.randomBytes(16).toString('hex'));
}

function recoveryCodeHash(code) {
  return crypto.createHash('sha256').update(code.toLowerCase(), 'utf8').digest('hex');
}

module.exports = {
  encryptSecret, decryptSecret, generateSecret, provisioningUri, matchingStep,
  generateRecoveryCodes, recoveryCodeHash,
};
