const crypto = require('crypto');

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH_BYTES = 12;

/**
 * Resolves the 32-byte AES-256 encryption key from process.env.ENCRYPTION_KEY.
 * Supports 64-character hex (recommended), 32-byte base64, or raw 32-byte UTF-8.
 */
function getEncryptionKey(rawKey = process.env.ENCRYPTION_KEY) {
  if (!rawKey || typeof rawKey !== 'string') {
    throw new Error('ENCRYPTION_KEY environment variable is not set.');
  }

  const trimmed = rawKey.trim();

  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }

  const fromBase64 = Buffer.from(trimmed, 'base64');
  if (fromBase64.length === 32 && fromBase64.toString('base64') === trimmed) {
    return fromBase64;
  }

  const fromUtf8 = Buffer.from(trimmed, 'utf8');
  if (fromUtf8.length === 32) {
    return fromUtf8;
  }

  throw new Error(
    'ENCRYPTION_KEY must represent exactly 32 bytes (64 hex characters recommended).'
  );
}

/**
 * Encrypts plaintext using AES-256-GCM.
 */
function encryptSecret(plaintext, rawKey) {
  if (typeof plaintext !== 'string' || plaintext.length === 0) {
    throw new Error('Secret text must be a non-empty string.');
  }

  const key = getEncryptionKey(rawKey);
  const iv = crypto.randomBytes(IV_LENGTH_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);

  const encrypted = Buffer.concat([
    cipher.update(plaintext, 'utf8'),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  return {
    encryptedSecret: encrypted.toString('hex'),
    iv: iv.toString('hex'),
    authTag: authTag.toString('hex'),
  };
}

/**
 * Decrypts AES-256-GCM ciphertext using stored IV and authentication tag.
 */
function decryptSecret({ encryptedSecret, iv, authTag }, rawKey) {
  const key = getEncryptionKey(rawKey);
  const decipher = crypto.createDecipheriv(
    ALGORITHM,
    key,
    Buffer.from(iv, 'hex')
  );
  decipher.setAuthTag(Buffer.from(authTag, 'hex'));

  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(encryptedSecret, 'hex')),
    decipher.final(),
  ]);

  return decrypted.toString('utf8');
}

/**
 * Generates a cryptographically strong 32-byte hex invite token (64 hex chars).
 */
function generateInviteToken() {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * Constant-time string comparison using SHA-256 digests so length differences
 * never leak timing information or throw in timingSafeEqual.
 */
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const hashA = crypto.createHash('sha256').update(a).digest();
  const hashB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

/**
 * Creates a message-scoped HMAC token authorizing the unlocked recipient to burn/delete.
 */
function createBurnToken(id, recipientEmail, rawKey) {
  const key = getEncryptionKey(rawKey);
  return crypto
    .createHmac('sha256', key)
    .update(`burn:${String(id)}:${String(recipientEmail).trim().toLowerCase()}`)
    .digest('hex');
}

function verifyBurnToken(token, id, recipientEmail, rawKey) {
  if (!token || typeof token !== 'string') {
    return false;
  }
  const expected = createBurnToken(id, recipientEmail, rawKey);
  return safeEqual(token, expected);
}

module.exports = {
  getEncryptionKey,
  encryptSecret,
  decryptSecret,
  generateInviteToken,
  safeEqual,
  createBurnToken,
  verifyBurnToken,
};
