import crypto from 'node:crypto';
import argon2 from 'argon2';
import { env } from '../config/env.js';
import { AppError } from '../utils/AppError.js';

const ARGON2_OPTIONS: argon2.Options = {
  type: argon2.argon2id,
  memoryCost: 65536, // 64 MiB
  timeCost: 3,
  parallelism: 1,
};

// Precomputed valid Argon2id hash used to equalize response timing when an
// email does not exist during login or already exists during registration.
const DUMMY_ARGON2_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$c2VjdXJlLWF1dGgtZHVtbXk$Y7dG2U4rB9H3n6L1pQ5tW8zX0aC4eF7jK2mN5pR8sV0';

const AES_ALGORITHM = 'aes-256-gcm';
const IV_LENGTH_BYTES = 12;
const AUTH_TAG_LENGTH_BYTES = 16;

function getEncryptionKey(): Buffer {
  return Buffer.from(env.TOTP_ENCRYPTION_KEY, 'hex');
}

export const cryptoService = {
  async hashPassword(password: string): Promise<string> {
    return argon2.hash(password, ARGON2_OPTIONS);
  },

  async verifyPassword(hash: string, candidate: string): Promise<boolean> {
    try {
      return await argon2.verify(hash, candidate);
    } catch {
      return false;
    }
  },

  /**
   * Executes an Argon2id computation/verification against a dummy hash to
   * prevent timing side-channels from leaking account existence.
   */
  async burnPasswordTime(candidate: string): Promise<void> {
    await this.verifyPassword(DUMMY_ARGON2_HASH, candidate);
  },

  /**
   * Generates a cryptographically strong opaque token (384 bits of entropy).
   */
  generateOpaqueToken(byteLength = 48): string {
    return crypto.randomBytes(byteLength).toString('base64url');
  },

  /**
   * Deterministic SHA-256 hex digest for storing high-entropy tokens in MySQL.
   */
  hashToken(rawToken: string): string {
    return crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
  },

  /**
   * Keyed HMAC-SHA256 for backup recovery codes.
   */
  hashBackupCode(code: string): string {
    const normalized = code.trim().toUpperCase().replace(/-/g, '');
    return crypto
      .createHmac('sha256', env.BACKUP_CODE_PEPPER)
      .update(normalized, 'utf8')
      .digest('hex');
  },

  /**
   * Generates human-readable single-use backup codes (e.g., "A1B2-C3D4-E5F6").
   */
  generateBackupCodes(count = 8): string[] {
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const codes: string[] = [];
    for (let i = 0; i < count; i++) {
      const bytes = crypto.randomBytes(12);
      let raw = '';
      for (const b of bytes) {
        raw += alphabet[b % alphabet.length];
      }
      codes.push(`${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`);
    }
    return codes;
  },

  /**
   * Timing-safe comparison for equal-length or arbitrary UTF-8 strings.
   */
  timingSafeEqualStr(a: string, b: string): boolean {
    const aBuf = Buffer.from(a, 'utf8');
    const bBuf = Buffer.from(b, 'utf8');
    if (aBuf.length !== bBuf.length) {
      return false;
    }
    return crypto.timingSafeEqual(aBuf, bBuf);
  },

  /**
   * Encrypts a TOTP secret using AES-256-GCM with a random 96-bit IV.
   * Format: <ivHex>:<authTagHex>:<ciphertextHex>
   */
  encryptSecret(plaintext: string): string {
    const key = getEncryptionKey();
    const iv = crypto.randomBytes(IV_LENGTH_BYTES);
    const cipher = crypto.createCipheriv(AES_ALGORITHM, key, iv, {
      authTagLength: AUTH_TAG_LENGTH_BYTES,
    });
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
  },

  /**
   * Decrypts an AES-256-GCM encrypted TOTP secret and verifies authenticity.
   */
  decryptSecret(payload: string): string {
    const parts = payload.split(':');
    if (parts.length !== 3) {
      throw new AppError('Invalid encrypted secret format', 500, 'CRYPTO_ERROR');
    }
    const [ivHex, authTagHex, ciphertextHex] = parts as [string, string, string];
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    const ciphertext = Buffer.from(ciphertextHex, 'hex');

    if (iv.length !== IV_LENGTH_BYTES || authTag.length !== AUTH_TAG_LENGTH_BYTES) {
      throw new AppError('Corrupted encrypted secret parameters', 500, 'CRYPTO_ERROR');
    }

    const key = getEncryptionKey();
    const decipher = crypto.createDecipheriv(AES_ALGORITHM, key, iv, {
      authTagLength: AUTH_TAG_LENGTH_BYTES,
    });
    decipher.setAuthTag(authTag);

    try {
      const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      return decrypted.toString('utf8');
    } catch {
      throw new AppError('Failed to decrypt TOTP secret', 500, 'CRYPTO_ERROR');
    }
  },
};
