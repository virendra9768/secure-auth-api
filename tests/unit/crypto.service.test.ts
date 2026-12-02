import { describe, expect, it } from 'vitest';
import { cryptoService } from '../../src/services/crypto.service.js';

describe('cryptoService', () => {
  it('hashes and verifies passwords with Argon2id', async () => {
    const password = 'Str0ng!Password#2026';
    const hash = await cryptoService.hashPassword(password);

    expect(hash.startsWith('$argon2id$')).toBe(true);
    expect(await cryptoService.verifyPassword(hash, password)).toBe(true);
    expect(await cryptoService.verifyPassword(hash, 'WrongPassword!123')).toBe(false);
  });

  it('encrypts and decrypts TOTP secrets with AES-256-GCM and detects tampering', () => {
    const secret = 'JBSWY3DPEHPK3PXP';
    const encrypted1 = cryptoService.encryptSecret(secret);
    const encrypted2 = cryptoService.encryptSecret(secret);

    expect(encrypted1).not.toBe(encrypted2); // unique random IV
    expect(cryptoService.decryptSecret(encrypted1)).toBe(secret);
    expect(cryptoService.decryptSecret(encrypted2)).toBe(secret);

    const parts = encrypted1.split(':');
    const tamperedCiphertext = `${parts[0]}:${parts[1]}:ff${parts[2]?.slice(2)}`;
    expect(() => cryptoService.decryptSecret(tamperedCiphertext)).toThrow();
  });

  it('generates opaque tokens and deterministic SHA-256 digests', () => {
    const tokenA = cryptoService.generateOpaqueToken();
    const tokenB = cryptoService.generateOpaqueToken();
    expect(tokenA).not.toBe(tokenB);

    const hashA = cryptoService.hashToken(tokenA);
    expect(hashA).toHaveLength(64);
    expect(cryptoService.hashToken(tokenA)).toBe(hashA);
  });

  it('normalizes backup codes when computing HMAC-SHA256 hashes', () => {
    const codes = cryptoService.generateBackupCodes(8);
    expect(codes).toHaveLength(8);
    const sample = codes[0]!;
    const compactLower = sample.replace(/-/g, '').toLowerCase();

    expect(cryptoService.hashBackupCode(sample)).toBe(
      cryptoService.hashBackupCode(compactLower),
    );
  });

  it('compares strings in constant time', () => {
    expect(cryptoService.timingSafeEqualStr('abc123', 'abc123')).toBe(true);
    expect(cryptoService.timingSafeEqualStr('abc123', 'abc124')).toBe(false);
    expect(cryptoService.timingSafeEqualStr('abc', 'abcd')).toBe(false);
  });
});
