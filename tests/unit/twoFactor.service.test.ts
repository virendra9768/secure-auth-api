import * as OTPAuth from 'otpauth';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as database from '../../src/config/database.js';
import { backupCodeRepository } from '../../src/repositories/backupCode.repository.js';
import { mfaChallengeRepository } from '../../src/repositories/mfaChallenge.repository.js';
import { sessionRepository } from '../../src/repositories/session.repository.js';
import { userRepository } from '../../src/repositories/user.repository.js';
import { cryptoService } from '../../src/services/crypto.service.js';
import { twoFactorService } from '../../src/services/twoFactor.service.js';

describe('twoFactorService', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('sets up pending TOTP secret, verifies setup, and generates 8 backup codes', async () => {
    const fakeConn = {} as never;
    vi.spyOn(database, 'withTransaction').mockImplementation(async (cb) => cb(fakeConn));

    let storedPendingEncrypted = '';
    const baseUser = {
      id: 'user-2fa-1',
      email: 'user1@example.com',
      passwordHash: 'hash',
      totpEnabled: false,
      totpSecretEncrypted: null,
      totpPendingSecretEncrypted: null as string | null,
      totpLastUsedStep: null,
      totpVerifiedAt: null,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    vi.spyOn(userRepository, 'findById').mockResolvedValue(baseUser);
    vi.spyOn(userRepository, 'savePendingTotpSecret').mockImplementation(
      async (_userId, encrypted) => {
        storedPendingEncrypted = encrypted;
      },
    );

    const setupResult = await twoFactorService.setup('user-2fa-1');
    expect(setupResult.otpauthUri).toContain('otpauth://totp/');
    expect(setupResult.qrCodeDataUrl).toContain('data:image/png;base64,');
    expect(storedPendingEncrypted).toBeTruthy();

    vi.spyOn(userRepository, 'findByIdForUpdate').mockResolvedValue({
      ...baseUser,
      totpPendingSecretEncrypted: storedPendingEncrypted,
    });
    const enableSpy = vi
      .spyOn(userRepository, 'enableTotp')
      .mockResolvedValue(undefined);
    const backupSpy = vi
      .spyOn(backupCodeRepository, 'replaceAllForUser')
      .mockResolvedValue(undefined);

    const totp = OTPAuth.URI.parse(setupResult.otpauthUri) as OTPAuth.TOTP;
    const validOtp = totp.generate();

    const verifyResult = await twoFactorService.verifySetup('user-2fa-1', validOtp);
    expect(verifyResult.enabled).toBe(true);
    expect(verifyResult.backupCodes).toHaveLength(8);
    expect(enableSpy).toHaveBeenCalledTimes(1);
    expect(backupSpy).toHaveBeenCalledTimes(1);
  });

  it('consumes tempToken once on verifyLogin and rejects replay or invalid OTP', async () => {
    const fakeConn = {} as never;
    vi.spyOn(database, 'withTransaction').mockImplementation(async (cb) => cb(fakeConn));

    const secret = new OTPAuth.Secret({ size: 20 });
    const totp = new OTPAuth.TOTP({
      issuer: 'SecureAuthAPI',
      label: 'user1@example.com',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
      secret,
    });

    const encryptedSecret = cryptoService.encryptSecret(secret.base32);
    const rawTempToken = 'signed-temp-token';
    const tokenHash = cryptoService.hashToken(rawTempToken);

    vi.spyOn(mfaChallengeRepository, 'findByIdForUpdate').mockResolvedValue({
      id: 'chal-1',
      userId: 'user-1',
      tokenHash,
      attempts: 0,
      expiresAt: new Date(Date.now() + 60_000),
      consumedAt: null,
      createdAt: new Date(),
    });

    vi.spyOn(userRepository, 'findByIdForUpdate').mockResolvedValue({
      id: 'user-1',
      email: 'user1@example.com',
      passwordHash: 'hash',
      totpEnabled: true,
      totpSecretEncrypted: encryptedSecret,
      totpPendingSecretEncrypted: null,
      totpLastUsedStep: null,
      totpVerifiedAt: new Date(),
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    const incSpy = vi
      .spyOn(mfaChallengeRepository, 'incrementAttempts')
      .mockResolvedValue(undefined);

    await expect(
      twoFactorService.verifyLogin(
        {
          userId: 'user-1',
          challengeId: 'chal-1',
          jti: 'jti-1',
          rawToken: rawTempToken,
        },
        { otp: '000000' },
        { ipAddress: '127.0.0.1', userAgent: 'vitest' },
      ),
    ).rejects.toMatchObject({ statusCode: 401, code: 'INVALID_OTP' });
    expect(incSpy).toHaveBeenCalledTimes(1);

    vi.spyOn(userRepository, 'updateTotpLastUsedStep').mockResolvedValue(undefined);
    const markConsumedSpy = vi
      .spyOn(mfaChallengeRepository, 'markConsumed')
      .mockResolvedValue(true);
    vi.spyOn(sessionRepository, 'create').mockResolvedValue(undefined);

    const loginResult = await twoFactorService.verifyLogin(
      {
        userId: 'user-1',
        challengeId: 'chal-1',
        jti: 'jti-1',
        rawToken: rawTempToken,
      },
      { otp: totp.generate() },
      { ipAddress: '127.0.0.1', userAgent: 'vitest' },
    );

    expect(loginResult.tokens.accessToken).toBeTruthy();
    expect(loginResult.tokens.refreshToken).toBeTruthy();
    expect(markConsumedSpy).toHaveBeenCalledWith('chal-1', fakeConn);
  });
});
