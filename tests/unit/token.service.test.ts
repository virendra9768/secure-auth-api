import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as database from '../../src/config/database.js';
import { sessionRepository } from '../../src/repositories/session.repository.js';
import { userRepository } from '../../src/repositories/user.repository.js';
import { cryptoService } from '../../src/services/crypto.service.js';
import { tokenService } from '../../src/services/token.service.js';

describe('tokenService', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('enforces purpose separation between accessToken and tempToken', async () => {
    const accessToken = await tokenService.signAccessToken('user-1', 'a@example.com');
    const tempToken = await tokenService.signTemp2FAToken(
      'user-1',
      'challenge-1',
      'jti-1',
    );

    const verifiedAccess = await tokenService.verifyAccessToken(accessToken);
    expect(verifiedAccess.userId).toBe('user-1');

    const verifiedTemp = await tokenService.verifyTemp2FAToken(tempToken);
    expect(verifiedTemp.challengeId).toBe('challenge-1');

    await expect(tokenService.verifyAccessToken(tempToken)).rejects.toMatchObject({
      statusCode: 401,
    });
    await expect(tokenService.verifyTemp2FAToken(accessToken)).rejects.toMatchObject({
      statusCode: 401,
    });
  });

  it('rotates an active refresh token within the same family', async () => {
    const fakeConn = {} as never;
    vi.spyOn(database, 'withTransaction').mockImplementation(async (cb) => cb(fakeConn));

    const rawRefresh = 'raw-refresh-token-1';
    const tokenHash = cryptoService.hashToken(rawRefresh);

    vi.spyOn(sessionRepository, 'findByTokenHashForUpdate').mockResolvedValue({
      id: 'sess-1',
      userId: 'user-1',
      familyId: 'fam-1',
      tokenHash,
      replacedById: null,
      expiresAt: new Date(Date.now() + 60_000),
      revokedAt: null,
      revokeReason: null,
      ipAddress: '127.0.0.1',
      userAgent: 'vitest',
      createdAt: new Date(),
    });

    vi.spyOn(userRepository, 'findById').mockResolvedValue({
      id: 'user-1',
      email: 'alice@example.com',
      passwordHash: 'hash',
      totpEnabled: false,
      totpSecretEncrypted: null,
      totpPendingSecretEncrypted: null,
      totpLastUsedStep: null,
      totpVerifiedAt: null,
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    const markRotatedSpy = vi
      .spyOn(sessionRepository, 'markRotated')
      .mockResolvedValue(undefined);
    const createSpy = vi
      .spyOn(sessionRepository, 'create')
      .mockResolvedValue(undefined);

    const result = await tokenService.rotateRefreshToken(rawRefresh, {
      ipAddress: '127.0.0.1',
      userAgent: 'vitest',
    });

    expect(result.accessToken).toBeTruthy();
    expect(result.refreshToken).not.toBe(rawRefresh);
    expect(markRotatedSpy).toHaveBeenCalledTimes(1);
    expect(createSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: 'user-1',
        familyId: 'fam-1',
      }),
      fakeConn,
    );
  });

  it('revokes entire token family when an already-rotated refresh token is reused', async () => {
    const fakeConn = {} as never;
    vi.spyOn(database, 'withTransaction').mockImplementation(async (cb) => cb(fakeConn));

    vi.spyOn(sessionRepository, 'findByTokenHashForUpdate').mockResolvedValue({
      id: 'sess-1',
      userId: 'user-1',
      familyId: 'fam-compromised',
      tokenHash: 'hash',
      replacedById: 'sess-2',
      expiresAt: new Date(Date.now() + 60_000),
      revokedAt: new Date(),
      revokeReason: 'rotated',
      ipAddress: '127.0.0.1',
      userAgent: 'vitest',
      createdAt: new Date(),
    });

    const revokeFamilySpy = vi
      .spyOn(sessionRepository, 'revokeFamily')
      .mockResolvedValue(undefined);

    await expect(
      tokenService.rotateRefreshToken('replayed-token', {
        ipAddress: '127.0.0.1',
        userAgent: 'vitest',
      }),
    ).rejects.toMatchObject({
      statusCode: 401,
      code: 'REFRESH_TOKEN_REUSE_DETECTED',
    });

    expect(revokeFamilySpy).toHaveBeenCalledWith(
      'fam-compromised',
      'reuse_detected',
      fakeConn,
    );
  });
});
