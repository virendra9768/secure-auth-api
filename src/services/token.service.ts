import crypto from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';
import { withTransaction, type DbExecutor } from '../config/database.js';
import { env } from '../config/env.js';
import { logger } from '../config/logger.js';
import { sessionRepository } from '../repositories/session.repository.js';
import { userRepository } from '../repositories/user.repository.js';
import type {
  AuthenticatedUser,
  RequestMetadata,
  Temp2FAAuth,
  TokenPair,
  UserRecord,
} from '../types/auth.types.js';
import { AppError } from '../utils/AppError.js';
import { cryptoService } from './crypto.service.js';

const encoder = new TextEncoder();

function getAccessSecret(): Uint8Array {
  return encoder.encode(env.JWT_ACCESS_SECRET);
}

function getTempSecret(): Uint8Array {
  return encoder.encode(env.JWT_TEMP_SECRET);
}

function getRefreshTokenExpiryDate(): Date {
  return new Date(Date.now() + env.REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000);
}

type RotationOutcome =
  | { ok: true; tokens: TokenPair }
  | { ok: false; code: string; message: string };

export const tokenService = {
  async signAccessToken(userId: string, email: string): Promise<string> {
    const jti = crypto.randomUUID();
    return new SignJWT({ email, purpose: 'access' })
      .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
      .setIssuer(env.JWT_ISSUER)
      .setAudience(env.JWT_AUDIENCE)
      .setSubject(userId)
      .setJti(jti)
      .setIssuedAt()
      .setExpirationTime(env.JWT_ACCESS_TTL)
      .sign(getAccessSecret());
  },

  async verifyAccessToken(token: string): Promise<AuthenticatedUser> {
    try {
      const { payload } = await jwtVerify(token, getAccessSecret(), {
        issuer: env.JWT_ISSUER,
        audience: env.JWT_AUDIENCE,
        algorithms: ['HS256'],
      });

      if (
        payload.purpose !== 'access' ||
        typeof payload.sub !== 'string' ||
        typeof payload.email !== 'string' ||
        typeof payload.jti !== 'string'
      ) {
        throw AppError.unauthorized('Invalid access token claims', 'INVALID_ACCESS_TOKEN');
      }

      return {
        userId: payload.sub,
        email: payload.email,
        jti: payload.jti,
      };
    } catch (error) {
      if (error instanceof AppError) {
        throw error;
      }
      throw AppError.unauthorized('Invalid or expired access token', 'INVALID_ACCESS_TOKEN');
    }
  },

  async signTemp2FAToken(
    userId: string,
    challengeId: string,
    jti: string,
  ): Promise<string> {
    return new SignJWT({ challengeId, purpose: '2fa_login' })
      .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
      .setIssuer(env.JWT_ISSUER)
      .setAudience(env.JWT_AUDIENCE)
      .setSubject(userId)
      .setJti(jti)
      .setIssuedAt()
      .setExpirationTime(env.JWT_TEMP_TTL)
      .sign(getTempSecret());
  },

  async verifyTemp2FAToken(token: string): Promise<Temp2FAAuth> {
    try {
      const { payload } = await jwtVerify(token, getTempSecret(), {
        issuer: env.JWT_ISSUER,
        audience: env.JWT_AUDIENCE,
        algorithms: ['HS256'],
      });

      if (
        payload.purpose !== '2fa_login' ||
        typeof payload.sub !== 'string' ||
        typeof payload.challengeId !== 'string' ||
        typeof payload.jti !== 'string'
      ) {
        throw AppError.unauthorized('Invalid 2FA token claims', 'INVALID_TEMP_TOKEN');
      }

      return {
        userId: payload.sub,
        challengeId: payload.challengeId,
        jti: payload.jti,
        rawToken: token,
      };
    } catch (error) {
      if (error instanceof AppError) {
        throw error;
      }
      throw AppError.unauthorized('Invalid or expired 2FA token', 'INVALID_TEMP_TOKEN');
    }
  },

  async issueSessionTokens(
    user: Pick<UserRecord, 'id' | 'email'>,
    meta: RequestMetadata,
    db?: DbExecutor,
  ): Promise<TokenPair> {
    const accessToken = await this.signAccessToken(user.id, user.email);
    const refreshToken = cryptoService.generateOpaqueToken(48);
    const tokenHash = cryptoService.hashToken(refreshToken);
    const refreshTokenExpiresAt = getRefreshTokenExpiryDate();

    await sessionRepository.create(
      {
        id: crypto.randomUUID(),
        userId: user.id,
        familyId: crypto.randomUUID(),
        tokenHash,
        expiresAt: refreshTokenExpiresAt,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
      },
      db,
    );

    return {
      accessToken,
      refreshToken,
      refreshTokenExpiresAt,
    };
  },

  /**
   * Rotates a refresh token within an atomic MySQL transaction.
   * If an already-rotated token is presented (reuse detected), revokes the
   * entire token family and commits the revocation before returning 401.
   */
  async rotateRefreshToken(
    rawRefreshToken: string,
    meta: RequestMetadata,
  ): Promise<TokenPair> {
    const incomingHash = cryptoService.hashToken(rawRefreshToken);

    const outcome = await withTransaction<RotationOutcome>(async (conn) => {
      const existing = await sessionRepository.findByTokenHashForUpdate(incomingHash, conn);
      if (!existing) {
        return {
          ok: false,
          code: 'INVALID_REFRESH_TOKEN',
          message: 'Invalid refresh token',
        };
      }

      if (existing.revokedAt !== null) {
        if (existing.revokeReason === 'rotated') {
          logger.warn(
            { userId: existing.userId, familyId: existing.familyId },
            'Refresh token reuse detected; revoking entire token family',
          );
          await sessionRepository.revokeFamily(existing.familyId, 'reuse_detected', conn);
          return {
            ok: false,
            code: 'REFRESH_TOKEN_REUSE_DETECTED',
            message: 'Refresh token reuse detected. Session has been revoked.',
          };
        }

        return {
          ok: false,
          code: 'REFRESH_TOKEN_REVOKED',
          message: 'Refresh token has been revoked',
        };
      }

      if (existing.expiresAt.getTime() <= Date.now()) {
        await sessionRepository.revokeById(existing.id, 'expired', conn);
        return {
          ok: false,
          code: 'REFRESH_TOKEN_EXPIRED',
          message: 'Refresh token has expired',
        };
      }

      const user = await userRepository.findById(existing.userId, conn);
      if (!user) {
        await sessionRepository.revokeById(existing.id, 'logout', conn);
        return {
          ok: false,
          code: 'INVALID_REFRESH_TOKEN',
          message: 'User account no longer exists',
        };
      }

      const newSessionId = crypto.randomUUID();
      const newRefreshToken = cryptoService.generateOpaqueToken(48);
      const newTokenHash = cryptoService.hashToken(newRefreshToken);
      const newExpiresAt = getRefreshTokenExpiryDate();

      await sessionRepository.markRotated(existing.id, newSessionId, conn);
      await sessionRepository.create(
        {
          id: newSessionId,
          userId: user.id,
          familyId: existing.familyId,
          tokenHash: newTokenHash,
          expiresAt: newExpiresAt,
          ipAddress: meta.ipAddress,
          userAgent: meta.userAgent,
        },
        conn,
      );

      const accessToken = await this.signAccessToken(user.id, user.email);

      return {
        ok: true,
        tokens: {
          accessToken,
          refreshToken: newRefreshToken,
          refreshTokenExpiresAt: newExpiresAt,
        },
      };
    });

    if (!outcome.ok) {
      throw AppError.unauthorized(outcome.message, outcome.code);
    }

    return outcome.tokens;
  },

  async revokeSessionByToken(rawRefreshToken: string): Promise<void> {
    const tokenHash = cryptoService.hashToken(rawRefreshToken);
    await sessionRepository.revokeByTokenHash(tokenHash, 'logout');
  },

  async revokeAllUserSessions(userId: string): Promise<number> {
    return sessionRepository.revokeAllForUser(userId, 'logout_all');
  },
};
