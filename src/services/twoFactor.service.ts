import crypto from 'node:crypto';
import * as OTPAuth from 'otpauth';
import QRCode from 'qrcode';
import { withTransaction } from '../config/database.js';
import { env } from '../config/env.js';
import { backupCodeRepository } from '../repositories/backupCode.repository.js';
import { mfaChallengeRepository } from '../repositories/mfaChallenge.repository.js';
import { userRepository } from '../repositories/user.repository.js';
import type {
  RequestMetadata,
  Temp2FAAuth,
  TokenPair,
  UserProfileDTO,
  UserRecord,
} from '../types/auth.types.js';
import { AppError } from '../utils/AppError.js';
import { cryptoService } from './crypto.service.js';
import { tokenService } from './token.service.js';

const MAX_CHALLENGE_ATTEMPTS = 5;
const CHALLENGE_TTL_MS = 5 * 60 * 1000;

function buildTotpInstance(email: string, base32Secret: string): OTPAuth.TOTP {
  return new OTPAuth.TOTP({
    issuer: env.TOTP_ISSUER,
    label: email,
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(base32Secret),
  });
}

function getCurrentTotpStep(): number {
  return Math.floor(Date.now() / 30_000);
}

function toUserProfileDTO(user: UserRecord): UserProfileDTO {
  return {
    id: user.id,
    email: user.email,
    twoFactorEnabled: user.totpEnabled,
    twoFactorVerifiedAt: user.totpVerifiedAt ? user.totpVerifiedAt.toISOString() : null,
    createdAt: user.createdAt.toISOString(),
  };
}

type VerifyLoginOutcome =
  | { ok: true; tokens: TokenPair; user: UserProfileDTO }
  | { ok: false; statusCode: number; code: string; message: string };

export const twoFactorService = {
  async setup(userId: string): Promise<{ otpauthUri: string; qrCodeDataUrl: string }> {
    const user = await userRepository.findById(userId);
    if (!user) {
      throw AppError.notFound('User not found', 'USER_NOT_FOUND');
    }
    if (user.totpEnabled) {
      throw AppError.conflict(
        'Two-factor authentication is already enabled',
        '2FA_ALREADY_ENABLED',
      );
    }

    const secret = new OTPAuth.Secret({ size: 20 });
    const totp = buildTotpInstance(user.email, secret.base32);
    const otpauthUri = totp.toString();

    const encryptedPendingSecret = cryptoService.encryptSecret(secret.base32);
    await userRepository.savePendingTotpSecret(user.id, encryptedPendingSecret);

    const qrCodeDataUrl = await QRCode.toDataURL(otpauthUri);

    return {
      otpauthUri,
      qrCodeDataUrl,
    };
  },

  async verifySetup(
    userId: string,
    otp: string,
  ): Promise<{ enabled: true; backupCodes: string[] }> {
    return withTransaction(async (conn) => {
      const user = await userRepository.findByIdForUpdate(userId, conn);
      if (!user) {
        throw AppError.notFound('User not found', 'USER_NOT_FOUND');
      }
      if (user.totpEnabled) {
        throw AppError.conflict(
          'Two-factor authentication is already enabled',
          '2FA_ALREADY_ENABLED',
        );
      }
      if (!user.totpPendingSecretEncrypted) {
        throw AppError.badRequest(
          'Two-factor setup has not been initiated',
          '2FA_SETUP_NOT_INITIATED',
        );
      }

      const base32Secret = cryptoService.decryptSecret(user.totpPendingSecretEncrypted);
      const totp = buildTotpInstance(user.email, base32Secret);
      const delta = totp.validate({ token: otp, window: 1 });

      if (delta === null) {
        throw AppError.unauthorized('Invalid 2FA verification code', 'INVALID_OTP');
      }

      const activeStep = getCurrentTotpStep() + delta;
      await userRepository.enableTotp(
        {
          userId: user.id,
          encryptedSecret: user.totpPendingSecretEncrypted,
          lastUsedStep: activeStep,
        },
        conn,
      );

      const backupCodes = cryptoService.generateBackupCodes(8);
      const hashedBackupCodes = backupCodes.map((code) => ({
        id: crypto.randomUUID(),
        codeHash: cryptoService.hashBackupCode(code),
      }));

      await backupCodeRepository.replaceAllForUser(user.id, hashedBackupCodes, conn);

      return {
        enabled: true as const,
        backupCodes,
      };
    });
  },

  async createLoginChallenge(userId: string): Promise<string> {
    const challengeId = crypto.randomUUID();
    const jti = crypto.randomUUID();
    const tempToken = await tokenService.signTemp2FAToken(userId, challengeId, jti);
    const tokenHash = cryptoService.hashToken(tempToken);
    const expiresAt = new Date(Date.now() + CHALLENGE_TTL_MS);

    await mfaChallengeRepository.create({
      id: challengeId,
      userId,
      tokenHash,
      expiresAt,
    });

    return tempToken;
  },

  async verifyLogin(
    tempAuth: Temp2FAAuth,
    input: { otp?: string; backupCode?: string },
    meta: RequestMetadata,
  ): Promise<{ tokens: TokenPair; user: UserProfileDTO }> {
    const incomingTokenHash = cryptoService.hashToken(tempAuth.rawToken);

    const outcome = await withTransaction<VerifyLoginOutcome>(async (conn) => {
      const challenge = await mfaChallengeRepository.findByIdForUpdate(
        tempAuth.challengeId,
        conn,
      );

      if (
        !challenge ||
        challenge.userId !== tempAuth.userId ||
        !cryptoService.timingSafeEqualStr(challenge.tokenHash, incomingTokenHash)
      ) {
        return {
          ok: false,
          statusCode: 401,
          code: 'INVALID_TEMP_TOKEN',
          message: 'Invalid 2FA challenge',
        };
      }

      if (challenge.consumedAt !== null) {
        return {
          ok: false,
          statusCode: 401,
          code: 'TEMP_TOKEN_CONSUMED',
          message: '2FA challenge has already been consumed',
        };
      }

      if (challenge.expiresAt.getTime() <= Date.now()) {
        return {
          ok: false,
          statusCode: 401,
          code: 'TEMP_TOKEN_EXPIRED',
          message: '2FA challenge has expired',
        };
      }

      if (challenge.attempts >= MAX_CHALLENGE_ATTEMPTS) {
        return {
          ok: false,
          statusCode: 429,
          code: 'MFA_MAX_ATTEMPTS_EXCEEDED',
          message: 'Maximum 2FA verification attempts exceeded. Please log in again.',
        };
      }

      const user = await userRepository.findByIdForUpdate(tempAuth.userId, conn);
      if (!user || !user.totpEnabled || !user.totpSecretEncrypted) {
        return {
          ok: false,
          statusCode: 401,
          code: '2FA_NOT_ENABLED',
          message: 'Two-factor authentication is not enabled for this user',
        };
      }

      if (input.otp) {
        const base32Secret = cryptoService.decryptSecret(user.totpSecretEncrypted);
        const totp = buildTotpInstance(user.email, base32Secret);
        const delta = totp.validate({ token: input.otp, window: 1 });

        if (delta === null) {
          await mfaChallengeRepository.incrementAttempts(challenge.id, conn);
          return {
            ok: false,
            statusCode: 401,
            code: 'INVALID_OTP',
            message: 'Invalid 2FA verification code',
          };
        }

        const matchedStep = getCurrentTotpStep() + delta;
        if (user.totpLastUsedStep !== null && matchedStep <= user.totpLastUsedStep) {
          await mfaChallengeRepository.incrementAttempts(challenge.id, conn);
          return {
            ok: false,
            statusCode: 401,
            code: 'OTP_REPLAY_DETECTED',
            message: 'This OTP code has already been used. Wait for the next code.',
          };
        }

        await userRepository.updateTotpLastUsedStep(user.id, matchedStep, conn);
      } else if (input.backupCode) {
        const candidateHash = cryptoService.hashBackupCode(input.backupCode);
        const unusedCodes = await backupCodeRepository.findUnusedForUserForUpdate(
          user.id,
          conn,
        );
        const matched = unusedCodes.find((record) =>
          cryptoService.timingSafeEqualStr(record.codeHash, candidateHash),
        );

        if (!matched) {
          await mfaChallengeRepository.incrementAttempts(challenge.id, conn);
          return {
            ok: false,
            statusCode: 401,
            code: 'INVALID_BACKUP_CODE',
            message: 'Invalid backup recovery code',
          };
        }

        await backupCodeRepository.markUsed(matched.id, conn);
      } else {
        return {
          ok: false,
          statusCode: 400,
          code: 'MISSING_2FA_CODE',
          message: 'An OTP or backup code is required',
        };
      }

      const consumed = await mfaChallengeRepository.markConsumed(challenge.id, conn);
      if (!consumed) {
        return {
          ok: false,
          statusCode: 401,
          code: 'TEMP_TOKEN_CONSUMED',
          message: '2FA challenge has already been consumed',
        };
      }

      const tokens = await tokenService.issueSessionTokens(user, meta, conn);
      return {
        ok: true,
        tokens,
        user: toUserProfileDTO(user),
      };
    });

    if (!outcome.ok) {
      throw new AppError(outcome.message, outcome.statusCode, outcome.code);
    }

    return {
      tokens: outcome.tokens,
      user: outcome.user,
    };
  },

  async disable(userId: string, password: string, otp: string): Promise<void> {
    await withTransaction(async (conn) => {
      const user = await userRepository.findByIdForUpdate(userId, conn);
      if (!user) {
        throw AppError.notFound('User not found', 'USER_NOT_FOUND');
      }

      const validPassword = await cryptoService.verifyPassword(user.passwordHash, password);
      if (!validPassword) {
        throw AppError.unauthorized('Invalid password', 'INVALID_CREDENTIALS');
      }

      if (!user.totpEnabled || !user.totpSecretEncrypted) {
        throw AppError.badRequest(
          'Two-factor authentication is not enabled',
          '2FA_NOT_ENABLED',
        );
      }

      const base32Secret = cryptoService.decryptSecret(user.totpSecretEncrypted);
      const totp = buildTotpInstance(user.email, base32Secret);
      const delta = totp.validate({ token: otp, window: 1 });

      if (delta === null) {
        throw AppError.unauthorized('Invalid 2FA verification code', 'INVALID_OTP');
      }

      const matchedStep = getCurrentTotpStep() + delta;
      if (user.totpLastUsedStep !== null && matchedStep <= user.totpLastUsedStep) {
        throw AppError.unauthorized(
          'This OTP code has already been used. Wait for the next code.',
          'OTP_REPLAY_DETECTED',
        );
      }

      await userRepository.disableTotp(user.id, conn);
      await backupCodeRepository.deleteAllForUser(user.id, conn);
      await mfaChallengeRepository.invalidateAllForUser(user.id, conn);
    });
  },
};
