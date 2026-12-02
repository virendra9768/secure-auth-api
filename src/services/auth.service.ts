import crypto from 'node:crypto';
import { userRepository } from '../repositories/user.repository.js';
import type {
  RequestMetadata,
  TokenPair,
  UserProfileDTO,
  UserRecord,
} from '../types/auth.types.js';
import { AppError } from '../utils/AppError.js';
import { cryptoService } from './crypto.service.js';
import { tokenService } from './token.service.js';
import { twoFactorService } from './twoFactor.service.js';

function toUserProfileDTO(user: UserRecord): UserProfileDTO {
  return {
    id: user.id,
    email: user.email,
    twoFactorEnabled: user.totpEnabled,
    twoFactorVerifiedAt: user.totpVerifiedAt ? user.totpVerifiedAt.toISOString() : null,
    createdAt: user.createdAt.toISOString(),
  };
}

export type LoginResult =
  | {
      requires2FA: false;
      accessToken: string;
      refreshToken: string;
      refreshTokenExpiresAt: Date;
      user: UserProfileDTO;
    }
  | {
      requires2FA: true;
      tempToken: string;
    };

export const authService = {
  /**
   * Registers a user while preventing email enumeration via generic responses
   * and constant-time Argon2id work on duplicate emails.
   */
  async register(email: string, password: string): Promise<void> {
    const existing = await userRepository.findByEmail(email);
    if (existing) {
      await cryptoService.burnPasswordTime(password);
      return;
    }

    const passwordHash = await cryptoService.hashPassword(password);
    const id = crypto.randomUUID();

    try {
      await userRepository.create({ id, email, passwordHash });
    } catch (error) {
      // Handle race condition on concurrent registrations with the same email
      if (
        typeof error === 'object' &&
        error !== null &&
        'code' in error &&
        (error as { code?: string }).code === 'ER_DUP_ENTRY'
      ) {
        return;
      }
      throw error;
    }
  },

  async login(
    email: string,
    password: string,
    meta: RequestMetadata,
  ): Promise<LoginResult> {
    const user = await userRepository.findByEmail(email);

    if (!user) {
      await cryptoService.burnPasswordTime(password);
      throw AppError.unauthorized('Invalid email or password', 'INVALID_CREDENTIALS');
    }

    const passwordValid = await cryptoService.verifyPassword(user.passwordHash, password);
    if (!passwordValid) {
      throw AppError.unauthorized('Invalid email or password', 'INVALID_CREDENTIALS');
    }

    if (user.totpEnabled) {
      const tempToken = await twoFactorService.createLoginChallenge(user.id);
      return {
        requires2FA: true,
        tempToken,
      };
    }

    const tokens = await tokenService.issueSessionTokens(user, meta);
    return {
      requires2FA: false,
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      refreshTokenExpiresAt: tokens.refreshTokenExpiresAt,
      user: toUserProfileDTO(user),
    };
  },

  async getProfile(userId: string): Promise<UserProfileDTO> {
    const user = await userRepository.findById(userId);
    if (!user) {
      throw AppError.notFound('User not found', 'USER_NOT_FOUND');
    }
    return toUserProfileDTO(user);
  },

  async refresh(rawRefreshToken: string, meta: RequestMetadata): Promise<TokenPair> {
    return tokenService.rotateRefreshToken(rawRefreshToken, meta);
  },

  async logout(rawRefreshToken: string | undefined): Promise<void> {
    if (!rawRefreshToken) {
      return;
    }
    await tokenService.revokeSessionByToken(rawRefreshToken);
  },

  async logoutAll(userId: string): Promise<number> {
    return tokenService.revokeAllUserSessions(userId);
  },
};
