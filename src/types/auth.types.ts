export type TokenPurpose = 'access' | '2fa_login';

export type RevokeReason =
  | 'rotated'
  | 'logout'
  | 'logout_all'
  | 'reuse_detected'
  | 'expired';

export interface UserRecord {
  id: string;
  email: string;
  passwordHash: string;
  totpEnabled: boolean;
  totpSecretEncrypted: string | null;
  totpPendingSecretEncrypted: string | null;
  totpLastUsedStep: number | null;
  totpVerifiedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface RefreshTokenRecord {
  id: string;
  userId: string;
  familyId: string;
  tokenHash: string;
  replacedById: string | null;
  expiresAt: Date;
  revokedAt: Date | null;
  revokeReason: RevokeReason | null;
  ipAddress: string | null;
  userAgent: string | null;
  createdAt: Date;
}

export interface MfaChallengeRecord {
  id: string;
  userId: string;
  tokenHash: string;
  attempts: number;
  expiresAt: Date;
  consumedAt: Date | null;
  createdAt: Date;
}

export interface BackupCodeRecord {
  id: string;
  userId: string;
  codeHash: string;
  usedAt: Date | null;
  createdAt: Date;
}

export interface RequestMetadata {
  ipAddress: string | null;
  userAgent: string | null;
}

export interface AuthenticatedUser {
  userId: string;
  email: string;
  jti: string;
}

export interface Temp2FAAuth {
  userId: string;
  challengeId: string;
  jti: string;
  rawToken: string;
}

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
  refreshTokenExpiresAt: Date;
}

export interface UserProfileDTO {
  id: string;
  email: string;
  twoFactorEnabled: boolean;
  twoFactorVerifiedAt: string | null;
  createdAt: string;
}
