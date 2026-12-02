import type { Request, Response } from 'express';
import { authService } from '../services/auth.service.js';
import { twoFactorService } from '../services/twoFactor.service.js';
import type { RequestMetadata } from '../types/auth.types.js';
import { AppError } from '../utils/AppError.js';
import {
  REFRESH_COOKIE_NAME,
  clearRefreshTokenCookie,
  setRefreshTokenCookie,
} from '../utils/cookies.js';

function getRequestMetadata(req: Request): RequestMetadata {
  return {
    ipAddress: req.ip ?? null,
    userAgent: req.get('user-agent') ?? null,
  };
}

export const authController = {
  async register(req: Request, res: Response): Promise<void> {
    const { email, password } = req.body as { email: string; password: string };
    await authService.register(email, password);

    res.status(202).json({
      status: 'success',
      message: 'Registration request processed. If the email is eligible, your account has been created.',
    });
  },

  async login(req: Request, res: Response): Promise<void> {
    const { email, password } = req.body as { email: string; password: string };
    const result = await authService.login(email, password, getRequestMetadata(req));

    if (result.requires2FA) {
      res.status(200).json({
        status: 'success',
        data: {
          requires2FA: true,
          tempToken: result.tempToken,
        },
      });
      return;
    }

    setRefreshTokenCookie(res, result.refreshToken, result.refreshTokenExpiresAt);

    res.status(200).json({
      status: 'success',
      data: {
        requires2FA: false,
        accessToken: result.accessToken,
        user: result.user,
      },
    });
  },

  async me(req: Request, res: Response): Promise<void> {
    if (!req.user) {
      throw AppError.unauthorized('Authentication required', 'UNAUTHORIZED');
    }

    const user = await authService.getProfile(req.user.userId);
    res.status(200).json({
      status: 'success',
      data: { user },
    });
  },

  async setup2FA(req: Request, res: Response): Promise<void> {
    if (!req.user) {
      throw AppError.unauthorized('Authentication required', 'UNAUTHORIZED');
    }

    const result = await twoFactorService.setup(req.user.userId);
    res.status(200).json({
      status: 'success',
      data: result,
    });
  },

  async verify2FASetup(req: Request, res: Response): Promise<void> {
    if (!req.user) {
      throw AppError.unauthorized('Authentication required', 'UNAUTHORIZED');
    }

    const { otp } = req.body as { otp: string };
    const result = await twoFactorService.verifySetup(req.user.userId, otp);

    res.status(200).json({
      status: 'success',
      message: 'Two-factor authentication enabled successfully',
      data: result,
    });
  },

  async verify2FALogin(req: Request, res: Response): Promise<void> {
    if (!req.tempAuth) {
      throw AppError.unauthorized('Valid 2FA temporary token required', 'UNAUTHORIZED');
    }

    const { otp, backupCode } = req.body as { otp?: string; backupCode?: string };
    const result = await twoFactorService.verifyLogin(
      req.tempAuth,
      { otp, backupCode },
      getRequestMetadata(req),
    );

    setRefreshTokenCookie(
      res,
      result.tokens.refreshToken,
      result.tokens.refreshTokenExpiresAt,
    );

    res.status(200).json({
      status: 'success',
      data: {
        accessToken: result.tokens.accessToken,
        user: result.user,
      },
    });
  },

  async disable2FA(req: Request, res: Response): Promise<void> {
    if (!req.user) {
      throw AppError.unauthorized('Authentication required', 'UNAUTHORIZED');
    }

    const { password, otp } = req.body as { password: string; otp: string };
    await twoFactorService.disable(req.user.userId, password, otp);

    res.status(200).json({
      status: 'success',
      message: 'Two-factor authentication has been disabled',
    });
  },

  async refresh(req: Request, res: Response): Promise<void> {
    const rawRefreshToken = req.cookies?.[REFRESH_COOKIE_NAME] as string | undefined;
    if (!rawRefreshToken) {
      clearRefreshTokenCookie(res);
      throw AppError.unauthorized('Refresh token cookie is missing', 'MISSING_REFRESH_TOKEN');
    }

    try {
      const tokens = await authService.refresh(rawRefreshToken, getRequestMetadata(req));
      setRefreshTokenCookie(res, tokens.refreshToken, tokens.refreshTokenExpiresAt);

      res.status(200).json({
        status: 'success',
        data: {
          accessToken: tokens.accessToken,
        },
      });
    } catch (error) {
      clearRefreshTokenCookie(res);
      throw error;
    }
  },

  async logout(req: Request, res: Response): Promise<void> {
    const rawRefreshToken = req.cookies?.[REFRESH_COOKIE_NAME] as string | undefined;
    await authService.logout(rawRefreshToken);
    clearRefreshTokenCookie(res);

    res.status(200).json({
      status: 'success',
      message: 'Logged out successfully',
    });
  },

  async logoutAll(req: Request, res: Response): Promise<void> {
    if (!req.user) {
      throw AppError.unauthorized('Authentication required', 'UNAUTHORIZED');
    }

    const revokedSessions = await authService.logoutAll(req.user.userId);
    clearRefreshTokenCookie(res);

    res.status(200).json({
      status: 'success',
      message: 'All active sessions have been revoked',
      data: { revokedSessions },
    });
  },
};
