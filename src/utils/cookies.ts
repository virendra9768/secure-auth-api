import type { CookieOptions, Response } from 'express';
import { env } from '../config/env.js';

export const REFRESH_COOKIE_NAME = 'refreshToken';

function getRefreshCookieBaseOptions(): CookieOptions {
  return {
    httpOnly: true,
    secure: env.COOKIE_SECURE,
    sameSite: 'strict',
    path: '/api/auth',
  };
}

export function setRefreshTokenCookie(
  res: Response,
  refreshToken: string,
  expiresAt: Date,
): void {
  res.cookie(REFRESH_COOKIE_NAME, refreshToken, {
    ...getRefreshCookieBaseOptions(),
    expires: expiresAt,
  });
}

export function clearRefreshTokenCookie(res: Response): void {
  res.clearCookie(REFRESH_COOKIE_NAME, getRefreshCookieBaseOptions());
}
