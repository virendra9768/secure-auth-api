import rateLimit from 'express-rate-limit';
import { env } from '../config/env.js';
import { AppError } from '../utils/AppError.js';

function buildLimiter(options: {
  windowMs: number;
  max: number;
  message: string;
  code: string;
}) {
  return rateLimit({
    windowMs: options.windowMs,
    limit: env.NODE_ENV === 'test' ? 1000 : options.max,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: (_req, _res, next) => {
      next(AppError.tooManyRequests(options.message, options.code));
    },
  });
}

export const globalRateLimiter = buildLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 120,
  message: 'Too many requests from this IP. Please try again later.',
  code: 'GLOBAL_RATE_LIMIT',
});

export const authRateLimiter = buildLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 15,
  message: 'Too many authentication attempts. Please try again later.',
  code: 'AUTH_RATE_LIMIT',
});

export const otpRateLimiter = buildLimiter({
  windowMs: 5 * 60 * 1000, // 5 minutes
  max: 8,
  message: 'Too many 2FA verification attempts. Please wait before retrying.',
  code: 'OTP_RATE_LIMIT',
});

export const refreshRateLimiter = buildLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 30,
  message: 'Too many token refresh attempts. Please try again later.',
  code: 'REFRESH_RATE_LIMIT',
});
