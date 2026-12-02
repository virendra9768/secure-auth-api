import { Router } from 'express';
import { authController } from '../controllers/auth.controller.js';
import { requireAuth, requireTemp2FA } from '../middlewares/auth.middleware.js';
import {
  authRateLimiter,
  otpRateLimiter,
  refreshRateLimiter,
} from '../middlewares/rateLimiter.middleware.js';
import { validate } from '../middlewares/validate.middleware.js';
import { asyncHandler } from '../utils/asyncHandler.js';
import {
  disable2FASchema,
  loginSchema,
  registerSchema,
  verify2FALoginSchema,
  verify2FASetupSchema,
} from '../validators/auth.validator.js';

const authRouter = Router();

// Registration & Login
authRouter.post(
  '/register',
  authRateLimiter,
  validate(registerSchema),
  asyncHandler(authController.register),
);

authRouter.post(
  '/login',
  authRateLimiter,
  validate(loginSchema),
  asyncHandler(authController.login),
);

// Authenticated Profile
authRouter.get('/me', requireAuth, asyncHandler(authController.me));

// Two-Factor Authentication (TOTP)
authRouter.post(
  '/2fa/setup',
  requireAuth,
  otpRateLimiter,
  asyncHandler(authController.setup2FA),
);

authRouter.post(
  '/2fa/verify-setup',
  requireAuth,
  otpRateLimiter,
  validate(verify2FASetupSchema),
  asyncHandler(authController.verify2FASetup),
);

authRouter.post(
  '/2fa/verify-login',
  otpRateLimiter,
  requireTemp2FA,
  validate(verify2FALoginSchema),
  asyncHandler(authController.verify2FALogin),
);

authRouter.post(
  '/2fa/disable',
  requireAuth,
  otpRateLimiter,
  validate(disable2FASchema),
  asyncHandler(authController.disable2FA),
);

// Session & Refresh Token Management
authRouter.post(
  '/refresh',
  refreshRateLimiter,
  asyncHandler(authController.refresh),
);

authRouter.post('/logout', asyncHandler(authController.logout));

authRouter.post(
  '/logout-all',
  requireAuth,
  asyncHandler(authController.logoutAll),
);

export { authRouter };
