import type { NextFunction, Request, Response } from 'express';
import { tokenService } from '../services/token.service.js';
import { AppError } from '../utils/AppError.js';
import { asyncHandler } from '../utils/asyncHandler.js';

function extractBearerToken(req: Request): string {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    throw AppError.unauthorized('Missing or malformed Authorization header', 'MISSING_TOKEN');
  }
  const token = authHeader.slice(7).trim();
  if (!token) {
    throw AppError.unauthorized('Empty bearer token', 'MISSING_TOKEN');
  }
  return token;
}

export const requireAuth = asyncHandler(
  async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    const token = extractBearerToken(req);
    req.user = await tokenService.verifyAccessToken(token);
    next();
  },
);

export const requireTemp2FA = asyncHandler(
  async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    const token = extractBearerToken(req);
    req.tempAuth = await tokenService.verifyTemp2FAToken(token);
    next();
  },
);
