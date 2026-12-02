import type { AuthenticatedUser, Temp2FAAuth } from './auth.types.js';

declare global {
  namespace Express {
    interface Request {
      user?: AuthenticatedUser;
      tempAuth?: Temp2FAAuth;
    }
  }
}

export {};
