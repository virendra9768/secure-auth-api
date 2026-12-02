import { Router } from 'express';
import { checkDatabaseHealth } from '../config/database.js';
import { asyncHandler } from '../utils/asyncHandler.js';
import { authRouter } from './auth.routes.js';

const apiRouter = Router();

apiRouter.get(
  '/health',
  asyncHandler(async (_req, res) => {
    const dbHealthy = await checkDatabaseHealth();
    res.status(dbHealthy ? 200 : 503).json({
      status: dbHealthy ? 'ok' : 'degraded',
      timestamp: new Date().toISOString(),
    });
  }),
);

apiRouter.use('/auth', authRouter);

export { apiRouter };
