import { closeDatabasePool } from './config/database.js';
import { env } from './config/env.js';
import { logger } from './config/logger.js';
import { createApp } from './app.js';

const app = createApp();

const server = app.listen(env.PORT, () => {
  logger.info(
    { port: env.PORT, env: env.NODE_ENV },
    'Secure Auth API server listening',
  );
});

let isShuttingDown = false;

async function shutdown(signal: string): Promise<void> {
  if (isShuttingDown) {
    return;
  }
  isShuttingDown = true;
  logger.info({ signal }, 'Graceful shutdown initiated');

  server.close(async (serverErr) => {
    if (serverErr) {
      logger.error({ err: serverErr }, 'Error closing HTTP server');
    }
    try {
      await closeDatabasePool();
      logger.info('MySQL connection pool closed');
      process.exit(serverErr ? 1 : 0);
    } catch (dbErr) {
      logger.error({ err: dbErr }, 'Error closing MySQL connection pool');
      process.exit(1);
    }
  });

  setTimeout(() => {
    logger.error('Forced shutdown after timeout');
    process.exit(1);
  }, 10_000).unref();
}

process.on('SIGINT', () => {
  void shutdown('SIGINT');
});

process.on('SIGTERM', () => {
  void shutdown('SIGTERM');
});
