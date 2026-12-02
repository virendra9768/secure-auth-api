import mysql, { type Pool, type PoolConnection } from 'mysql2/promise';
import { env } from './env.js';
import { logger } from './logger.js';

export type DbExecutor = Pool | PoolConnection;

export const pool: Pool = mysql.createPool({
  host: env.DB_HOST,
  port: env.DB_PORT,
  user: env.DB_USER,
  password: env.DB_PASSWORD,
  database: env.DB_NAME,
  connectionLimit: env.DB_CONNECTION_LIMIT,
  waitForConnections: true,
  queueLimit: 0,
  enableKeepAlive: true,
  keepAliveInitialDelay: 10000,
  timezone: 'Z',
  ...(env.DB_SSL ? { ssl: { rejectUnauthorized: true } } : {}),
  ...(env.DB_ALLOW_PUBLIC_KEY_RETRIEVAL ? { allowPublicKeyRetrieval: true } : {}),
});

/**
 * Executes a callback within an explicit MySQL transaction.
 * Automatically commits on success and rolls back on any thrown error.
 */
export async function withTransaction<T>(
  callback: (connection: PoolConnection) => Promise<T>,
): Promise<T> {
  const connection = await pool.getConnection();
  try {
    await connection.beginTransaction();
    const result = await callback(connection);
    await connection.commit();
    return result;
  } catch (error) {
    try {
      await connection.rollback();
    } catch (rollbackError) {
      logger.error({ err: rollbackError }, 'Failed to rollback MySQL transaction');
    }
    throw error;
  } finally {
    connection.release();
  }
}

export async function checkDatabaseHealth(): Promise<boolean> {
  const connection = await pool.getConnection();
  try {
    await connection.ping();
    return true;
  } finally {
    connection.release();
  }
}

export async function closeDatabasePool(): Promise<void> {
  await pool.end();
}
