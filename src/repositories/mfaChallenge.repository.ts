import type { ResultSetHeader, RowDataPacket } from 'mysql2/promise';
import { pool, type DbExecutor } from '../config/database.js';
import type { MfaChallengeRecord } from '../types/auth.types.js';

interface MfaChallengeRow extends RowDataPacket {
  id: string;
  user_id: string;
  token_hash: string;
  attempts: number;
  expires_at: Date;
  consumed_at: Date | null;
  created_at: Date;
}

function mapMfaChallengeRow(row: MfaChallengeRow): MfaChallengeRecord {
  return {
    id: row.id,
    userId: row.user_id,
    tokenHash: row.token_hash,
    attempts: row.attempts,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
    createdAt: row.created_at,
  };
}

export const mfaChallengeRepository = {
  async create(
    params: {
      id: string;
      userId: string;
      tokenHash: string;
      expiresAt: Date;
    },
    db: DbExecutor = pool,
  ): Promise<void> {
    await db.execute<ResultSetHeader>(
      `INSERT INTO mfa_challenges (id, user_id, token_hash, expires_at)
       VALUES (?, ?, ?, ?)`,
      [params.id, params.userId, params.tokenHash, params.expiresAt],
    );
  },

  async findByIdForUpdate(
    id: string,
    db: DbExecutor,
  ): Promise<MfaChallengeRecord | null> {
    const [rows] = await db.execute<MfaChallengeRow[]>(
      `SELECT id, user_id, token_hash, attempts, expires_at, consumed_at, created_at
       FROM mfa_challenges
       WHERE id = ?
       LIMIT 1
       FOR UPDATE`,
      [id],
    );
    const row = rows[0];
    return row ? mapMfaChallengeRow(row) : null;
  },

  async incrementAttempts(id: string, db: DbExecutor = pool): Promise<void> {
    await db.execute<ResultSetHeader>(
      `UPDATE mfa_challenges
       SET attempts = attempts + 1
       WHERE id = ?`,
      [id],
    );
  },

  async markConsumed(id: string, db: DbExecutor = pool): Promise<boolean> {
    const [result] = await db.execute<ResultSetHeader>(
      `UPDATE mfa_challenges
       SET consumed_at = UTC_TIMESTAMP(3)
       WHERE id = ? AND consumed_at IS NULL`,
      [id],
    );
    return result.affectedRows === 1;
  },

  async invalidateAllForUser(userId: string, db: DbExecutor = pool): Promise<void> {
    await db.execute<ResultSetHeader>(
      `UPDATE mfa_challenges
       SET consumed_at = UTC_TIMESTAMP(3)
       WHERE user_id = ? AND consumed_at IS NULL`,
      [userId],
    );
  },
};
