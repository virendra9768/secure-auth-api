import type { ResultSetHeader, RowDataPacket } from 'mysql2/promise';
import { pool, type DbExecutor } from '../config/database.js';
import type { RefreshTokenRecord, RevokeReason } from '../types/auth.types.js';

interface RefreshTokenRow extends RowDataPacket {
  id: string;
  user_id: string;
  family_id: string;
  token_hash: string;
  replaced_by_id: string | null;
  expires_at: Date;
  revoked_at: Date | null;
  revoke_reason: RevokeReason | null;
  ip_address: string | null;
  user_agent: string | null;
  created_at: Date;
}

function mapRefreshTokenRow(row: RefreshTokenRow): RefreshTokenRecord {
  return {
    id: row.id,
    userId: row.user_id,
    familyId: row.family_id,
    tokenHash: row.token_hash,
    replacedById: row.replaced_by_id,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    revokeReason: row.revoke_reason,
    ipAddress: row.ip_address,
    userAgent: row.user_agent,
    createdAt: row.created_at,
  };
}

export const sessionRepository = {
  async create(
    params: {
      id: string;
      userId: string;
      familyId: string;
      tokenHash: string;
      expiresAt: Date;
      ipAddress: string | null;
      userAgent: string | null;
    },
    db: DbExecutor = pool,
  ): Promise<void> {
    await db.execute<ResultSetHeader>(
      `INSERT INTO refresh_tokens
         (id, user_id, family_id, token_hash, expires_at, ip_address, user_agent)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        params.id,
        params.userId,
        params.familyId,
        params.tokenHash,
        params.expiresAt,
        params.ipAddress,
        params.userAgent ? params.userAgent.slice(0, 512) : null,
      ],
    );
  },

  async findByTokenHashForUpdate(
    tokenHash: string,
    db: DbExecutor,
  ): Promise<RefreshTokenRecord | null> {
    const [rows] = await db.execute<RefreshTokenRow[]>(
      `SELECT id, user_id, family_id, token_hash, replaced_by_id,
              expires_at, revoked_at, revoke_reason, ip_address, user_agent, created_at
       FROM refresh_tokens
       WHERE token_hash = ?
       LIMIT 1
       FOR UPDATE`,
      [tokenHash],
    );
    const row = rows[0];
    return row ? mapRefreshTokenRow(row) : null;
  },

  async markRotated(
    id: string,
    replacedById: string,
    db: DbExecutor = pool,
  ): Promise<void> {
    await db.execute<ResultSetHeader>(
      `UPDATE refresh_tokens
       SET revoked_at = UTC_TIMESTAMP(3),
           revoke_reason = 'rotated',
           replaced_by_id = ?
       WHERE id = ?`,
      [replacedById, id],
    );
  },

  async revokeById(
    id: string,
    reason: RevokeReason,
    db: DbExecutor = pool,
  ): Promise<void> {
    await db.execute<ResultSetHeader>(
      `UPDATE refresh_tokens
       SET revoked_at = UTC_TIMESTAMP(3),
           revoke_reason = ?
       WHERE id = ? AND revoked_at IS NULL`,
      [reason, id],
    );
  },

  async revokeByTokenHash(
    tokenHash: string,
    reason: RevokeReason,
    db: DbExecutor = pool,
  ): Promise<void> {
    await db.execute<ResultSetHeader>(
      `UPDATE refresh_tokens
       SET revoked_at = UTC_TIMESTAMP(3),
           revoke_reason = ?
       WHERE token_hash = ? AND revoked_at IS NULL`,
      [reason, tokenHash],
    );
  },

  async revokeFamily(
    familyId: string,
    reason: RevokeReason,
    db: DbExecutor = pool,
  ): Promise<void> {
    await db.execute<ResultSetHeader>(
      `UPDATE refresh_tokens
       SET revoked_at = UTC_TIMESTAMP(3),
           revoke_reason = ?
       WHERE family_id = ? AND revoked_at IS NULL`,
      [reason, familyId],
    );
  },

  async revokeAllForUser(
    userId: string,
    reason: RevokeReason,
    db: DbExecutor = pool,
  ): Promise<number> {
    const [result] = await db.execute<ResultSetHeader>(
      `UPDATE refresh_tokens
       SET revoked_at = UTC_TIMESTAMP(3),
           revoke_reason = ?
       WHERE user_id = ? AND revoked_at IS NULL`,
      [reason, userId],
    );
    return result.affectedRows;
  },
};
