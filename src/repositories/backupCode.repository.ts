import type { ResultSetHeader, RowDataPacket } from 'mysql2/promise';
import { pool, type DbExecutor } from '../config/database.js';
import type { BackupCodeRecord } from '../types/auth.types.js';

interface BackupCodeRow extends RowDataPacket {
  id: string;
  user_id: string;
  code_hash: string;
  used_at: Date | null;
  created_at: Date;
}

function mapBackupCodeRow(row: BackupCodeRow): BackupCodeRecord {
  return {
    id: row.id,
    userId: row.user_id,
    codeHash: row.code_hash,
    usedAt: row.used_at,
    createdAt: row.created_at,
  };
}

export const backupCodeRepository = {
  async replaceAllForUser(
    userId: string,
    items: Array<{ id: string; codeHash: string }>,
    db: DbExecutor,
  ): Promise<void> {
    await db.execute<ResultSetHeader>(
      `DELETE FROM backup_codes WHERE user_id = ?`,
      [userId],
    );

    if (items.length === 0) {
      return;
    }

    const placeholders = items.map(() => '(?, ?, ?)').join(', ');
    const values = items.flatMap((item) => [item.id, userId, item.codeHash]);

    await db.execute<ResultSetHeader>(
      `INSERT INTO backup_codes (id, user_id, code_hash) VALUES ${placeholders}`,
      values,
    );
  },

  async findUnusedForUserForUpdate(
    userId: string,
    db: DbExecutor,
  ): Promise<BackupCodeRecord[]> {
    const [rows] = await db.execute<BackupCodeRow[]>(
      `SELECT id, user_id, code_hash, used_at, created_at
       FROM backup_codes
       WHERE user_id = ? AND used_at IS NULL
       FOR UPDATE`,
      [userId],
    );
    return rows.map(mapBackupCodeRow);
  },

  async markUsed(id: string, db: DbExecutor = pool): Promise<void> {
    await db.execute<ResultSetHeader>(
      `UPDATE backup_codes
       SET used_at = UTC_TIMESTAMP(3)
       WHERE id = ? AND used_at IS NULL`,
      [id],
    );
  },

  async deleteAllForUser(userId: string, db: DbExecutor = pool): Promise<void> {
    await db.execute<ResultSetHeader>(
      `DELETE FROM backup_codes WHERE user_id = ?`,
      [userId],
    );
  },
};
