import type { ResultSetHeader, RowDataPacket } from "mysql2/promise";
import { pool, type DbExecutor } from "../config/database.js";
import type { UserRecord } from "../types/auth.types.js";

interface UserRow extends RowDataPacket {
  id: string;
  email: string;
  password_hash: string;
  totp_enabled: number;
  totp_secret_encrypted: string | null;
  totp_pending_secret_encrypted: string | null;
  totp_last_used_step: number | null;
  totp_verified_at: Date | null;
  created_at: Date;
  updated_at: Date;
}

function mapUserRow(row: UserRow): UserRecord {
  return {
    id: row.id,
    email: row.email,
    passwordHash: row.password_hash,
    totpEnabled: Boolean(row.totp_enabled),
    totpSecretEncrypted: row.totp_secret_encrypted,
    totpPendingSecretEncrypted: row.totp_pending_secret_encrypted,
    totpLastUsedStep: row.totp_last_used_step,
    totpVerifiedAt: row.totp_verified_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export const userRepository = {
  async findByEmail(
    email: string,
    db: DbExecutor = pool,
  ): Promise<UserRecord | null> {
    const [rows] = await db.execute<UserRow[]>(
      `SELECT id, email, password_hash, totp_enabled, totp_secret_encrypted,
              totp_pending_secret_encrypted, totp_last_used_step, totp_verified_at,
              created_at, updated_at
       FROM users
       WHERE email = ?
       LIMIT 1`,
      [email],
    );
    const row = rows[0];
    return row ? mapUserRow(row) : null;
  },

  async findById(
    id: string,
    db: DbExecutor = pool,
  ): Promise<UserRecord | null> {
    const [rows] = await db.execute<UserRow[]>(
      `SELECT id, email, password_hash, totp_enabled, totp_secret_encrypted,
              totp_pending_secret_encrypted, totp_last_used_step, totp_verified_at,
              created_at, updated_at
       FROM users
       WHERE id = ?
       LIMIT 1`,
      [id],
    );
    const row = rows[0];
    return row ? mapUserRow(row) : null;
  },

  async findByIdForUpdate(
    id: string,
    db: DbExecutor,
  ): Promise<UserRecord | null> {
    const [rows] = await db.execute<UserRow[]>(
      `SELECT id, email, password_hash, totp_enabled, totp_secret_encrypted,
              totp_pending_secret_encrypted, totp_last_used_step, totp_verified_at,
              created_at, updated_at
       FROM users
       WHERE id = ?
       LIMIT 1
       FOR UPDATE`,
      [id],
    );
    const row = rows[0];
    return row ? mapUserRow(row) : null;
  },

  async create(
    params: { id: string; email: string; passwordHash: string },
    db: DbExecutor = pool,
  ): Promise<void> {
    await db.execute<ResultSetHeader>(
      `INSERT INTO users (id, email, password_hash)
       VALUES (?, ?, ?)`,
      [params.id, params.email, params.passwordHash],
    );
  },

  async savePendingTotpSecret(
    userId: string,
    encryptedSecret: string,
    db: DbExecutor = pool,
  ): Promise<void> {
    await db.execute<ResultSetHeader>(
      `UPDATE users
       SET totp_pending_secret_encrypted = ?
       WHERE id = ?`,
      [encryptedSecret, userId],
    );
  },

  async enableTotp(
    params: { userId: string; encryptedSecret: string; lastUsedStep: number },
    db: DbExecutor = pool,
  ): Promise<void> {
    await db.execute<ResultSetHeader>(
      `UPDATE users
       SET totp_enabled = 1,
           totp_secret_encrypted = ?,
           totp_pending_secret_encrypted = NULL,
           totp_last_used_step = ?,
           totp_verified_at = UTC_TIMESTAMP(3)
       WHERE id = ?`,
      [params.encryptedSecret, params.lastUsedStep, params.userId],
    );
  },

  async updateTotpLastUsedStep(
    userId: string,
    step: number,
    db: DbExecutor = pool,
  ): Promise<void> {
    await db.execute<ResultSetHeader>(
      `UPDATE users
       SET totp_last_used_step = ?
       WHERE id = ?`,
      [step, userId],
    );
  },

  async disableTotp(userId: string, db: DbExecutor = pool): Promise<void> {
    await db.execute<ResultSetHeader>(
      `UPDATE users
       SET totp_enabled = 0,
           totp_secret_encrypted = NULL,
           totp_pending_secret_encrypted = NULL,
           totp_last_used_step = NULL,
           totp_verified_at = NULL
       WHERE id = ?`,
      [userId],
    );
  },
};
