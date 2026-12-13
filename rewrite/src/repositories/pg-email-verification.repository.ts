import type { Pool } from "pg";
import type {
  CreateEmailVerificationTokenInput,
  EmailVerificationTokenRecord,
} from "../models/auth.types.js";
import type { EmailVerificationRepository } from "./interfaces.js";

interface VerificationRow {
  id: string;
  user_id: string;
  token_hash: string;
  expires_at: Date;
  used_at: Date | null;
  created_at: Date;
}

function mapRow(row: VerificationRow): EmailVerificationTokenRecord {
  return {
    id: row.id,
    userId: row.user_id,
    tokenHash: row.token_hash,
    expiresAt: row.expires_at,
    usedAt: row.used_at,
    createdAt: row.created_at,
  };
}

export class PgEmailVerificationRepository implements EmailVerificationRepository {
  constructor(private readonly pool: Pool) {}

  async create(
    input: CreateEmailVerificationTokenInput,
  ): Promise<EmailVerificationTokenRecord> {
    const result = await this.pool.query<VerificationRow>(
      `INSERT INTO email_verification_tokens (user_id, token_hash, expires_at)
       VALUES ($1, $2, $3)
       RETURNING id, user_id, token_hash, expires_at, used_at, created_at`,
      [input.userId, input.tokenHash, input.expiresAt],
    );
    const row = result.rows[0];
    if (!row) {
      throw new Error("INSERT INTO email_verification_tokens returned no rows");
    }
    return mapRow(row);
  }

  async invalidateUnusedForUser(userId: string): Promise<void> {
    await this.pool.query(
      "DELETE FROM email_verification_tokens WHERE user_id = $1 AND used_at IS NULL",
      [userId],
    );
  }

  async consumeToken(tokenHash: string, now = new Date()): Promise<string | null> {
    const result = await this.pool.query<{ user_id: string }>(
      `UPDATE email_verification_tokens
       SET used_at = $2
       WHERE token_hash = $1
         AND used_at IS NULL
         AND expires_at > $2
       RETURNING user_id`,
      [tokenHash, now],
    );
    return result.rows[0]?.user_id ?? null;
  }

  async deleteExpiredOrOldUsed(
    now = new Date(),
    usedRetentionMs = 30 * 24 * 60 * 60 * 1000,
  ): Promise<number> {
    const usedCutoff = new Date(now.getTime() - usedRetentionMs);
    const result = await this.pool.query(
      `DELETE FROM email_verification_tokens
       WHERE expires_at <= $1
          OR (used_at IS NOT NULL AND used_at <= $2)`,
      [now, usedCutoff],
    );
    return result.rowCount ?? 0;
  }
}
