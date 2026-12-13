import type { Pool } from "pg";
import type { ApiTokenRecord, CreateApiTokenInput } from "../models/auth.types.js";
import type { ApiTokenRepository, ApiTokenWithUser } from "./interfaces.js";

interface ApiTokenRow {
  id: string;
  user_id: string;
  name: string;
  token_hash: string;
  created_at: Date;
  last_used_at: Date | null;
  expires_at: Date | null;
  revoked_at: Date | null;
}

interface ApiTokenJoinRow extends ApiTokenRow {
  username: string;
  email: string;
  first_name: string;
  last_name: string;
  email_verified_at: Date | null;
}

function mapTokenRow(row: ApiTokenRow): ApiTokenRecord {
  return {
    id: row.id,
    userId: row.user_id,
    name: row.name,
    tokenHash: row.token_hash,
    createdAt: row.created_at,
    lastUsedAt: row.last_used_at,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
  };
}

export class PgApiTokenRepository implements ApiTokenRepository {
  constructor(private readonly pool: Pool) {}

  async create(input: CreateApiTokenInput): Promise<ApiTokenRecord> {
    const result = await this.pool.query<ApiTokenRow>(
      `INSERT INTO api_tokens (user_id, name, token_hash, expires_at)
       VALUES ($1, $2, $3, $4)
       RETURNING id, user_id, name, token_hash, created_at, last_used_at, expires_at, revoked_at`,
      [input.userId, input.name, input.tokenHash, input.expiresAt],
    );
    const row = result.rows[0];
    if (!row) {
      throw new Error("INSERT INTO api_tokens returned no rows");
    }
    return mapTokenRow(row);
  }

  async listByUserId(userId: string): Promise<ApiTokenRecord[]> {
    const result = await this.pool.query<ApiTokenRow>(
      `SELECT id, user_id, name, token_hash, created_at, last_used_at, expires_at, revoked_at
       FROM api_tokens
       WHERE user_id = $1
       ORDER BY created_at DESC`,
      [userId],
    );
    return result.rows.map(mapTokenRow);
  }

  async countActiveByUserId(userId: string, now = new Date()): Promise<number> {
    const result = await this.pool.query<{ count: number }>(
      `SELECT COUNT(*)::int AS count
       FROM api_tokens
       WHERE user_id = $1
         AND revoked_at IS NULL
         AND (expires_at IS NULL OR expires_at > $2)`,
      [userId, now],
    );
    return result.rows[0]?.count ?? 0;
  }

  async findActiveWithUserByHash(
    tokenHash: string,
    now = new Date(),
  ): Promise<ApiTokenWithUser | null> {
    const result = await this.pool.query<ApiTokenJoinRow>(
      `SELECT
         t.id,
         t.user_id,
         t.name,
         t.token_hash,
         t.created_at,
         t.last_used_at,
         t.expires_at,
         t.revoked_at,
         u.username,
         u.email,
         u.first_name,
         u.last_name,
         u.email_verified_at
       FROM api_tokens t
       JOIN users u ON u.id = t.user_id
       WHERE t.token_hash = $1
         AND t.revoked_at IS NULL
         AND (t.expires_at IS NULL OR t.expires_at > $2)
       LIMIT 1`,
      [tokenHash, now],
    );
    const row = result.rows[0];
    if (!row) {
      return null;
    }

    return {
      token: mapTokenRow(row),
      user: {
        id: row.user_id,
        username: row.username,
        email: row.email,
        firstName: row.first_name,
        lastName: row.last_name,
        emailVerifiedAt: row.email_verified_at,
      },
    };
  }

  async touchLastUsed(tokenId: string, now: Date, minAgeMs: number): Promise<void> {
    const threshold = new Date(now.getTime() - minAgeMs);
    await this.pool.query(
      `UPDATE api_tokens
       SET last_used_at = $2
       WHERE id = $1
         AND (last_used_at IS NULL OR last_used_at <= $3)`,
      [tokenId, now, threshold],
    );
  }

  async revokeForUser(tokenId: string, userId: string, now = new Date()): Promise<boolean> {
    const result = await this.pool.query(
      `UPDATE api_tokens
       SET revoked_at = COALESCE(revoked_at, $3)
       WHERE id = $1 AND user_id = $2`,
      [tokenId, userId, now],
    );
    return (result.rowCount ?? 0) > 0;
  }

  async revokeByHash(tokenHash: string, now = new Date()): Promise<boolean> {
    const result = await this.pool.query(
      `UPDATE api_tokens
       SET revoked_at = COALESCE(revoked_at, $2)
       WHERE token_hash = $1`,
      [tokenHash, now],
    );
    return (result.rowCount ?? 0) > 0;
  }

  async deleteExpiredOrOldRevoked(
    now = new Date(),
    revokedRetentionMs = 30 * 24 * 60 * 60 * 1000,
  ): Promise<number> {
    const revokedCutoff = new Date(now.getTime() - revokedRetentionMs);
    const result = await this.pool.query(
      `DELETE FROM api_tokens
       WHERE (expires_at IS NOT NULL AND expires_at <= $1)
          OR (revoked_at IS NOT NULL AND revoked_at <= $2)`,
      [now, revokedCutoff],
    );
    return result.rowCount ?? 0;
  }
}
