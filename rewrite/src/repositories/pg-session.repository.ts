import type { Pool } from "pg";
import type { CreateSessionInput, SessionRecord } from "../models/auth.types.js";
import type { SessionRepository, SessionWithUser } from "./interfaces.js";

interface SessionJoinRow {
  session_id: string;
  user_id: string;
  expires_at: Date;
  session_created_at: Date;
  username: string;
  email: string;
  first_name: string;
  last_name: string;
  email_verified_at: Date | null;
}

export class PgSessionRepository implements SessionRepository {
  constructor(private readonly pool: Pool) {}

  async create(input: CreateSessionInput): Promise<SessionRecord> {
    const result = await this.pool.query<{
      id: string;
      user_id: string;
      expires_at: Date;
      created_at: Date;
    }>(
      `INSERT INTO sessions (id, user_id, expires_at)
       VALUES ($1, $2, $3)
       RETURNING id, user_id, expires_at, created_at`,
      [input.idHash, input.userId, input.expiresAt],
    );
    const row = result.rows[0];
    if (!row) {
      throw new Error("INSERT INTO sessions returned no rows");
    }
    return {
      idHash: row.id,
      userId: row.user_id,
      expiresAt: row.expires_at,
      createdAt: row.created_at,
    };
  }

  async findValidWithUser(idHash: string, now = new Date()): Promise<SessionWithUser | null> {
    const result = await this.pool.query<SessionJoinRow>(
      `SELECT
         s.id AS session_id,
         s.user_id,
         s.expires_at,
         s.created_at AS session_created_at,
         u.username,
         u.email,
         u.first_name,
         u.last_name,
         u.email_verified_at
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.id = $1 AND s.expires_at > $2
       LIMIT 1`,
      [idHash, now],
    );

    const row = result.rows[0];
    if (!row) {
      return null;
    }

    return {
      session: {
        idHash: row.session_id,
        userId: row.user_id,
        expiresAt: row.expires_at,
        createdAt: row.session_created_at,
      },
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

  async deleteByIdHash(idHash: string): Promise<void> {
    await this.pool.query("DELETE FROM sessions WHERE id = $1", [idHash]);
  }

  async deleteAllForUser(userId: string): Promise<void> {
    await this.pool.query("DELETE FROM sessions WHERE user_id = $1", [userId]);
  }

  async deleteExpired(now = new Date()): Promise<number> {
    const result = await this.pool.query("DELETE FROM sessions WHERE expires_at <= $1", [now]);
    return result.rowCount ?? 0;
  }
}
