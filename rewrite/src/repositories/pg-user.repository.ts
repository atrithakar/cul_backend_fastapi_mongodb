import type { Pool } from "pg";
import { ConflictError, type CreateUserInput, type User } from "../models/auth.types.js";
import type { UserRepository } from "./interfaces.js";

export interface UserRow {
  id: string;
  username: string;
  email: string;
  first_name: string;
  last_name: string;
  password_hash: string;
  email_verified_at: Date | null;
  created_at: Date;
  updated_at: Date;
}

export function mapUserRow(row: UserRow): User {
  return {
    id: row.id,
    username: row.username,
    email: row.email,
    firstName: row.first_name,
    lastName: row.last_name,
    passwordHash: row.password_hash,
    emailVerifiedAt: row.email_verified_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function isPgUniqueViolation(err: unknown): err is { code: string; constraint?: string } {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (err as { code: unknown }).code === "23505"
  );
}

export class PgUserRepository implements UserRepository {
  constructor(private readonly pool: Pool) {}

  async findByEmail(email: string): Promise<User | null> {
    const result = await this.pool.query<UserRow>(
      `SELECT id, username, email, first_name, last_name, password_hash, email_verified_at, created_at, updated_at
       FROM users
       WHERE LOWER(email) = LOWER($1)
       LIMIT 1`,
      [email],
    );
    return result.rows[0] ? mapUserRow(result.rows[0]) : null;
  }

  async findByUsername(username: string): Promise<User | null> {
    const result = await this.pool.query<UserRow>(
      `SELECT id, username, email, first_name, last_name, password_hash, email_verified_at, created_at, updated_at
       FROM users
       WHERE LOWER(username) = LOWER($1)
       LIMIT 1`,
      [username],
    );
    return result.rows[0] ? mapUserRow(result.rows[0]) : null;
  }

  async findById(id: string): Promise<User | null> {
    const result = await this.pool.query<UserRow>(
      `SELECT id, username, email, first_name, last_name, password_hash, email_verified_at, created_at, updated_at
       FROM users
       WHERE id = $1
       LIMIT 1`,
      [id],
    );
    return result.rows[0] ? mapUserRow(result.rows[0]) : null;
  }

  async create(input: CreateUserInput): Promise<User> {
    try {
      const result = await this.pool.query<UserRow>(
        `INSERT INTO users (username, email, first_name, last_name, password_hash)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, username, email, first_name, last_name, password_hash, email_verified_at, created_at, updated_at`,
        [input.username, input.email, input.firstName, input.lastName, input.passwordHash],
      );
      const row = result.rows[0];
      if (!row) {
        throw new Error("INSERT INTO users returned no rows");
      }
      return mapUserRow(row);
    } catch (err) {
      if (isPgUniqueViolation(err)) {
        if (err.constraint?.includes("username")) {
          throw new ConflictError("Username is already taken", "username");
        }
        if (err.constraint?.includes("email")) {
          throw new ConflictError("An account with that email already exists", "email");
        }
        throw new ConflictError("Account already exists");
      }
      throw err;
    }
  }

  async markEmailVerified(userId: string, now = new Date()): Promise<User | null> {
    const result = await this.pool.query<UserRow>(
      `UPDATE users
       SET email_verified_at = COALESCE(email_verified_at, $2),
           updated_at = $2
       WHERE id = $1
       RETURNING id, username, email, first_name, last_name, password_hash, email_verified_at, created_at, updated_at`,
      [userId, now],
    );
    return result.rows[0] ? mapUserRow(result.rows[0]) : null;
  }

  async updatePasswordHash(userId: string, passwordHash: string, now = new Date()): Promise<User | null> {
    const result = await this.pool.query<UserRow>(
      `UPDATE users
       SET password_hash = $2,
           updated_at = $3
       WHERE id = $1
       RETURNING id, username, email, first_name, last_name, password_hash, email_verified_at, created_at, updated_at`,
      [userId, passwordHash, now],
    );
    return result.rows[0] ? mapUserRow(result.rows[0]) : null;
  }
}
