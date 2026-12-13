import crypto from "node:crypto";
import {
  type ApiTokenRecord,
  ConflictError,
  type CreateApiTokenInput,
  type CreateSessionInput,
  type CreateUserInput,
  type SessionRecord,
  type User,
} from "../../src/models/auth.types.js";
import type {
  ApiTokenRepository,
  ApiTokenWithUser,
  SessionRepository,
  SessionWithUser,
  UserRepository,
} from "../../src/repositories/interfaces.js";

export class InMemoryUserRepository implements UserRepository {
  private readonly users = new Map<string, User>();

  async findByEmail(email: string): Promise<User | null> {
    const target = email.toLowerCase();
    for (const user of this.users.values()) {
      if (user.email.toLowerCase() === target) {
        return user;
      }
    }
    return null;
  }

  async findByUsername(username: string): Promise<User | null> {
    const target = username.toLowerCase();
    for (const user of this.users.values()) {
      if (user.username.toLowerCase() === target) {
        return user;
      }
    }
    return null;
  }

  async findById(id: string): Promise<User | null> {
    return this.users.get(id) ?? null;
  }

  async create(input: CreateUserInput): Promise<User> {
    if (await this.findByEmail(input.email)) {
      throw new ConflictError("An account with that email already exists", "email");
    }
    if (await this.findByUsername(input.username)) {
      throw new ConflictError("Username is already taken", "username");
    }

    const now = new Date();
    const user: User = {
      id: crypto.randomUUID(),
      username: input.username,
      email: input.email,
      firstName: input.firstName,
      lastName: input.lastName,
      passwordHash: input.passwordHash,
      createdAt: now,
      updatedAt: now,
    };
    this.users.set(user.id, user);
    return user;
  }
}

export class InMemorySessionRepository implements SessionRepository {
  readonly sessions = new Map<string, SessionRecord>();

  constructor(private readonly users: UserRepository) {}

  async create(input: CreateSessionInput): Promise<SessionRecord> {
    const record: SessionRecord = {
      idHash: input.idHash,
      userId: input.userId,
      expiresAt: input.expiresAt,
      createdAt: new Date(),
    };
    this.sessions.set(record.idHash, record);
    return record;
  }

  async findValidWithUser(idHash: string, now = new Date()): Promise<SessionWithUser | null> {
    const record = this.sessions.get(idHash);
    if (!record || record.expiresAt <= now) {
      return null;
    }

    const user = await this.users.findById(record.userId);
    if (!user) {
      return null;
    }

    return {
      session: record,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        firstName: user.firstName,
        lastName: user.lastName,
      },
    };
  }

  async deleteByIdHash(idHash: string): Promise<void> {
    this.sessions.delete(idHash);
  }

  async deleteExpired(now = new Date()): Promise<number> {
    let deleted = 0;
    for (const [idHash, record] of this.sessions.entries()) {
      if (record.expiresAt <= now) {
        this.sessions.delete(idHash);
        deleted += 1;
      }
    }
    return deleted;
  }
}

export class InMemoryApiTokenRepository implements ApiTokenRepository {
  readonly tokens = new Map<string, ApiTokenRecord>();

  constructor(private readonly users: UserRepository) {}

  async create(input: CreateApiTokenInput): Promise<ApiTokenRecord> {
    const record: ApiTokenRecord = {
      id: crypto.randomUUID(),
      userId: input.userId,
      name: input.name,
      tokenHash: input.tokenHash,
      createdAt: new Date(),
      lastUsedAt: null,
      expiresAt: input.expiresAt,
      revokedAt: null,
    };
    this.tokens.set(record.id, record);
    return record;
  }

  async listByUserId(userId: string): Promise<ApiTokenRecord[]> {
    return Array.from(this.tokens.values())
      .filter((t) => t.userId === userId)
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
  }

  async countActiveByUserId(userId: string, now = new Date()): Promise<number> {
    let count = 0;
    for (const token of this.tokens.values()) {
      if (
        token.userId === userId &&
        token.revokedAt === null &&
        (token.expiresAt === null || token.expiresAt > now)
      ) {
        count += 1;
      }
    }
    return count;
  }

  async findActiveWithUserByHash(
    tokenHash: string,
    now = new Date(),
  ): Promise<ApiTokenWithUser | null> {
    for (const token of this.tokens.values()) {
      if (token.tokenHash !== tokenHash) continue;
      if (token.revokedAt !== null) return null;
      if (token.expiresAt !== null && token.expiresAt <= now) return null;

      const user = await this.users.findById(token.userId);
      if (!user) return null;

      return {
        token,
        user: {
          id: user.id,
          username: user.username,
          email: user.email,
          firstName: user.firstName,
          lastName: user.lastName,
        },
      };
    }
    return null;
  }

  async touchLastUsed(tokenId: string, now: Date, minAgeMs: number): Promise<void> {
    const token = this.tokens.get(tokenId);
    if (!token) return;
    if (token.lastUsedAt === null || now.getTime() - token.lastUsedAt.getTime() >= minAgeMs) {
      token.lastUsedAt = now;
    }
  }

  async revokeForUser(tokenId: string, userId: string, now = new Date()): Promise<boolean> {
    const token = this.tokens.get(tokenId);
    if (!token || token.userId !== userId) {
      return false;
    }
    token.revokedAt ??= now;
    return true;
  }

  async revokeByHash(tokenHash: string, now = new Date()): Promise<boolean> {
    for (const token of this.tokens.values()) {
      if (token.tokenHash === tokenHash) {
        token.revokedAt ??= now;
        return true;
      }
    }
    return false;
  }

  async deleteExpiredOrOldRevoked(
    now = new Date(),
    revokedRetentionMs = 30 * 24 * 60 * 60 * 1000,
  ): Promise<number> {
    const revokedCutoff = new Date(now.getTime() - revokedRetentionMs);
    let deleted = 0;
    for (const [id, token] of this.tokens.entries()) {
      const isExpired = token.expiresAt !== null && token.expiresAt <= now;
      const isOldRevoked = token.revokedAt !== null && token.revokedAt <= revokedCutoff;
      if (isExpired || isOldRevoked) {
        this.tokens.delete(id);
        deleted += 1;
      }
    }
    return deleted;
  }
}
