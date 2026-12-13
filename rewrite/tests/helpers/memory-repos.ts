import crypto from "node:crypto";
import {
  ConflictError,
  type CreateSessionInput,
  type CreateUserInput,
  type SessionRecord,
  type User,
} from "../../src/models/auth.types.js";
import type {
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
