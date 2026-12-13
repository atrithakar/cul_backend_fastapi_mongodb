import type {
  ApiTokenRecord,
  AuthUser,
  CreateApiTokenInput,
  CreateSessionInput,
  CreateUserInput,
  SessionRecord,
  User,
} from "../models/auth.types.js";

export interface UserRepository {
  findByEmail(email: string): Promise<User | null>;
  findByUsername(username: string): Promise<User | null>;
  findById(id: string): Promise<User | null>;
  create(input: CreateUserInput): Promise<User>;
}

export interface SessionWithUser {
  session: SessionRecord;
  user: AuthUser;
}

export interface SessionRepository {
  create(input: CreateSessionInput): Promise<SessionRecord>;
  findValidWithUser(idHash: string, now?: Date): Promise<SessionWithUser | null>;
  deleteByIdHash(idHash: string): Promise<void>;
  deleteExpired(now?: Date): Promise<number>;
}

export interface ApiTokenWithUser {
  token: ApiTokenRecord;
  user: AuthUser;
}

export interface ApiTokenRepository {
  create(input: CreateApiTokenInput): Promise<ApiTokenRecord>;
  listByUserId(userId: string): Promise<ApiTokenRecord[]>;
  countActiveByUserId(userId: string, now?: Date): Promise<number>;
  findActiveWithUserByHash(tokenHash: string, now?: Date): Promise<ApiTokenWithUser | null>;
  touchLastUsed(tokenId: string, now: Date, minAgeMs: number): Promise<void>;
  revokeForUser(tokenId: string, userId: string, now?: Date): Promise<boolean>;
  revokeByHash(tokenHash: string, now?: Date): Promise<boolean>;
  deleteExpiredOrOldRevoked(now?: Date, revokedRetentionMs?: number): Promise<number>;
}
