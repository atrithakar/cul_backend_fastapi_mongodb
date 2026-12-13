import type {
  AuthUser,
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
