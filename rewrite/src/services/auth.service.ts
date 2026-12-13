import crypto from "node:crypto";
import {
  ConflictError,
  UnauthorizedError,
  ValidationError,
  type AuthUser,
  type User,
} from "../models/auth.types.js";
import type { SessionRepository, UserRepository } from "../repositories/interfaces.js";
import type { PasswordService } from "./password.service.js";
import {
  type BreachedPasswordChecker,
  NoopBreachedPasswordChecker,
} from "./pwned-passwords.service.js";

export interface SignupParams {
  firstName: string;
  lastName: string;
  username: string;
  email: string;
  password: string;
}

export interface LoginResult {
  user: AuthUser;
  rawSessionToken: string;
  expiresAt: Date;
}

function toAuthUser(user: User): AuthUser {
  return {
    id: user.id,
    username: user.username,
    email: user.email,
    firstName: user.firstName,
    lastName: user.lastName,
  };
}

/**
 * Hashes an opaque session token with SHA-256 before storing or querying DB.
 * Storing only the digest means a read-only database dump cannot hijack active sessions.
 */
export function hashSessionToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken).digest("hex");
}

export class AuthService {
  constructor(
    private readonly users: UserRepository,
    private readonly sessions: SessionRepository,
    private readonly passwords: PasswordService,
    private readonly sessionTtlMs: number,
    private readonly breachedPasswords: BreachedPasswordChecker = new NoopBreachedPasswordChecker(),
  ) {}

  async signup(params: SignupParams): Promise<AuthUser> {
    const normalizedEmail = params.email.trim().toLowerCase();
    const normalizedUsername = params.username.trim();

    const [existingEmail, existingUsername] = await Promise.all([
      this.users.findByEmail(normalizedEmail),
      this.users.findByUsername(normalizedUsername),
    ]);

    // Deliberate account-enumeration tradeoff: surface email conflicts directly during signup
    // for clearer user feedback (login still returns a generic error message).
    if (existingEmail) {
      throw new ConflictError("An account with that email already exists", "email");
    }
    if (existingUsername) {
      throw new ConflictError("Username is already taken", "username");
    }

    if (await this.breachedPasswords.isBreached(params.password)) {
      throw new ValidationError(
        "This password has appeared in a known data breach. Please choose a different password.",
        "password",
      );
    }

    const passwordHash = await this.passwords.hash(params.password);
    const created = await this.users.create({
      username: normalizedUsername,
      email: normalizedEmail,
      firstName: params.firstName.trim(),
      lastName: params.lastName.trim(),
      passwordHash,
    });

    return toAuthUser(created);
  }

  async login(email: string, password: string): Promise<LoginResult> {
    const normalizedEmail = email.trim().toLowerCase();
    const user = await this.users.findByEmail(normalizedEmail);

    if (!user) {
      await this.passwords.verifyDummy(password);
      throw new UnauthorizedError("Invalid email or password");
    }

    const valid = await this.passwords.verify(user.passwordHash, password);
    if (!valid) {
      throw new UnauthorizedError("Invalid email or password");
    }

    const rawSessionToken = crypto.randomBytes(32).toString("hex");
    const idHash = hashSessionToken(rawSessionToken);
    const expiresAt = new Date(Date.now() + this.sessionTtlMs);

    await this.sessions.create({
      idHash,
      userId: user.id,
      expiresAt,
    });

    return {
      user: toAuthUser(user),
      rawSessionToken,
      expiresAt,
    };
  }

  async authenticateSession(rawToken: string): Promise<AuthUser | null> {
    if (!rawToken || !/^[0-9a-f]{64}$/i.test(rawToken)) {
      return null;
    }

    const idHash = hashSessionToken(rawToken);
    const result = await this.sessions.findValidWithUser(idHash);
    return result ? result.user : null;
  }

  async logout(rawToken: string | undefined): Promise<void> {
    if (!rawToken || !/^[0-9a-f]{64}$/i.test(rawToken)) {
      return;
    }
    await this.sessions.deleteByIdHash(hashSessionToken(rawToken));
  }
}
