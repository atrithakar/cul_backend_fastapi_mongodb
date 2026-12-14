import crypto from "node:crypto";
import {
  ConflictError,
  EmailNotVerifiedError,
  UnauthorizedError,
  ValidationError,
  type AuthUser,
  type User,
} from "../models/auth.types.js";
import type {
  EmailVerificationRepository,
  PasswordResetRepository,
  SessionRepository,
  UserRepository,
} from "../repositories/interfaces.js";
import { checkPasswordPersonalInfo, strongPasswordSchema } from "../validators/auth.validator.js";
import type { EmailSender, PasswordResetMode } from "./email.service.js";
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

export interface SignupResult {
  user: AuthUser;
  verificationEmailSent: boolean;
}

export interface LoginResult {
  user: AuthUser;
  rawSessionToken: string;
  expiresAt: Date;
}

export interface EmailVerificationOptions {
  verifications: EmailVerificationRepository;
  sender: EmailSender;
  appBaseUrl: string;
  tokenTtlMs: number;
}

export interface PasswordResetOptions {
  resets: PasswordResetRepository;
  sender: EmailSender;
  appBaseUrl: string;
  tokenTtlMs: number;
}

function toAuthUser(user: User): AuthUser {
  return {
    id: user.id,
    username: user.username,
    email: user.email,
    firstName: user.firstName,
    lastName: user.lastName,
    emailVerifiedAt: user.emailVerifiedAt,
  };
}

/**
 * Hashes an opaque session or verification token with SHA-256 before storing or querying DB.
 * Storing only the digest means a read-only database dump cannot hijack sessions or links.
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
    private readonly emailVerification?: EmailVerificationOptions,
    private readonly passwordReset?: PasswordResetOptions,
  ) {}

  private async issueAndSendVerification(user: User, now = new Date()): Promise<boolean> {
    if (!this.emailVerification) {
      return true;
    }

    const rawToken = crypto.randomBytes(32).toString("hex");
    const tokenHash = hashSessionToken(rawToken);
    const expiresAt = new Date(now.getTime() + this.emailVerification.tokenTtlMs);

    await this.emailVerification.verifications.invalidateUnusedForUser(user.id);
    await this.emailVerification.verifications.create({
      userId: user.id,
      tokenHash,
      expiresAt,
    });

    const verificationUrl = `${this.emailVerification.appBaseUrl}/verify-email?token=${rawToken}`;
    const expiresHours = Math.max(
      1,
      Math.round(this.emailVerification.tokenTtlMs / (60 * 60 * 1000)),
    );

    try {
      await this.emailVerification.sender.sendVerificationEmail({
        to: user.email,
        username: user.username,
        verificationUrl,
        expiresHours,
      });
      return true;
    } catch (err) {
      console.error("[email] Failed to send verification email:", err);
      return false;
    }
  }

  async signup(params: SignupParams): Promise<SignupResult> {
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
    let created = await this.users.create({
      username: normalizedUsername,
      email: normalizedEmail,
      firstName: params.firstName.trim(),
      lastName: params.lastName.trim(),
      passwordHash,
    });

    if (!this.emailVerification) {
      created = (await this.users.markEmailVerified(created.id)) ?? created;
      return { user: toAuthUser(created), verificationEmailSent: true };
    }

    const verificationEmailSent = await this.issueAndSendVerification(created);
    return { user: toAuthUser(created), verificationEmailSent };
  }

  async verifyEmail(rawToken: string, now = new Date()): Promise<AuthUser> {
    if (!this.emailVerification) {
      throw new ValidationError("Email verification is not enabled.");
    }

    if (!rawToken || !/^[0-9a-f]{64}$/i.test(rawToken)) {
      throw new ValidationError("This verification link is invalid or has expired.");
    }

    const tokenHash = hashSessionToken(rawToken);
    const userId = await this.emailVerification.verifications.consumeToken(tokenHash, now);
    if (!userId) {
      throw new ValidationError("This verification link is invalid or has expired.");
    }

    await this.emailVerification.verifications.invalidateUnusedForUser(userId);
    const verifiedUser = await this.users.markEmailVerified(userId, now);
    if (!verifiedUser) {
      throw new ValidationError("This verification link is invalid or has expired.");
    }

    return toAuthUser(verifiedUser);
  }

  async resendVerification(email: string, now = new Date()): Promise<void> {
    if (!this.emailVerification) {
      return;
    }

    const normalizedEmail = email.trim().toLowerCase();
    const user = await this.users.findByEmail(normalizedEmail);
    if (!user || user.emailVerifiedAt !== null) {
      return;
    }

    await this.issueAndSendVerification(user, now);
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

    if (this.emailVerification && user.emailVerifiedAt === null) {
      throw new EmailNotVerifiedError();
    }

    const session = await this.createSessionForUser(user.id);

    return {
      user: toAuthUser(user),
      rawSessionToken: session.rawSessionToken,
      expiresAt: session.expiresAt,
    };
  }

  async createSessionForUser(
    userId: string,
    now = new Date(),
  ): Promise<{ rawSessionToken: string; expiresAt: Date }> {
    const rawSessionToken = crypto.randomBytes(32).toString("hex");
    const idHash = hashSessionToken(rawSessionToken);
    const expiresAt = new Date(now.getTime() + this.sessionTtlMs);

    await this.sessions.create({
      idHash,
      userId,
      expiresAt,
    });

    return { rawSessionToken, expiresAt };
  }

  async requestPasswordReset(
    email: string,
    mode: PasswordResetMode = "forgot",
    now = new Date(),
  ): Promise<boolean> {
    if (!this.passwordReset) {
      return false;
    }

    const normalizedEmail = email.trim().toLowerCase();
    const user = await this.users.findByEmail(normalizedEmail);
    if (!user) {
      return true;
    }

    const rawToken = crypto.randomBytes(32).toString("hex");
    const tokenHash = hashSessionToken(rawToken);
    const expiresAt = new Date(now.getTime() + this.passwordReset.tokenTtlMs);

    await this.passwordReset.resets.invalidateUnusedForUser(user.id);
    await this.passwordReset.resets.create({
      userId: user.id,
      tokenHash,
      expiresAt,
    });

    const resetUrl = `${this.passwordReset.appBaseUrl}/reset-password?token=${rawToken}`;
    const expiresHours = Math.max(
      1,
      Math.round(this.passwordReset.tokenTtlMs / (60 * 60 * 1000)),
    );

    try {
      await this.passwordReset.sender.sendPasswordResetEmail({
        to: user.email,
        username: user.username,
        resetUrl,
        expiresHours,
        mode,
      });
      return true;
    } catch (err) {
      console.error("[email] Failed to send password reset email:", err);
      return false;
    }
  }

  async validatePasswordResetToken(rawToken: string, now = new Date()): Promise<boolean> {
    if (!this.passwordReset || !rawToken || !/^[0-9a-f]{64}$/i.test(rawToken)) {
      return false;
    }
    const user = await this.passwordReset.resets.findValidUserByTokenHash(
      hashSessionToken(rawToken),
      now,
    );
    return user !== null;
  }

  async resetPassword(
    rawToken: string,
    newPassword: string,
    now = new Date(),
  ): Promise<AuthUser> {
    if (!this.passwordReset) {
      throw new ValidationError("Password reset is not enabled.");
    }

    if (!rawToken || !/^[0-9a-f]{64}$/i.test(rawToken)) {
      throw new ValidationError("This password reset link is invalid or has expired.");
    }

    const tokenHash = hashSessionToken(rawToken);
    const user = await this.passwordReset.resets.findValidUserByTokenHash(tokenHash, now);
    if (!user) {
      throw new ValidationError("This password reset link is invalid or has expired.");
    }

    const strengthCheck = strongPasswordSchema.safeParse(newPassword);
    if (!strengthCheck.success) {
      throw new ValidationError(
        strengthCheck.error.issues[0]?.message ?? "Password does not meet complexity requirements",
        "password",
      );
    }

    const personalInfoError = checkPasswordPersonalInfo(newPassword, {
      username: user.username,
      email: user.email,
    });
    if (personalInfoError) {
      throw new ValidationError(personalInfoError, "password");
    }

    if (await this.breachedPasswords.isBreached(newPassword)) {
      throw new ValidationError(
        "This password has appeared in a known data breach. Please choose a different password.",
        "password",
      );
    }

    const passwordHash = await this.passwords.hash(newPassword);
    const consumedUserId = await this.passwordReset.resets.consumeToken(tokenHash, now);
    if (!consumedUserId) {
      throw new ValidationError("This password reset link is invalid or has expired.");
    }

    await this.passwordReset.resets.invalidateUnusedForUser(consumedUserId);
    const updatedUser = await this.users.updatePasswordHash(consumedUserId, passwordHash, now);
    if (!updatedUser) {
      throw new ValidationError("This password reset link is invalid or has expired.");
    }

    await this.sessions.deleteAllForUser(consumedUserId);
    return toAuthUser(updatedUser);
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
