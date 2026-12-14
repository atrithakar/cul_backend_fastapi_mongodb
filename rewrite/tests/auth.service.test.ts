import { describe, expect, it, vi } from "vitest";
import {
  ConflictError,
  EmailNotVerifiedError,
  UnauthorizedError,
  ValidationError,
} from "../src/models/auth.types.js";
import { AuthService, hashSessionToken } from "../src/services/auth.service.js";
import { ConsoleEmailSender } from "../src/services/email.service.js";
import { Argon2PasswordService } from "../src/services/password.service.js";
import { NoopBreachedPasswordChecker } from "../src/services/pwned-passwords.service.js";
import {
  InMemoryEmailSender,
  InMemoryEmailVerificationRepository,
  InMemoryPasswordResetRepository,
  InMemorySessionRepository,
  InMemoryUserRepository,
} from "./helpers/memory-repos.js";

function createTestAuthService(
  options: {
    sessionTtlMs?: number;
    verificationTtlMs?: number;
    passwordResetTtlMs?: number;
    withEmail?: boolean;
  } = {},
) {
  const userRepo = new InMemoryUserRepository();
  const sessionRepo = new InMemorySessionRepository(userRepo);
  const verificationRepo = new InMemoryEmailVerificationRepository();
  const passwordResetRepo = new InMemoryPasswordResetRepository(userRepo);
  const emailSender = new InMemoryEmailSender();
  const passwordService = new Argon2PasswordService();
  const withEmail = options.withEmail ?? true;

  const authService = new AuthService(
    userRepo,
    sessionRepo,
    passwordService,
    options.sessionTtlMs ?? 15 * 24 * 60 * 60 * 1000,
    new NoopBreachedPasswordChecker(),
    withEmail
      ? {
          verifications: verificationRepo,
          sender: emailSender,
          appBaseUrl: "http://localhost:8000",
          tokenTtlMs: options.verificationTtlMs ?? 24 * 60 * 60 * 1000,
        }
      : undefined,
    withEmail
      ? {
          resets: passwordResetRepo,
          sender: emailSender,
          appBaseUrl: "http://localhost:8000",
          tokenTtlMs: options.passwordResetTtlMs ?? 60 * 60 * 1000,
        }
      : undefined,
  );
  return {
    userRepo,
    sessionRepo,
    verificationRepo,
    passwordResetRepo,
    emailSender,
    authService,
  };
}

function extractVerificationToken(url: string): string {
  return new URL(url).searchParams.get("token") ?? "";
}

describe("AuthService", () => {
  it("hashes password with Argon2id, normalizes email, and sends verification email on signup", async () => {
    const { userRepo, verificationRepo, emailSender, authService } = createTestAuthService();

    const { user, verificationEmailSent } = await authService.signup({
      firstName: "Ada",
      lastName: "Lovelace",
      username: "ada_lovelace",
      email: "  ADA@Example.COM ",
      password: "correct-horse-battery-staple",
    });

    expect(verificationEmailSent).toBe(true);
    expect(user.email).toBe("ada@example.com");
    expect(user.username).toBe("ada_lovelace");
    expect(user.emailVerifiedAt).toBeNull();

    const stored = await userRepo.findByEmail("ada@example.com");
    expect(stored?.passwordHash).toMatch(/^\$argon2id\$/);
    expect(stored?.passwordHash).not.toContain("correct-horse-battery-staple");

    expect(emailSender.sent).toHaveLength(1);
    const rawToken = extractVerificationToken(emailSender.sent[0]!.verificationUrl);
    expect(rawToken).toMatch(/^[0-9a-f]{64}$/);
    const tokenRows = Array.from(verificationRepo.tokens.values());
    expect(tokenRows).toHaveLength(1);
    expect(tokenRows[0]!.tokenHash).toBe(hashSessionToken(rawToken));
    expect(tokenRows[0]!.tokenHash).not.toBe(rawToken);
  });

  it("blocks login until verified, consumes single-use token, and rejects expired tokens", async () => {
    const { emailSender, authService } = createTestAuthService({
      verificationTtlMs: 60 * 60 * 1000,
    });

    await authService.signup({
      firstName: "Grace",
      lastName: "Hopper",
      username: "ghopper",
      email: "grace@example.com",
      password: "compiler-password-123",
    });

    await expect(authService.login("grace@example.com", "compiler-password-123")).rejects.toThrow(
      EmailNotVerifiedError,
    );

    const rawToken = extractVerificationToken(emailSender.sent[0]!.verificationUrl);
    const verified = await authService.verifyEmail(rawToken);
    expect(verified.emailVerifiedAt).toBeInstanceOf(Date);

    // Single-use: reusing the token fails
    await expect(authService.verifyEmail(rawToken)).rejects.toThrow(ValidationError);

    // Login now succeeds
    const loginResult = await authService.login("GRACE@example.com", "compiler-password-123");
    expect(loginResult.user.username).toBe("ghopper");

    // Expired verification token is rejected
    const expiredSetup = createTestAuthService({ verificationTtlMs: -1_000 });
    await expiredSetup.authService.signup({
      firstName: "Expired",
      lastName: "User",
      username: "exp_user",
      email: "exp@example.com",
      password: "compiler-password-123",
    });
    const expToken = extractVerificationToken(expiredSetup.emailSender.sent[0]!.verificationUrl);
    await expect(expiredSetup.authService.verifyEmail(expToken)).rejects.toThrow(ValidationError);
  });

  it("invalidates previous unused tokens on resend and ignores unknown/verified emails", async () => {
    const { emailSender, authService } = createTestAuthService();

    await authService.signup({
      firstName: "Ada",
      lastName: "Lovelace",
      username: "ada_resend",
      email: "ada@example.com",
      password: "compiler-password-123",
    });
    const firstToken = extractVerificationToken(emailSender.sent[0]!.verificationUrl);

    await authService.resendVerification("ADA@example.com");
    expect(emailSender.sent).toHaveLength(2);
    const secondToken = extractVerificationToken(emailSender.sent[1]!.verificationUrl);
    expect(secondToken).not.toBe(firstToken);

    // First token was invalidated
    await expect(authService.verifyEmail(firstToken)).rejects.toThrow(ValidationError);
    await expect(authService.verifyEmail(secondToken)).resolves.toMatchObject({
      username: "ada_resend",
    });

    // Resend for already-verified or unknown email is a silent no-op
    await authService.resendVerification("ada@example.com");
    await authService.resendVerification("nobody@example.com");
    expect(emailSender.sent).toHaveLength(2);
  });

  it("handles email delivery errors on signup gracefully", async () => {
    const userRepo = new InMemoryUserRepository();
    const sessionRepo = new InMemorySessionRepository(userRepo);
    const verificationRepo = new InMemoryEmailVerificationRepository();
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);

    const authService = new AuthService(
      userRepo,
      sessionRepo,
      new Argon2PasswordService(),
      15 * 24 * 60 * 60 * 1000,
      new NoopBreachedPasswordChecker(),
      {
        verifications: verificationRepo,
        sender: {
          sendVerificationEmail: async () => {
            throw new Error("SMTP down");
          },
        },
        appBaseUrl: "http://localhost:8000",
        tokenTtlMs: 3600_000,
      },
    );

    const result = await authService.signup({
      firstName: "Mail",
      lastName: "Fail",
      username: "mail_fail",
      email: "mailfail@example.com",
      password: "compiler-password-123",
    });
    expect(result.verificationEmailSent).toBe(false);
    expect(errSpy).toHaveBeenCalled();
    errSpy.mockRestore();
  });

  it("rejects duplicate email and username case-insensitively", async () => {
    const { authService } = createTestAuthService();

    await authService.signup({
      firstName: "Ada",
      lastName: "Lovelace",
      username: "ada_dev",
      email: "ada@example.com",
      password: "super-secure-password",
    });

    await expect(
      authService.signup({
        firstName: "Other",
        lastName: "User",
        username: "other_user",
        email: "ADA@EXAMPLE.COM",
        password: "super-secure-password",
      }),
    ).rejects.toThrow(ConflictError);

    await expect(
      authService.signup({
        firstName: "Other",
        lastName: "User",
        username: "ADA_DEV",
        email: "other@example.com",
        password: "super-secure-password",
      }),
    ).rejects.toThrow(ConflictError);
  });

  it("stores hashed session token on login and authenticates/logs out", async () => {
    const { sessionRepo, emailSender, authService } = createTestAuthService();

    await authService.signup({
      firstName: "Grace",
      lastName: "Hopper",
      username: "ghopper",
      email: "grace@example.com",
      password: "compiler-password-123",
    });
    await authService.verifyEmail(extractVerificationToken(emailSender.sent[0]!.verificationUrl));

    const loginResult = await authService.login("GRACE@example.com", "compiler-password-123");
    expect(loginResult.rawSessionToken).toMatch(/^[0-9a-f]{64}$/);
    expect(sessionRepo.sessions.has(loginResult.rawSessionToken)).toBe(false);
    expect(sessionRepo.sessions.has(hashSessionToken(loginResult.rawSessionToken))).toBe(true);

    const authed = await authService.authenticateSession(loginResult.rawSessionToken);
    expect(authed?.username).toBe("ghopper");
    expect(authed?.email).toBe("grace@example.com");

    await authService.logout(loginResult.rawSessionToken);
    expect(await authService.authenticateSession(loginResult.rawSessionToken)).toBeNull();
  });

  it("rejects wrong password or unknown email with generic UnauthorizedError", async () => {
    const { authService } = createTestAuthService();

    await authService.signup({
      firstName: "Alan",
      lastName: "Turing",
      username: "aturing",
      email: "alan@example.com",
      password: "enigma-breaker-99",
    });

    await expect(authService.login("alan@example.com", "wrong-password")).rejects.toThrow(
      UnauthorizedError,
    );
    await expect(authService.login("nobody@example.com", "wrong-password")).rejects.toThrow(
      UnauthorizedError,
    );
  });

  it("rejects expired sessions", async () => {
    const { emailSender, authService } = createTestAuthService({ sessionTtlMs: -1_000 });

    await authService.signup({
      firstName: "Linus",
      lastName: "Torvalds",
      username: "ltorvalds",
      email: "linus@example.com",
      password: "kernel-password-123",
    });
    await authService.verifyEmail(extractVerificationToken(emailSender.sent[0]!.verificationUrl));

    const { rawSessionToken } = await authService.login(
      "linus@example.com",
      "kernel-password-123",
    );
    expect(await authService.authenticateSession(rawSessionToken)).toBeNull();
  });

  it("warms up the dummy Argon2 hash cleanly and logs via ConsoleEmailSender", async () => {
    const passwordService = new Argon2PasswordService();
    await expect(passwordService.warmup()).resolves.toBeUndefined();
    await expect(passwordService.verifyDummy("some-password")).resolves.toBeUndefined();

    const logSpy = vi.spyOn(console, "log").mockImplementation(() => undefined);
    const consoleSender = new ConsoleEmailSender();
    await consoleSender.sendVerificationEmail({
      to: "ada@example.com",
      username: "ada_dev",
      verificationUrl: "http://localhost:8000/verify-email?token=abc",
      expiresHours: 24,
    });
    await consoleSender.sendPasswordResetEmail({
      to: "ada@example.com",
      username: "ada_dev",
      resetUrl: "http://localhost:8000/reset-password?token=def",
      expiresHours: 1,
      mode: "change",
    });
    expect(logSpy).toHaveBeenCalledTimes(2);
    expect(logSpy.mock.calls[1]?.[0]).toContain("Change password");
    logSpy.mockRestore();
  });

  it("supports unified forgot/change password reset flow, policy enforcement, single-use tokens, and session revocation", async () => {
    const { emailSender, passwordResetRepo, authService } = createTestAuthService();

    await authService.signup({
      firstName: "Grace",
      lastName: "Hopper",
      username: "ghopper_reset",
      email: "grace.reset@example.com",
      password: "Initial!Password123",
    });
    await authService.verifyEmail(extractVerificationToken(emailSender.sent[0]!.verificationUrl));

    const existingSession = await authService.login(
      "grace.reset@example.com",
      "Initial!Password123",
    );
    expect(await authService.authenticateSession(existingSession.rawSessionToken)).not.toBeNull();

    // Unknown email does not emit an email
    await expect(authService.requestPasswordReset("nobody@example.com", "forgot")).resolves.toBe(
      true,
    );
    expect(emailSender.sentPasswordResets).toHaveLength(0);

    // First reset request (forgot) followed by second (change) invalidates the first token
    await expect(
      authService.requestPasswordReset("GRACE.RESET@example.com", "forgot"),
    ).resolves.toBe(true);
    await expect(
      authService.requestPasswordReset("grace.reset@example.com", "change"),
    ).resolves.toBe(true);
    expect(emailSender.sentPasswordResets).toHaveLength(2);
    expect(emailSender.sentPasswordResets[0]!.mode).toBe("forgot");
    expect(emailSender.sentPasswordResets[1]!.mode).toBe("change");

    const firstToken = extractVerificationToken(emailSender.sentPasswordResets[0]!.resetUrl);
    const secondToken = extractVerificationToken(emailSender.sentPasswordResets[1]!.resetUrl);
    expect(firstToken).not.toBe(secondToken);
    expect(await authService.validatePasswordResetToken(firstToken)).toBe(false);
    expect(await authService.validatePasswordResetToken(secondToken)).toBe(true);

    // Token hash is stored, never raw token
    const tokenRows = Array.from(passwordResetRepo.tokens.values());
    expect(tokenRows).toHaveLength(1);
    expect(tokenRows[0]!.tokenHash).toBe(hashSessionToken(secondToken));

    // Rejecting a weak/personal password must NOT consume the valid token
    await expect(
      authService.resetPassword(secondToken, "Contains!ghopper_reset1"),
    ).rejects.toThrow(ValidationError);
    expect(await authService.validatePasswordResetToken(secondToken)).toBe(true);

    // Valid reset updates password, consumes token, and revokes all existing sessions
    const updatedUser = await authService.resetPassword(secondToken, "Updated!Password456");
    expect(updatedUser.username).toBe("ghopper_reset");
    expect(await authService.validatePasswordResetToken(secondToken)).toBe(false);
    await expect(
      authService.resetPassword(secondToken, "Another!Password789"),
    ).rejects.toThrow(ValidationError);
    expect(await authService.authenticateSession(existingSession.rawSessionToken)).toBeNull();

    // Old password rejected, new password works
    await expect(
      authService.login("grace.reset@example.com", "Initial!Password123"),
    ).rejects.toThrow(UnauthorizedError);
    const afterLogin = await authService.login("grace.reset@example.com", "Updated!Password456");
    expect(afterLogin.user.username).toBe("ghopper_reset");

    // Expired token is rejected
    const expiredSetup = createTestAuthService({ passwordResetTtlMs: -1_000 });
    await expiredSetup.authService.signup({
      firstName: "Expired",
      lastName: "Reset",
      username: "exp_reset",
      email: "exp.reset@example.com",
      password: "Initial!Password123",
    });
    await expiredSetup.authService.requestPasswordReset("exp.reset@example.com", "forgot");
    const expiredToken = extractVerificationToken(
      expiredSetup.emailSender.sentPasswordResets[0]!.resetUrl,
    );
    expect(await expiredSetup.authService.validatePasswordResetToken(expiredToken)).toBe(false);
    await expect(
      expiredSetup.authService.resetPassword(expiredToken, "Updated!Password456"),
    ).rejects.toThrow(ValidationError);
  });
});
