import { describe, expect, it } from "vitest";
import { ConflictError, UnauthorizedError } from "../src/models/auth.types.js";
import { AuthService, hashSessionToken } from "../src/services/auth.service.js";
import { Argon2PasswordService } from "../src/services/password.service.js";
import { InMemorySessionRepository, InMemoryUserRepository } from "./helpers/memory-repos.js";

function createTestAuthService(sessionTtlMs = 15 * 24 * 60 * 60 * 1000) {
  const userRepo = new InMemoryUserRepository();
  const sessionRepo = new InMemorySessionRepository(userRepo);
  const passwordService = new Argon2PasswordService();
  const authService = new AuthService(userRepo, sessionRepo, passwordService, sessionTtlMs);
  return { userRepo, sessionRepo, authService };
}

describe("AuthService", () => {
  it("hashes password with Argon2id and normalizes email on signup", async () => {
    const { userRepo, authService } = createTestAuthService();

    const user = await authService.signup({
      firstName: "Ada",
      lastName: "Lovelace",
      username: "ada_lovelace",
      email: "  ADA@Example.COM ",
      password: "correct-horse-battery-staple",
    });

    expect(user.email).toBe("ada@example.com");
    expect(user.username).toBe("ada_lovelace");

    const stored = await userRepo.findByEmail("ada@example.com");
    expect(stored?.passwordHash).toMatch(/^\$argon2id\$/);
    expect(stored?.passwordHash).not.toContain("correct-horse-battery-staple");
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
    const { sessionRepo, authService } = createTestAuthService();

    await authService.signup({
      firstName: "Grace",
      lastName: "Hopper",
      username: "ghopper",
      email: "grace@example.com",
      password: "compiler-password-123",
    });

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
    const { authService } = createTestAuthService(-1_000);

    await authService.signup({
      firstName: "Linus",
      lastName: "Torvalds",
      username: "ltorvalds",
      email: "linus@example.com",
      password: "kernel-password-123",
    });

    const { rawSessionToken } = await authService.login(
      "linus@example.com",
      "kernel-password-123",
    );
    expect(await authService.authenticateSession(rawSessionToken)).toBeNull();
  });

  it("warms up the dummy Argon2 hash cleanly", async () => {
    const passwordService = new Argon2PasswordService();
    await expect(passwordService.warmup()).resolves.toBeUndefined();
    await expect(passwordService.verifyDummy("some-password")).resolves.toBeUndefined();
  });
});
