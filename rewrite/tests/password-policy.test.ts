import crypto from "node:crypto";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createApp } from "../src/app.js";
import type { AppConfig } from "../src/config/env.js";
import { ValidationError } from "../src/models/auth.types.js";
import { AuthService } from "../src/services/auth.service.js";
import { Argon2PasswordService } from "../src/services/password.service.js";
import {
  type BreachedPasswordChecker,
  HibpBreachedPasswordChecker,
} from "../src/services/pwned-passwords.service.js";
import { TokenService } from "../src/services/token.service.js";
import { signupSchema } from "../src/validators/auth.validator.js";
import {
  InMemoryApiTokenRepository,
  InMemorySessionRepository,
  InMemoryUserRepository,
} from "./helpers/memory-repos.js";

describe("signupSchema password policy", () => {
  const baseInput = {
    first_name: "Ada",
    last_name: "Lovelace",
    email: "adalovelace@example.com",
    username: "ada_dev",
  };

  it("requires 1 uppercase, 1 number, and 1 special character within 10..128 chars", () => {
    expect(signupSchema.safeParse({ ...baseInput, password: "Velvet-Pine-9!" }).success).toBe(true);
    expect(
      signupSchema.safeParse({ ...baseInput, password: "velvet-pine-9!" }).success,
    ).toBe(false);
    expect(
      signupSchema.safeParse({ ...baseInput, password: "Velvet-Pine-Horizon!" }).success,
    ).toBe(false);
    expect(
      signupSchema.safeParse({ ...baseInput, password: "VelvetPine99" }).success,
    ).toBe(false);
    expect(
      signupSchema.safeParse({ ...baseInput, password: "Velvet Pine 9" }).success,
    ).toBe(false);
  });

  it("enforces 10..128 length bounds", () => {
    expect(signupSchema.safeParse({ ...baseInput, password: "Ab1!56789" }).success).toBe(false);
    expect(signupSchema.safeParse({ ...baseInput, password: `Ab1!${"x".repeat(125)}` }).success).toBe(
      false,
    );
    expect(signupSchema.safeParse({ ...baseInput, password: `Ab1!${"x".repeat(124)}` }).success).toBe(
      true,
    );
  });

  it("rejects passwords matching or containing username or email local-part when >= 4 chars", () => {
    expect(
      signupSchema.safeParse({ ...baseInput, password: "My_ADA_DEV_9!" }).success,
    ).toBe(false);
    expect(
      signupSchema.safeParse({ ...baseInput, password: "Secret_AdaLovelace_9!" }).success,
    ).toBe(false);

    // Parts shorter than 4 chars are not rejected for containment
    expect(
      signupSchema.safeParse({
        ...baseInput,
        username: "ada",
        email: "bob@example.com",
        password: "Ada_and_Bob_9!",
      }).success,
    ).toBe(true);
  });

  it("rejects reserved usernames case-insensitively", () => {
    for (const reserved of ["admin", "ADMIN", "Root", "cul", "cul_team", "registry", "me", "null"]) {
      const result = signupSchema.safeParse({
        ...baseInput,
        username: reserved,
        password: "velvet-pine-horizon",
      });
      expect(result.success).toBe(false);
      if (!result.success) {
        expect(result.error.issues[0]?.message).toBe("That username is reserved");
      }
    }
  });
});

describe("HibpBreachedPasswordChecker", () => {
  it("queries range API with Add-Padding and detects breached suffixes", async () => {
    const password = "velvet-pine-horizon-breached";
    const sha1 = crypto.createHash("sha1").update(password).digest("hex").toUpperCase();
    const prefix = sha1.slice(0, 5);
    const suffix = sha1.slice(5);

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      expect(String(input)).toBe(`https://api.pwnedpasswords.com/range/${prefix}`);
      expect((init?.headers as Record<string, string>)["Add-Padding"]).toBe("true");
      expect(init?.signal).toBeDefined();
      return new Response(`00000000000000000000000000000000000:0\n${suffix}:42\n`, {
        status: 200,
      });
    });

    const checker = new HibpBreachedPasswordChecker(mockFetch as typeof fetch);
    expect(await checker.isBreached(password)).toBe(true);
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it("ignores padded :0 entries and fails open on network errors or non-200 responses", async () => {
    const password = "velvet-pine-horizon-safe";
    const sha1 = crypto.createHash("sha1").update(password).digest("hex").toUpperCase();
    const suffix = sha1.slice(5);

    const paddedFetch = vi.fn(async () => new Response(`${suffix}:0\n`, { status: 200 }));
    const checkerPadded = new HibpBreachedPasswordChecker(paddedFetch as typeof fetch);
    expect(await checkerPadded.isBreached(password)).toBe(false);

    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => undefined);

    const errStatusFetch = vi.fn(async () => new Response("oops", { status: 503 }));
    const checker503 = new HibpBreachedPasswordChecker(errStatusFetch as typeof fetch);
    expect(await checker503.isBreached(password)).toBe(false);

    const networkErrFetch = vi.fn(async () => {
      throw new Error("ECONNRESET");
    });
    const checkerNet = new HibpBreachedPasswordChecker(networkErrFetch as typeof fetch);
    expect(await checkerNet.isBreached(password)).toBe(false);

    expect(warnSpy).toHaveBeenCalledTimes(2);
    warnSpy.mockRestore();
  });
});

describe("AuthService & signup route breached-password integration", () => {
  const closers: (() => Promise<void>)[] = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
  });

  it("rejects breached passwords in AuthService and returns 400 on POST /signup", async () => {
    const mockChecker: BreachedPasswordChecker = {
      isBreached: vi.fn(async () => true),
    };

    const config: AppConfig = {
      nodeEnv: "test",
      host: "127.0.0.1",
      port: 0,
      dbSsl: false,
      dbPoolMax: 10,
      csrfSecret: "test-csrf-secret-at-least-32-characters-long",
      sessionTtlMs: 15 * 24 * 60 * 60 * 1000,
      cookieSecure: false,
      trustProxy: false,
      maxUploadBytes: 10_485_760,
      pwnedPasswordsCheck: true,
      appBaseUrl: "http://localhost:8000",
      emailFrom: "CUL <no-reply@localhost>",
      emailVerificationTtlMs: 24 * 60 * 60 * 1000,
      passwordResetTtlMs: 60 * 60 * 1000,
    };

    const userRepo = new InMemoryUserRepository();
    const sessionRepo = new InMemorySessionRepository(userRepo);
    const tokenRepo = new InMemoryApiTokenRepository(userRepo);
    const authService = new AuthService(
      userRepo,
      sessionRepo,
      new Argon2PasswordService(),
      config.sessionTtlMs,
      mockChecker,
    );

    await expect(
      authService.signup({
        firstName: "Ada",
        lastName: "Lovelace",
        username: "ada_dev",
        email: "ada@example.com",
        password: "Velvet-Pine-9!",
      }),
    ).rejects.toThrow(ValidationError);

    const app = createApp({
      config,
      authService,
      tokenService: new TokenService(tokenRepo),
    });

    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const srv = app.listen(0, "127.0.0.1", () => resolve(srv));
    });
    closers.push(
      () =>
        new Promise<void>((resolve, reject) => {
          server.close((err) => (err ? reject(err) : resolve()));
        }),
    );

    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const page = await fetch(`${baseUrl}/signup`);
    const cookie = page.headers
      .getSetCookie()
      .map((h) => h.split(";")[0])
      .join("; ");
    const html = await page.text();
    const csrf = html.match(/name="_csrf"\s+value="([^"]+)"/)![1]!;

    const res = await fetch(`${baseUrl}/signup`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie },
      body: new URLSearchParams({
        _csrf: csrf,
        first_name: "Ada",
        last_name: "Lovelace",
        email: "ada@example.com",
        username: "ada_dev",
        password: "Velvet-Pine-9!",
      }),
    });

    expect(res.status).toBe(400);
    expect(await res.text()).toContain("known data breach");
  });
});
