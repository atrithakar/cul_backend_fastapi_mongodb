import type { AddressInfo } from "node:net";
import express from "express";
import { afterEach, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import type { AppConfig } from "../src/config/env.js";
import { errorHandler } from "../src/middleware/error-handler.js";
import { AppError } from "../src/models/auth.types.js";
import { AuthService } from "../src/services/auth.service.js";
import { type Argon2Hasher, Argon2PasswordService } from "../src/services/password.service.js";
import { TokenService } from "../src/services/token.service.js";
import {
  InMemoryApiTokenRepository,
  InMemorySessionRepository,
  InMemoryUserRepository,
} from "./helpers/memory-repos.js";

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe("Argon2PasswordService semaphore", () => {
  it("caps concurrent operations and queue depth, throwing 503 BUSY when overloaded", async () => {
    const pending: ReturnType<typeof createDeferred<string>>[] = [];
    let currentRunning = 0;
    let maxObservedRunning = 0;

    const fakeHasher: Argon2Hasher = {
      hash: async () => {
        currentRunning += 1;
        maxObservedRunning = Math.max(maxObservedRunning, currentRunning);
        const d = createDeferred<string>();
        pending.push(d);
        try {
          return await d.promise;
        } finally {
          currentRunning -= 1;
        }
      },
      verify: async () => true,
    };

    const service = new Argon2PasswordService({
      maxConcurrent: 2,
      maxQueue: 2,
      hasher: fakeHasher,
    });

    // 2 active + 2 queued = 4 accepted
    const p1 = service.hash("pw1");
    const p2 = service.hash("pw2");
    const p3 = service.hash("pw3");
    const p4 = service.hash("pw4");

    // Wait a tick so p1 & p2 enter fakeHasher
    await Promise.resolve();
    expect(currentRunning).toBe(2);
    expect(pending).toHaveLength(2);

    // 5th exceeds maxConcurrent (2) + maxQueue (2) -> immediate 503 BUSY
    await expect(service.hash("pw5")).rejects.toMatchObject({
      statusCode: 503,
      code: "BUSY",
    });

    // Release first 2 -> queued 2 enter
    pending[0]!.resolve("h1");
    pending[1]!.resolve("h2");
    await expect(p1).resolves.toBe("h1");
    await expect(p2).resolves.toBe("h2");

    await Promise.resolve();
    expect(pending).toHaveLength(4);
    pending[2]!.resolve("h3");
    pending[3]!.resolve("h4");
    await expect(p3).resolves.toBe("h3");
    await expect(p4).resolves.toBe("h4");

    expect(maxObservedRunning).toBe(2);
  });
});

describe("Error handler body-parser & BUSY handling", () => {
  const closers: (() => Promise<void>)[] = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
  });

  async function startServer() {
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
      pwnedPasswordsCheck: false,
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
    );
    const tokenService = new TokenService(tokenRepo);

    const app = createApp({ config, authService, tokenService });
    const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
      const srv = app.listen(0, "127.0.0.1", () => resolve(srv));
    });
    closers.push(
      () =>
        new Promise<void>((resolve, reject) => {
          server.close((err) => (err ? reject(err) : resolve()));
        }),
    );

    return { baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}` };
  }

  it("returns 400 Malformed request body on invalid JSON and 413 on oversized JSON under /api/v1", async () => {
    const { baseUrl } = await startServer();

    const malformed = await fetch(`${baseUrl}/api/v1/me`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{bad json",
    });
    expect(malformed.status).toBe(400);
    expect(await malformed.json()).toEqual({ error: "Malformed request body" });

    const oversized = await fetch(`${baseUrl}/api/v1/me`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ pad: "x".repeat(20_000) }),
    });
    expect(oversized.status).toBe(413);
    expect(await oversized.json()).toEqual({ error: "Request body too large" });
  });

  it("sets Retry-After: 5 for 503 BUSY and sanitizes unknown 4xx error messages", async () => {
    const app = express();
    app.set("view engine", "ejs");

    app.get("/api/v1/busy", () => {
      throw new AppError(503, "BUSY", "Busy now");
    });
    app.get("/api/v1/raw4xx", () => {
      const err = new Error("secret internal parser detail") as Error & { status?: number };
      err.status = 415;
      throw err;
    });
    app.use(errorHandler);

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

    const busyRes = await fetch(`${baseUrl}/api/v1/busy`);
    expect(busyRes.status).toBe(503);
    expect(busyRes.headers.get("retry-after")).toBe("5");
    expect(await busyRes.json()).toEqual({ error: "Busy now" });

    const raw4xxRes = await fetch(`${baseUrl}/api/v1/raw4xx`);
    expect(raw4xxRes.status).toBe(415);
    const body = (await raw4xxRes.json()) as { error: string };
    expect(body.error).toBe("Unsupported media type");
    expect(body.error).not.toContain("secret internal");
  });
});
