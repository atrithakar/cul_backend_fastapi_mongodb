import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import type { AppConfig } from "../src/config/env.js";
import { NotFoundError } from "../src/models/auth.types.js";
import { AuthService } from "../src/services/auth.service.js";
import { Argon2PasswordService } from "../src/services/password.service.js";
import { hashApiToken, TokenService } from "../src/services/token.service.js";
import {
  InMemoryApiTokenRepository,
  InMemorySessionRepository,
  InMemoryUserRepository,
} from "./helpers/memory-repos.js";

function extractCsrfToken(html: string): string {
  const match = html.match(/name="_csrf"\s+value="([^"]+)"/);
  if (!match?.[1]) {
    throw new Error("Could not find _csrf hidden input in HTML");
  }
  return match[1];
}

function mergeCookies(existing: Map<string, string>, setCookies: string[]): string {
  for (const header of setCookies) {
    const [pair] = header.split(";");
    if (!pair) continue;
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim();
    const val = pair.slice(eq + 1).trim();
    if (val === "") {
      existing.delete(name);
    } else {
      existing.set(name, val);
    }
  }
  return Array.from(existing.entries())
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
}

describe("TokenService", () => {
  it("stores SHA-256 hash only, throttles lastUsedAt to 1/min, and rejects expired or revoked tokens", async () => {
    const userRepo = new InMemoryUserRepository();
    const sessionRepo = new InMemorySessionRepository(userRepo);
    const tokenRepo = new InMemoryApiTokenRepository(userRepo);
    const authService = new AuthService(
      userRepo,
      sessionRepo,
      new Argon2PasswordService(),
      15 * 24 * 60 * 60 * 1000,
    );
    const tokenService = new TokenService(tokenRepo);

    const { user } = await authService.signup({
      firstName: "Ada",
      lastName: "Lovelace",
      username: "ada_cli",
      email: "ada@example.com",
      password: "Correct-Horse-1",
    });

    const t0 = new Date("2026-01-01T00:00:00Z");
    const created = await tokenService.create(user.id, "laptop", 7, t0);
    expect(created.rawToken).toMatch(/^cul_[0-9a-f]{64}$/);

    const stored = tokenRepo.tokens.get(created.token.id);
    expect(stored?.tokenHash).toBe(hashApiToken(created.rawToken));
    expect(stored?.tokenHash).not.toBe(created.rawToken);

    // First auth sets lastUsedAt
    const auth1 = await tokenService.authenticate(created.rawToken, new Date("2026-01-01T00:00:10Z"));
    expect(auth1?.user.id).toBe(user.id);
    expect(tokenRepo.tokens.get(created.token.id)?.lastUsedAt).toEqual(
      new Date("2026-01-01T00:00:10Z"),
    );

    // Within 60s: does not update lastUsedAt
    await tokenService.authenticate(created.rawToken, new Date("2026-01-01T00:00:40Z"));
    expect(tokenRepo.tokens.get(created.token.id)?.lastUsedAt).toEqual(
      new Date("2026-01-01T00:00:10Z"),
    );

    // After 60s: updates lastUsedAt
    await tokenService.authenticate(created.rawToken, new Date("2026-01-01T00:01:15Z"));
    expect(tokenRepo.tokens.get(created.token.id)?.lastUsedAt).toEqual(
      new Date("2026-01-01T00:01:15Z"),
    );

    // Expired token is rejected
    expect(
      await tokenService.authenticate(created.rawToken, new Date("2026-01-09T00:00:00Z")),
    ).toBeNull();

    // Revoked token is rejected
    const forever = await tokenService.create(user.id, "ci", null, t0);
    await tokenService.revokeOwnToken(forever.token.id, user.id, new Date("2026-01-01T00:02:00Z"));
    expect(
      await tokenService.authenticate(forever.rawToken, new Date("2026-01-01T00:03:00Z")),
    ).toBeNull();

    // Cleanup removes expired tokens and tokens revoked >= 30 days ago, keeping recent revoked
    const recentRevoked = await tokenService.create(user.id, "recent-revoked", null, t0);
    await tokenService.revokeOwnToken(
      recentRevoked.token.id,
      user.id,
      new Date("2026-01-25T00:00:00Z"),
    );
    const active = await tokenService.create(user.id, "still-active", null, t0);

    const removed = await tokenRepo.deleteExpiredOrOldRevoked(new Date("2026-02-02T00:00:00Z"));
    expect(removed).toBe(2); // expired `created` + 32-day-old revoked `forever`
    expect(tokenRepo.tokens.has(recentRevoked.token.id)).toBe(true);
    expect(tokenRepo.tokens.has(active.token.id)).toBe(true);
  });

  it("prevents revoking another user's token", async () => {
    const userRepo = new InMemoryUserRepository();
    const sessionRepo = new InMemorySessionRepository(userRepo);
    const tokenRepo = new InMemoryApiTokenRepository(userRepo);
    const authService = new AuthService(
      userRepo,
      sessionRepo,
      new Argon2PasswordService(),
      15 * 24 * 60 * 60 * 1000,
    );
    const tokenService = new TokenService(tokenRepo);

    const { user: owner } = await authService.signup({
      firstName: "Owner",
      lastName: "One",
      username: "owner1",
      email: "owner1@example.com",
      password: "Correct-Horse-1",
    });
    const { user: other } = await authService.signup({
      firstName: "Other",
      lastName: "Two",
      username: "other2",
      email: "other2@example.com",
      password: "Correct-Horse-1",
    });

    const created = await tokenService.create(owner.id, "owner-token");
    await expect(tokenService.revokeOwnToken(created.token.id, other.id)).rejects.toThrow(
      NotFoundError,
    );
  });
});

describe("API & Web Token Routes", () => {
  const closers: (() => Promise<void>)[] = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
  });

  async function setupServer(maxTokenCreations = 10) {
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
    const passwordService = new Argon2PasswordService();
    const authService = new AuthService(
      userRepo,
      sessionRepo,
      passwordService,
      config.sessionTtlMs,
    );
    const tokenService = new TokenService(tokenRepo);

    const app = createApp({
      config,
      authService,
      tokenService,
      tokenRateLimitConfig: { windowMs: 60_000, maxTokenCreations },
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

    const addr = server.address() as AddressInfo;
    return { baseUrl: `http://127.0.0.1:${addr.port}`, authService, tokenService };
  }

  async function loginViaWeb(baseUrl: string, email: string, password: string) {
    const jar = new Map<string, string>();
    const page = await fetch(`${baseUrl}/login`);
    let cookie = mergeCookies(jar, page.headers.getSetCookie());
    const csrf = extractCsrfToken(await page.text());

    const res = await fetch(`${baseUrl}/login`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie,
      },
      body: new URLSearchParams({ _csrf: csrf, email, password }),
    });
    expect(res.status).toBe(303);
    cookie = mergeCookies(jar, res.headers.getSetCookie());
    return { cookie };
  }

  it("handles web token creation, one-time reveal, listing, ownership on revoke, and rate limit", async () => {
    const { baseUrl, authService, tokenService } = await setupServer(2);
    const { user: alice } = await authService.signup({
      firstName: "Alice",
      lastName: "Dev",
      username: "alice_dev",
      email: "alice@example.com",
      password: "Correct-Horse-1",
    });
    const { user: bob } = await authService.signup({
      firstName: "Bob",
      lastName: "Dev",
      username: "bob_dev",
      email: "bob@example.com",
      password: "Correct-Horse-1",
    });
    const bobToken = await tokenService.create(bob.id, "bobs-key");

    // Anonymous GET /tokens redirects to /login
    const anonTokens = await fetch(`${baseUrl}/tokens`, { redirect: "manual" });
    expect(anonTokens.status).toBe(303);
    expect(anonTokens.headers.get("location")).toBe("/login");

    const { cookie } = await loginViaWeb(baseUrl, "alice@example.com", "Correct-Horse-1");

    const listRes = await fetch(`${baseUrl}/tokens`, { headers: { cookie } });
    expect(listRes.status).toBe(200);
    const listHtml = await listRes.text();
    const csrf = extractCsrfToken(listHtml);

    // Create token -> raw token shown once
    const createRes = await fetch(`${baseUrl}/tokens`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie,
      },
      body: new URLSearchParams({ _csrf: csrf, name: "fedora-cli", expires_in_days: "30" }),
    });
    expect(createRes.status).toBe(201);
    const createHtml = await createRes.text();
    const rawMatch = createHtml.match(/cul_[0-9a-f]{64}/);
    expect(rawMatch?.[0]).toBeTruthy();
    const rawToken = rawMatch![0];

    // Subsequent GET /tokens lists metadata without the raw token
    const afterCreateList = await fetch(`${baseUrl}/tokens`, { headers: { cookie } });
    const afterHtml = await afterCreateList.text();
    expect(afterHtml).toContain("fedora-cli");
    expect(afterHtml).not.toContain(rawToken);
    const revokeCsrf = extractCsrfToken(afterHtml);

    // Cannot revoke Bob's token -> 404
    const crossRevoke = await fetch(`${baseUrl}/tokens/${bobToken.token.id}/revoke`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie,
      },
      body: new URLSearchParams({ _csrf: revokeCsrf }),
    });
    expect(crossRevoke.status).toBe(404);

    // Create 2nd token, then 3rd hits rate limit (maxTokenCreations=2)
    const create2 = await fetch(`${baseUrl}/tokens`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie,
      },
      body: new URLSearchParams({ _csrf: revokeCsrf, name: "ci-runner", expires_in_days: "" }),
    });
    expect(create2.status).toBe(201);

    const create3 = await fetch(`${baseUrl}/tokens`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie,
      },
      body: new URLSearchParams({ _csrf: revokeCsrf, name: "extra", expires_in_days: "" }),
    });
    expect(create3.status).toBe(429);

    // Revoke Alice's own token
    const aliceTokens = await tokenService.listForUser(alice.id);
    const ownId = aliceTokens[0]!.id;
    const revokeOwn = await fetch(`${baseUrl}/tokens/${ownId}/revoke`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie,
      },
      body: new URLSearchParams({ _csrf: revokeCsrf }),
    });
    expect(revokeOwn.status).toBe(303);
    expect(revokeOwn.headers.get("location")).toBe("/tokens?revoked=1");
  });

  it("enforces Bearer vs cookie rules on /api/v1/me and DELETE /api/v1/tokens/current", async () => {
    const { baseUrl, authService, tokenService } = await setupServer();
    const { user } = await authService.signup({
      firstName: "Grace",
      lastName: "Hopper",
      username: "ghopper",
      email: "grace@example.com",
      password: "Correct-Horse-1",
    });

    const { cookie } = await loginViaWeb(baseUrl, "grace@example.com", "Correct-Horse-1");
    const { rawToken } = await tokenService.create(user.id, "cli");

    // GET /api/v1/me works with cookie
    const meCookie = await fetch(`${baseUrl}/api/v1/me`, { headers: { cookie } });
    expect(meCookie.status).toBe(200);

    // GET /api/v1/me works with Bearer token
    const meBearer = await fetch(`${baseUrl}/api/v1/me`, {
      headers: { authorization: `Bearer ${rawToken}` },
    });
    expect(meBearer.status).toBe(200);
    expect(((await meBearer.json()) as { user: { username: string } }).user.username).toBe(
      "ghopper",
    );

    // Invalid Bearer MUST return 401 and NOT fall back to session cookie
    const badBearerWithCookie = await fetch(`${baseUrl}/api/v1/me`, {
      headers: {
        authorization: "Bearer cul_0000000000000000000000000000000000000000000000000000000000000000",
        cookie,
      },
    });
    expect(badBearerWithCookie.status).toBe(401);

    // Cookie-only request to DELETE /api/v1/tokens/current returns 401
    const deleteWithCookie = await fetch(`${baseUrl}/api/v1/tokens/current`, {
      method: "DELETE",
      headers: { cookie },
    });
    expect(deleteWithCookie.status).toBe(401);

    // Bearer token request to DELETE /api/v1/tokens/current revokes the token and returns 204
    const deleteWithToken = await fetch(`${baseUrl}/api/v1/tokens/current`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${rawToken}` },
    });
    expect(deleteWithToken.status).toBe(204);

    // Revoked token no longer works
    const meAfterRevoke = await fetch(`${baseUrl}/api/v1/me`, {
      headers: { authorization: `Bearer ${rawToken}` },
    });
    expect(meAfterRevoke.status).toBe(401);
  });

  it("ignores Bearer and garbage Authorization headers on web UI routes", async () => {
    const { baseUrl, authService, tokenService } = await setupServer();
    const { user } = await authService.signup({
      firstName: "Ada",
      lastName: "Lovelace",
      username: "ada_web_iso",
      email: "ada_iso@example.com",
      password: "Correct-Horse-1",
    });
    const { rawToken } = await tokenService.create(user.id, "cli-stolen");

    // Valid Bearer token on GET /profile and GET /tokens is treated as anonymous -> 303 to /login
    const profileRes = await fetch(`${baseUrl}/profile`, {
      redirect: "manual",
      headers: { authorization: `Bearer ${rawToken}` },
    });
    expect(profileRes.status).toBe(303);
    expect(profileRes.headers.get("location")).toBe("/login");

    const tokensRes = await fetch(`${baseUrl}/tokens`, {
      redirect: "manual",
      headers: { authorization: `Bearer ${rawToken}` },
    });
    expect(tokensRes.status).toBe(303);
    expect(tokensRes.headers.get("location")).toBe("/login");

    // Valid Bearer token + valid CSRF cookie/token on POST /tokens -> still anonymous (303 to /login)
    const jar = new Map<string, string>();
    const loginPage = await fetch(`${baseUrl}/login`);
    const csrfCookie = mergeCookies(jar, loginPage.headers.getSetCookie());
    const csrfToken = extractCsrfToken(await loginPage.text());

    const postTokensRes = await fetch(`${baseUrl}/tokens`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: csrfCookie,
        authorization: `Bearer ${rawToken}`,
      },
      body: new URLSearchParams({ _csrf: csrfToken, name: "minted-via-bearer" }),
    });
    expect(postTokensRes.status).toBe(303);
    expect(postTokensRes.headers.get("location")).toBe("/login");

    // Garbage Authorization header on web pages does not cause 401
    const garbageHome = await fetch(`${baseUrl}/`, {
      headers: { authorization: "Bearer totally-garbage-token" },
    });
    expect(garbageHome.status).toBe(200);

    const garbageProfile = await fetch(`${baseUrl}/profile`, {
      redirect: "manual",
      headers: { authorization: "Bearer totally-garbage-token" },
    });
    expect(garbageProfile.status).toBe(303);
    expect(garbageProfile.headers.get("location")).toBe("/login");
  });

  it("caps active tokens at 25 per user and returns 409 on the web page when exceeded", async () => {
    const { baseUrl, authService, tokenService } = await setupServer(100);
    const { user } = await authService.signup({
      firstName: "Cap",
      lastName: "Tester",
      username: "cap_tester",
      email: "cap@example.com",
      password: "violet-falcon-river-99",
    });

    // Create 25 active tokens directly, then try creating a 26th via POST /tokens
    for (let i = 1; i <= 25; i += 1) {
      await tokenService.create(user.id, `tok-${i}`);
    }

    const { cookie } = await loginViaWeb(baseUrl, "cap@example.com", "violet-falcon-river-99");
    const page = await fetch(`${baseUrl}/tokens`, { headers: { cookie } });
    const csrf = extractCsrfToken(await page.text());

    const overCapRes = await fetch(`${baseUrl}/tokens`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie,
      },
      body: new URLSearchParams({ _csrf: csrf, name: "tok-26", expires_in_days: "" }),
    });
    expect(overCapRes.status).toBe(409);
    expect(await overCapRes.text()).toContain("at most 25 active API tokens");

    // Revoking one token frees a slot
    const list = await tokenService.listForUser(user.id);
    await tokenService.revokeOwnToken(list[0]!.id, user.id);

    const retryRes = await fetch(`${baseUrl}/tokens`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie,
      },
      body: new URLSearchParams({ _csrf: csrf, name: "tok-replacement", expires_in_days: "" }),
    });
    expect(retryRes.status).toBe(201);
  });
});
