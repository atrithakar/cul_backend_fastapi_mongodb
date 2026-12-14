import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import type { AppConfig } from "../src/config/env.js";
import { AuthService } from "../src/services/auth.service.js";
import { Argon2PasswordService } from "../src/services/password.service.js";
import { NoopBreachedPasswordChecker } from "../src/services/pwned-passwords.service.js";
import { TokenService } from "../src/services/token.service.js";
import {
  InMemoryApiTokenRepository,
  InMemoryEmailSender,
  InMemoryEmailVerificationRepository,
  InMemoryPasswordResetRepository,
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

describe("Web & API Auth Routes", () => {
  const closers: (() => Promise<void>)[] = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
  });

  async function startTestServer(
    options: {
      maxLoginAttempts?: number;
      maxPasswordResetRequests?: number;
      trustProxy?: number | false;
      cookieSecure?: boolean;
    } = {},
  ) {
    const maxLoginAttempts = options.maxLoginAttempts ?? 15;
    const config: AppConfig = {
      nodeEnv: "test",
      host: "127.0.0.1",
      port: 0,
      dbSsl: false,
      dbPoolMax: 10,
      csrfSecret: "test-csrf-secret-at-least-32-characters-long",
      sessionTtlMs: 15 * 24 * 60 * 60 * 1000,
      cookieSecure: options.cookieSecure ?? false,
      trustProxy: options.trustProxy ?? false,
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
    const verificationRepo = new InMemoryEmailVerificationRepository();
    const passwordResetRepo = new InMemoryPasswordResetRepository(userRepo);
    const emailSender = new InMemoryEmailSender();
    const passwordService = new Argon2PasswordService();
    const authService = new AuthService(
      userRepo,
      sessionRepo,
      passwordService,
      config.sessionTtlMs,
      new NoopBreachedPasswordChecker(),
      {
        verifications: verificationRepo,
        sender: emailSender,
        appBaseUrl: config.appBaseUrl,
        tokenTtlMs: config.emailVerificationTtlMs,
      },
      {
        resets: passwordResetRepo,
        sender: emailSender,
        appBaseUrl: config.appBaseUrl,
        tokenTtlMs: config.passwordResetTtlMs,
      },
    );
    const tokenService = new TokenService(tokenRepo);

    const app = createApp({
      config,
      authService,
      tokenService,
      rateLimitConfig: {
        windowMs: 60_000,
        maxLoginAttempts,
        maxSignupAttempts: 10,
        maxPasswordResetRequests: options.maxPasswordResetRequests ?? 5,
      },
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
    return { baseUrl: `http://127.0.0.1:${addr.port}`, emailSender };
  }

  it("renders login and signup pages with security headers and CSRF tokens", async () => {
    const { baseUrl } = await startTestServer();

    const loginRes = await fetch(`${baseUrl}/login`);
    expect(loginRes.status).toBe(200);
    expect(loginRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(loginRes.headers.get("x-frame-options")).toBe("DENY");
    expect(loginRes.headers.get("content-security-policy")).toContain("script-src 'self'");

    const loginHtml = await loginRes.text();
    expect(loginHtml).toContain('action="/login"');
    expect(loginHtml).toContain('href="/login"');
    expect(loginHtml).toContain('href="/signup"');
    expect(extractCsrfToken(loginHtml)).toMatch(/^[0-9a-f]{32}\.[0-9a-f]{64}$/);

    const homeRes = await fetch(`${baseUrl}/`);
    expect(homeRes.status).toBe(200);
    const homeHtml = await homeRes.text();
    expect(homeHtml).toContain("Browse modules (coming soon)");
    expect(homeHtml).toContain('href="/login"');
    expect(homeHtml).toContain('href="/signup"');
    expect(homeHtml).not.toContain('action="/logout"');

    const anonProfileRes = await fetch(`${baseUrl}/profile`, { redirect: "manual" });
    expect(anonProfileRes.status).toBe(303);
    expect(anonProfileRes.headers.get("location")).toBe("/login");

    const signupRes = await fetch(`${baseUrl}/signup`);
    expect(signupRes.status).toBe(200);
    const signupHtml = await signupRes.text();
    expect(signupHtml).toContain('action="/signup"');
    expect(extractCsrfToken(signupHtml)).toMatch(/^[0-9a-f]{32}\.[0-9a-f]{64}$/);
  });

  it("rejects POST /signup and POST /login without a valid CSRF token", async () => {
    const { baseUrl } = await startTestServer();

    const res = await fetch(`${baseUrl}/signup`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        first_name: "Ada",
        last_name: "Lovelace",
        email: "ada@example.com",
        username: "ada_dev",
        password: "Violet-Falcon-99!",
      }),
    });

    expect(res.status).toBe(403);
  });

  it("completes signup, email verification, resend, login, /api/v1/me, and logout flow", async () => {
    const { baseUrl, emailSender } = await startTestServer();
    const jar = new Map<string, string>();

    // 1. Load signup page & CSRF token
    const signupPage = await fetch(`${baseUrl}/signup`);
    const cookieHeader1 = mergeCookies(jar, signupPage.headers.getSetCookie());
    expect(signupPage.headers.getSetCookie().join(";")).toContain("HttpOnly");
    expect(signupPage.headers.getSetCookie().join(";")).toContain("SameSite=Lax");
    const signupCsrf = extractCsrfToken(await signupPage.text());

    // 2. Submit invalid signup -> 400 with preserved fields
    const badSignup = await fetch(`${baseUrl}/signup`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: cookieHeader1,
      },
      body: new URLSearchParams({
        _csrf: signupCsrf,
        first_name: "Ada",
        last_name: "Lovelace",
        email: "ada@example.com",
        username: "ab", // too short
        password: "short",
      }),
    });
    expect(badSignup.status).toBe(400);
    const badSignupHtml = await badSignup.text();
    expect(badSignupHtml).toContain('value="ada@example.com"');
    const retryCsrf = extractCsrfToken(badSignupHtml);

    // 3. Submit valid signup -> 303 to /login?registered=1
    const goodSignup = await fetch(`${baseUrl}/signup`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: cookieHeader1,
      },
      body: new URLSearchParams({
        _csrf: retryCsrf,
        first_name: "Ada",
        last_name: "Lovelace",
        email: "ada@example.com",
        username: "ada_dev",
        password: "Violet-Falcon-99!",
      }),
    });
    expect(goodSignup.status).toBe(303);
    expect(goodSignup.headers.get("location")).toBe("/login?registered=1");

    // 4. Duplicate signup -> 409
    const dupSignup = await fetch(`${baseUrl}/signup`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: cookieHeader1,
      },
      body: new URLSearchParams({
        _csrf: retryCsrf,
        first_name: "Ada",
        last_name: "Lovelace",
        email: "ada@example.com",
        username: "ada_dev2",
        password: "Violet-Falcon-99!",
      }),
    });
    expect(dupSignup.status).toBe(409);

    // 5. Unauthenticated /api/v1/me -> 401
    const unauthedMe = await fetch(`${baseUrl}/api/v1/me`);
    expect(unauthedMe.status).toBe(401);

    // 6. Load login page & submit wrong password -> 401
    const loginPage = await fetch(`${baseUrl}/login?registered=1`, {
      headers: { cookie: cookieHeader1 },
    });
    const loginHtml = await loginPage.text();
    expect(loginHtml).toContain("Please check your email");
    const loginCsrf = extractCsrfToken(loginHtml);

    const wrongLogin = await fetch(`${baseUrl}/login`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: cookieHeader1,
      },
      body: new URLSearchParams({
        _csrf: loginCsrf,
        email: "ada@example.com",
        password: "wrong-password",
      }),
    });
    expect(wrongLogin.status).toBe(401);
    expect(await wrongLogin.text()).toContain("Invalid email or password.");

    // 6b. Login before verifying email -> 403 with resend link
    const unverifiedLogin = await fetch(`${baseUrl}/login`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: cookieHeader1,
      },
      body: new URLSearchParams({
        _csrf: loginCsrf,
        email: "ADA@example.com",
        password: "Violet-Falcon-99!",
      }),
    });
    expect(unverifiedLogin.status).toBe(403);
    const unverifiedHtml = await unverifiedLogin.text();
    expect(unverifiedHtml).toContain("Please verify your email address");
    expect(unverifiedHtml).toContain('href="/resend-verification"');

    // 6c. Resend verification email invalidates old token and sends a new link
    expect(emailSender.sent).toHaveLength(1);
    const oldToken = new URL(emailSender.sent[0]!.verificationUrl).searchParams.get("token")!;

    const resendPage = await fetch(`${baseUrl}/resend-verification`, {
      headers: { cookie: cookieHeader1 },
    });
    expect(resendPage.status).toBe(200);
    const resendCsrf = extractCsrfToken(await resendPage.text());

    const resendPost = await fetch(`${baseUrl}/resend-verification`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: cookieHeader1,
      },
      body: new URLSearchParams({ _csrf: resendCsrf, email: "ada@example.com" }),
    });
    expect(resendPost.status).toBe(200);
    expect(await resendPost.text()).toContain("If an unverified account matches");
    expect(emailSender.sent).toHaveLength(2);

    const oldVerify = await fetch(`${baseUrl}/verify-email?token=${oldToken}`);
    expect(oldVerify.status).toBe(400);

    const newToken = new URL(emailSender.sent[1]!.verificationUrl).searchParams.get("token")!;
    const newVerify = await fetch(`${baseUrl}/verify-email?token=${newToken}`, {
      redirect: "manual",
    });
    expect(newVerify.status).toBe(303);
    expect(newVerify.headers.get("location")).toBe("/login?verified=1");

    // 7. Submit valid login -> 303 to /profile, sets HttpOnly session cookie
    const goodLogin = await fetch(`${baseUrl}/login`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: cookieHeader1,
      },
      body: new URLSearchParams({
        _csrf: loginCsrf,
        email: "ADA@example.com",
        password: "Violet-Falcon-99!",
      }),
    });
    expect(goodLogin.status).toBe(303);
    expect(goodLogin.headers.get("location")).toBe("/profile");
    const sessionCookies = goodLogin.headers.getSetCookie();
    expect(sessionCookies.join(";")).toContain("cul_session=");
    expect(sessionCookies.join(";")).toContain("HttpOnly");
    const authedCookieHeader = mergeCookies(jar, sessionCookies);

    // 8. Access home, profile & /api/v1/me while authenticated
    const authedHomeRes = await fetch(`${baseUrl}/`, { headers: { cookie: authedCookieHeader } });
    expect(authedHomeRes.status).toBe(200);
    const authedHomeHtml = await authedHomeRes.text();
    expect(authedHomeHtml).toContain("Browse modules (coming soon)");
    expect(authedHomeHtml).toContain('href="/profile"');
    expect(authedHomeHtml).toContain('action="/logout"');

    const loginWhileAuthed = await fetch(`${baseUrl}/login`, {
      redirect: "manual",
      headers: { cookie: authedCookieHeader },
    });
    expect(loginWhileAuthed.status).toBe(303);
    expect(loginWhileAuthed.headers.get("location")).toBe("/profile");

    const signupWhileAuthed = await fetch(`${baseUrl}/signup`, {
      redirect: "manual",
      headers: { cookie: authedCookieHeader },
    });
    expect(signupWhileAuthed.status).toBe(303);
    expect(signupWhileAuthed.headers.get("location")).toBe("/profile");

    const profileRes = await fetch(`${baseUrl}/profile`, {
      headers: { cookie: authedCookieHeader },
    });
    expect(profileRes.status).toBe(200);
    const profileHtml = await profileRes.text();
    expect(profileHtml).toContain("@ada_dev");
    const logoutCsrf = extractCsrfToken(profileHtml);

    const meRes = await fetch(`${baseUrl}/api/v1/me`, {
      headers: { cookie: authedCookieHeader },
    });
    expect(meRes.status).toBe(200);
    const meJson = (await meRes.json()) as { user: Record<string, unknown> };
    expect(meJson.user.username).toBe("ada_dev");
    expect(meJson.user.email).toBe("ada@example.com");
    expect(meJson.user.passwordHash).toBeUndefined();

    // 9. Logout via POST /logout -> clears session
    const logoutRes = await fetch(`${baseUrl}/logout`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: authedCookieHeader,
      },
      body: new URLSearchParams({ _csrf: logoutCsrf }),
    });
    expect(logoutRes.status).toBe(303);
    expect(logoutRes.headers.get("location")).toBe("/login?logged_out=1");

    const meAfterLogout = await fetch(`${baseUrl}/api/v1/me`, {
      headers: { cookie: authedCookieHeader },
    });
    expect(meAfterLogout.status).toBe(401);
  });

  it("rate limits repeated login attempts", async () => {
    const { baseUrl } = await startTestServer({ maxLoginAttempts: 2 });
    const jar = new Map<string, string>();

    const loginPage = await fetch(`${baseUrl}/login`);
    const cookieHeader = mergeCookies(jar, loginPage.headers.getSetCookie());
    const csrf = extractCsrfToken(await loginPage.text());

    for (let i = 0; i < 2; i += 1) {
      const res = await fetch(`${baseUrl}/login`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          cookie: cookieHeader,
        },
        body: new URLSearchParams({
          _csrf: csrf,
          email: "test@example.com",
          password: "wrong-password",
        }),
      });
      expect(res.status).toBe(401);
    }

    const limitedRes = await fetch(`${baseUrl}/login`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: cookieHeader,
      },
      body: new URLSearchParams({
        _csrf: csrf,
        email: "test@example.com",
        password: "wrong-password",
      }),
    });
    expect(limitedRes.status).toBe(429);
    expect(await limitedRes.text()).toContain("Too many login attempts");
  });

  it("enforces password length, complexity, and personal-info rules on signup", async () => {
    const { baseUrl } = await startTestServer();
    const jar = new Map<string, string>();

    const signupPage = await fetch(`${baseUrl}/signup`);
    const cookieHeader = mergeCookies(jar, signupPage.headers.getSetCookie());
    const csrf = extractCsrfToken(await signupPage.text());

    const invalidPasswords = [
      "Short1!ab", // 9 chars (too short)
      `A1!${"a".repeat(126)}`, // 129 chars (too long)
      "lowercase1!xyz", // missing uppercase
      "Uppercase!xyz", // missing digit
      "Uppercase1xyz", // missing special char
      "Uppercase 1xyz", // space is not counted as special char
      "My_ada_dev_9!", // contains username (>= 4 chars)
      "Secret_Ada.Lovelace_9!", // contains email local part (>= 4 chars, case-insensitive)
    ];

    for (const password of invalidPasswords) {
      const res = await fetch(`${baseUrl}/signup`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          cookie: cookieHeader,
        },
        body: new URLSearchParams({
          _csrf: csrf,
          first_name: "Ada",
          last_name: "Lovelace",
          email: "ada.lovelace@example.com",
          username: "ada_dev",
          password,
        }),
      });
      expect(res.status).toBe(400);
    }

    const okRes = await fetch(`${baseUrl}/signup`, {
      method: "POST",
      redirect: "manual",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: cookieHeader,
      },
      body: new URLSearchParams({
        _csrf: csrf,
        first_name: "Ada",
        last_name: "Lovelace",
        email: "ada.lovelace@example.com",
        username: "ada_dev",
        password: "Velvet-Pine-9!",
      }),
    });
    expect(okRes.status).toBe(303);
  });

  it("keys rate limiter on X-Forwarded-For only when trustProxy hop count is enabled", async () => {
    // trustProxy = 1: different X-Forwarded-For IPs get separate rate limit buckets
    const trusted = await startTestServer({ maxLoginAttempts: 1, trustProxy: 1 });
    const jarTrusted = new Map<string, string>();
    const trustedPage = await fetch(`${trusted.baseUrl}/login`);
    const trustedCookie = mergeCookies(jarTrusted, trustedPage.headers.getSetCookie());
    const trustedCsrf = extractCsrfToken(await trustedPage.text());

    const client1Attempt1 = await fetch(`${trusted.baseUrl}/login`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: trustedCookie,
        "x-forwarded-for": "203.0.113.10",
      },
      body: new URLSearchParams({
        _csrf: trustedCsrf,
        email: "user@example.com",
        password: "wrong-password",
      }),
    });
    expect(client1Attempt1.status).toBe(401);

    const client1Attempt2 = await fetch(`${trusted.baseUrl}/login`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: trustedCookie,
        "x-forwarded-for": "203.0.113.10",
      },
      body: new URLSearchParams({
        _csrf: trustedCsrf,
        email: "user@example.com",
        password: "wrong-password",
      }),
    });
    expect(client1Attempt2.status).toBe(429);

    const client2Attempt1 = await fetch(`${trusted.baseUrl}/login`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: trustedCookie,
        "x-forwarded-for": "203.0.113.20",
      },
      body: new URLSearchParams({
        _csrf: trustedCsrf,
        email: "user@example.com",
        password: "wrong-password",
      }),
    });
    expect(client2Attempt1.status).toBe(401);

    // trustProxy = false: X-Forwarded-For is ignored; requests share the socket IP bucket
    const untrusted = await startTestServer({ maxLoginAttempts: 1, trustProxy: false });
    const jarUntrusted = new Map<string, string>();
    const untrustedPage = await fetch(`${untrusted.baseUrl}/login`);
    const untrustedCookie = mergeCookies(jarUntrusted, untrustedPage.headers.getSetCookie());
    const untrustedCsrf = extractCsrfToken(await untrustedPage.text());

    const firstDirect = await fetch(`${untrusted.baseUrl}/login`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: untrustedCookie,
        "x-forwarded-for": "203.0.113.10",
      },
      body: new URLSearchParams({
        _csrf: untrustedCsrf,
        email: "user@example.com",
        password: "wrong-password",
      }),
    });
    expect(firstDirect.status).toBe(401);

    const secondSpoofed = await fetch(`${untrusted.baseUrl}/login`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: untrustedCookie,
        "x-forwarded-for": "203.0.113.20",
      },
      body: new URLSearchParams({
        _csrf: untrustedCsrf,
        email: "user@example.com",
        password: "wrong-password",
      }),
    });
    expect(secondSpoofed.status).toBe(429);
  });

  it("sets HTTP hardening headers, conditional HSTS, and Cache-Control: no-store except on static files", async () => {
    const insecure = await startTestServer({ cookieSecure: false });

    const pageRes = await fetch(`${insecure.baseUrl}/login`);
    expect(pageRes.status).toBe(200);
    expect(pageRes.headers.get("x-powered-by")).toBeNull();
    expect(pageRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(pageRes.headers.get("x-frame-options")).toBe("DENY");
    expect(pageRes.headers.get("referrer-policy")).toBe("same-origin");
    const csp = pageRes.headers.get("content-security-policy") ?? "";
    expect(csp).toContain("base-uri 'self'");
    expect(csp).toContain("object-src 'none'");
    expect(pageRes.headers.get("strict-transport-security")).toBeNull();
    expect(pageRes.headers.get("cache-control")).toBe("no-store");

    const redirectRes = await fetch(`${insecure.baseUrl}/profile`, { redirect: "manual" });
    expect(redirectRes.status).toBe(303);
    expect(redirectRes.headers.get("cache-control")).toBe("no-store");

    const apiRes = await fetch(`${insecure.baseUrl}/api/v1/me`);
    expect(apiRes.status).toBe(401);
    expect(apiRes.headers.get("cache-control")).toBe("no-store");

    const staticRes = await fetch(`${insecure.baseUrl}/static/css/auth.css`);
    expect(staticRes.status).toBe(200);
    expect(staticRes.headers.get("cache-control")).not.toContain("no-store");

    const secure = await startTestServer({ cookieSecure: true });
    const hstsRes = await fetch(`${secure.baseUrl}/`);
    expect(hstsRes.status).toBe(200);
    expect(hstsRes.headers.get("strict-transport-security")).toBe("max-age=15552000");
  });

  it("reports readiness on GET /healthz with 200 or 503", async () => {
    const { baseUrl } = await startTestServer();
    const okRes = await fetch(`${baseUrl}/healthz`);
    expect(okRes.status).toBe(200);
    expect(okRes.headers.get("cache-control")).toBe("no-store");
    expect(await okRes.json()).toEqual({ status: "ok" });

    const failingConfig: AppConfig = {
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
    const failingApp = createApp({
      config: failingConfig,
      authService: new AuthService(
        userRepo,
        new InMemorySessionRepository(userRepo),
        new Argon2PasswordService(),
        failingConfig.sessionTtlMs,
      ),
      tokenService: new TokenService(new InMemoryApiTokenRepository(userRepo)),
      checkReady: async () => {
        throw new Error("db down");
      },
    });
    const srv = await new Promise<ReturnType<typeof failingApp.listen>>((resolve) => {
      const s = failingApp.listen(0, "127.0.0.1", () => resolve(s));
    });
    closers.push(
      () =>
        new Promise<void>((resolve, reject) => {
          srv.close((err) => (err ? reject(err) : resolve()));
        }),
    );

    const failRes = await fetch(
      `http://127.0.0.1:${(srv.address() as AddressInfo).port}/healthz`,
    );
    expect(failRes.status).toBe(503);
    expect(await failRes.json()).toEqual({ status: "unavailable" });
  });

  it("supports unified forgot-password (logged out) and change-password (logged in) flows", async () => {
    const { baseUrl, emailSender } = await startTestServer({ maxPasswordResetRequests: 10 });

    // Sign up and verify a user
    const signupPage = await fetch(`${baseUrl}/signup`);
    const signupCookies = new Map<string, string>();
    let cookieHeader = mergeCookies(signupCookies, signupPage.headers.getSetCookie());
    const signupCsrf = extractCsrfToken(await signupPage.text());

    await fetch(`${baseUrl}/signup`, {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: cookieHeader },
      body: new URLSearchParams({
        _csrf: signupCsrf,
        first_name: "Ada",
        last_name: "Lovelace",
        email: "ada.flow@example.com",
        username: "ada_flow",
        password: "Initial!Password123",
      }),
    });

    const verifyUrl = new URL(emailSender.sent[0]!.verificationUrl);
    await fetch(`${baseUrl}${verifyUrl.pathname}${verifyUrl.search}`, { redirect: "manual" });

    // 1. Logged out: /change-password redirects to /forgot-password, /login links to it
    const loginHtml = await (await fetch(`${baseUrl}/login`)).text();
    expect(loginHtml).toContain('href="/forgot-password"');

    const anonChangeRes = await fetch(`${baseUrl}/change-password`, { redirect: "manual" });
    expect(anonChangeRes.status).toBe(303);
    expect(anonChangeRes.headers.get("location")).toBe("/forgot-password");

    const forgotPage = await fetch(`${baseUrl}/forgot-password`);
    expect(forgotPage.status).toBe(200);
    const anonCookies = new Map<string, string>();
    const anonCookieHeader = mergeCookies(anonCookies, forgotPage.headers.getSetCookie());
    const forgotHtml = await forgotPage.text();
    expect(forgotHtml).toContain("<h1>Forgot Password</h1>");
    expect(forgotHtml).toContain('action="/forgot-password"');
    const forgotCsrf = extractCsrfToken(forgotHtml);

    // Submit forgot-password form
    const forgotPost = await fetch(`${baseUrl}/forgot-password`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: anonCookieHeader },
      body: new URLSearchParams({
        _csrf: forgotCsrf,
        email: "ada.flow@example.com",
      }),
    });
    expect(forgotPost.status).toBe(200);
    expect(await forgotPost.text()).toContain(
      "If an account matches that email, a password reset link has been sent.",
    );
    expect(emailSender.sentPasswordResets).toHaveLength(1);
    expect(emailSender.sentPasswordResets[0]!.mode).toBe("forgot");

    // Open reset link while logged out -> Reset Password UI
    const resetUrl1 = new URL(emailSender.sentPasswordResets[0]!.resetUrl);
    const resetPage1 = await fetch(`${baseUrl}${resetUrl1.pathname}${resetUrl1.search}`);
    expect(resetPage1.status).toBe(200);
    const resetCookieHeader1 = mergeCookies(
      new Map<string, string>(),
      resetPage1.headers.getSetCookie(),
    );
    const resetHtml1 = await resetPage1.text();
    expect(resetHtml1).toContain("<h1>Reset Password</h1>");
    const resetCsrf1 = extractCsrfToken(resetHtml1);
    const resetToken1 = resetUrl1.searchParams.get("token") ?? "";

    // Mismatched passwords return 400 without burning the token
    const mismatchRes = await fetch(`${baseUrl}/reset-password`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: resetCookieHeader1 },
      body: new URLSearchParams({
        _csrf: resetCsrf1,
        token: resetToken1,
        password: "Reset!Password456",
        confirm_password: "Different!Password456",
      }),
    });
    expect(mismatchRes.status).toBe(400);
    expect(await mismatchRes.text()).toContain("Passwords do not match");

    // Valid reset completes and redirects to /login?password_reset=1
    const resetOkRes = await fetch(`${baseUrl}/reset-password`, {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: resetCookieHeader1 },
      body: new URLSearchParams({
        _csrf: resetCsrf1,
        token: resetToken1,
        password: "Reset!Password456",
        confirm_password: "Reset!Password456",
      }),
    });
    expect(resetOkRes.status).toBe(303);
    expect(resetOkRes.headers.get("location")).toBe("/login?password_reset=1");

    const postResetLoginPage = await fetch(`${baseUrl}/login?password_reset=1`);
    expect(await postResetLoginPage.text()).toContain(
      "Password updated! You can now log in with your new password.",
    );

    // 2. Log in with the new password and test the "Change Password" cosmetic flow
    const jar1 = new Map<string, string>();
    const loginGet1 = await fetch(`${baseUrl}/login`);
    let c1 = mergeCookies(jar1, loginGet1.headers.getSetCookie());
    const csrf1 = extractCsrfToken(await loginGet1.text());

    const loginPost1 = await fetch(`${baseUrl}/login`, {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: c1 },
      body: new URLSearchParams({
        _csrf: csrf1,
        email: "ada.flow@example.com",
        password: "Reset!Password456",
      }),
    });
    expect(loginPost1.status).toBe(303);
    c1 = mergeCookies(jar1, loginPost1.headers.getSetCookie());

    // Create a second session (jar2) to verify other sessions are revoked after password change
    const jar2 = new Map<string, string>();
    const loginGet2 = await fetch(`${baseUrl}/login`);
    let c2 = mergeCookies(jar2, loginGet2.headers.getSetCookie());
    const csrf2 = extractCsrfToken(await loginGet2.text());
    const loginPost2 = await fetch(`${baseUrl}/login`, {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: c2 },
      body: new URLSearchParams({
        _csrf: csrf2,
        email: "ada.flow@example.com",
        password: "Reset!Password456",
      }),
    });
    expect(loginPost2.status).toBe(303);
    c2 = mergeCookies(jar2, loginPost2.headers.getSetCookie());

    // /profile has Change Password link; /forgot-password redirects to /change-password when logged in
    const profileRes = await fetch(`${baseUrl}/profile`, { headers: { cookie: c1 } });
    expect(await profileRes.text()).toContain('href="/change-password"');

    const authForgotRes = await fetch(`${baseUrl}/forgot-password`, {
      redirect: "manual",
      headers: { cookie: c1 },
    });
    expect(authForgotRes.status).toBe(303);
    expect(authForgotRes.headers.get("location")).toBe("/change-password");

    const changePage = await fetch(`${baseUrl}/change-password`, { headers: { cookie: c1 } });
    expect(changePage.status).toBe(200);
    c1 = mergeCookies(jar1, changePage.headers.getSetCookie());
    const changeHtml = await changePage.text();
    expect(changeHtml).toContain("<h1>Change Password</h1>");
    expect(changeHtml).toContain('action="/change-password"');
    expect(changeHtml).toContain("ada.flow@example.com");
    expect(changeHtml).toContain("readonly");
    const changeCsrf = extractCsrfToken(changeHtml);

    // Even if email in POST body is tampered, server sends to authenticated user's email
    const changePost = await fetch(`${baseUrl}/change-password`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: c1 },
      body: new URLSearchParams({
        _csrf: changeCsrf,
        email: "other.user@example.com",
      }),
    });
    expect(changePost.status).toBe(200);
    expect(await changePost.text()).toContain(
      "We sent a password change link to your email address.",
    );
    expect(emailSender.sentPasswordResets).toHaveLength(2);
    expect(emailSender.sentPasswordResets[1]!.mode).toBe("change");
    expect(emailSender.sentPasswordResets[1]!.to).toBe("ada.flow@example.com");

    // Open reset link while logged in -> renders "Change Password" cosmetically
    const resetUrl2 = new URL(emailSender.sentPasswordResets[1]!.resetUrl);
    const resetPage2 = await fetch(`${baseUrl}${resetUrl2.pathname}${resetUrl2.search}`, {
      headers: { cookie: c1 },
    });
    expect(resetPage2.status).toBe(200);
    c1 = mergeCookies(jar1, resetPage2.headers.getSetCookie());
    const resetHtml2 = await resetPage2.text();
    expect(resetHtml2).toContain("<h1>Change Password</h1>");
    const resetCsrf2 = extractCsrfToken(resetHtml2);

    const oldSessionCookieValue = jar1.get("cul_session");
    const changeOk = await fetch(`${baseUrl}/reset-password`, {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: c1 },
      body: new URLSearchParams({
        _csrf: resetCsrf2,
        token: resetUrl2.searchParams.get("token") ?? "",
        password: "Final!Password789",
        confirm_password: "Final!Password789",
      }),
    });
    expect(changeOk.status).toBe(303);
    expect(changeOk.headers.get("location")).toBe("/profile?password_changed=1");
    c1 = mergeCookies(jar1, changeOk.headers.getSetCookie());
    expect(jar1.get("cul_session")).not.toBe(oldSessionCookieValue);

    // Rotated session stays logged in on /profile with update notice
    const profileAfter = await fetch(`${baseUrl}/profile?password_changed=1`, {
      headers: { cookie: c1 },
    });
    expect(profileAfter.status).toBe(200);
    expect(await profileAfter.text()).toContain("Your password has been updated.");

    // Previous second session (jar2) was revoked
    const otherSessionProfile = await fetch(`${baseUrl}/profile`, {
      redirect: "manual",
      headers: { cookie: c2 },
    });
    expect(otherSessionProfile.status).toBe(303);
    expect(otherSessionProfile.headers.get("location")).toBe("/login");

    // Rate limit shares bucket across /forgot-password and /change-password
    const limitedServer = await startTestServer({ maxPasswordResetRequests: 2 });
    const rlPage = await fetch(`${limitedServer.baseUrl}/forgot-password`);
    const rlCookie = mergeCookies(new Map<string, string>(), rlPage.headers.getSetCookie());
    const rlCsrf = extractCsrfToken(await rlPage.text());

    await fetch(`${limitedServer.baseUrl}/forgot-password`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: rlCookie },
      body: new URLSearchParams({ _csrf: rlCsrf, email: "one@example.com" }),
    });
    await fetch(`${limitedServer.baseUrl}/change-password`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: rlCookie },
      body: new URLSearchParams({ _csrf: rlCsrf, email: "two@example.com" }),
    });
    const thirdRes = await fetch(`${limitedServer.baseUrl}/forgot-password`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: rlCookie },
      body: new URLSearchParams({ _csrf: rlCsrf, email: "three@example.com" }),
    });
    expect(thirdRes.status).toBe(429);
  });
});
