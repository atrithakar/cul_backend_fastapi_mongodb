import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config/env.js";

describe("loadConfig TRUST_PROXY", () => {
  it("parses omitted or false as false", () => {
    expect(loadConfig({ NODE_ENV: "test" }).trustProxy).toBe(false);
    expect(loadConfig({ NODE_ENV: "test", TRUST_PROXY: "false" }).trustProxy).toBe(false);
  });

  it("parses non-negative integer hop counts", () => {
    expect(loadConfig({ NODE_ENV: "test", TRUST_PROXY: "0" }).trustProxy).toBe(0);
    expect(loadConfig({ NODE_ENV: "test", TRUST_PROXY: "1" }).trustProxy).toBe(1);
    expect(loadConfig({ NODE_ENV: "test", TRUST_PROXY: "2" }).trustProxy).toBe(2);
  });

  it("rejects literal true with an explanation to use a hop count", () => {
    expect(() => loadConfig({ NODE_ENV: "test", TRUST_PROXY: "true" })).toThrow(/hop count/i);
  });

  it("rejects invalid non-integer values", () => {
    expect(() => loadConfig({ NODE_ENV: "test", TRUST_PROXY: "-1" })).toThrow();
    expect(() => loadConfig({ NODE_ENV: "test", TRUST_PROXY: "1.5" })).toThrow();
    expect(() => loadConfig({ NODE_ENV: "test", TRUST_PROXY: "abc" })).toThrow();
  });
});

describe("loadConfig MAX_UPLOAD_BYTES", () => {
  it("defaults to 10485760 and enforces min 1024", () => {
    expect(loadConfig({ NODE_ENV: "test" }).maxUploadBytes).toBe(10_485_760);
    expect(loadConfig({ NODE_ENV: "test", MAX_UPLOAD_BYTES: "2048" }).maxUploadBytes).toBe(2048);
    expect(() => loadConfig({ NODE_ENV: "test", MAX_UPLOAD_BYTES: "512" })).toThrow();
  });
});

describe("loadConfig PWNED_PASSWORDS_CHECK", () => {
  it("defaults to true in production and false otherwise, with explicit override", () => {
    expect(loadConfig({ NODE_ENV: "development" }).pwnedPasswordsCheck).toBe(false);
    expect(loadConfig({ NODE_ENV: "test" }).pwnedPasswordsCheck).toBe(false);
    expect(
      loadConfig({
        NODE_ENV: "production",
        DATABASE_URL: "postgresql://u:p@localhost:5432/db",
        CSRF_SECRET: "x".repeat(32),
        APP_BASE_URL: "https://cul.example.com",
        SMTP_HOST: "smtp.example.com",
      }).pwnedPasswordsCheck,
    ).toBe(true);
    expect(
      loadConfig({
        NODE_ENV: "production",
        DATABASE_URL: "postgresql://u:p@localhost:5432/db",
        CSRF_SECRET: "x".repeat(32),
        APP_BASE_URL: "https://cul.example.com",
        SMTP_HOST: "smtp.example.com",
        PWNED_PASSWORDS_CHECK: "false",
      }).pwnedPasswordsCheck,
    ).toBe(false);
    expect(
      loadConfig({ NODE_ENV: "development", PWNED_PASSWORDS_CHECK: "true" }).pwnedPasswordsCheck,
    ).toBe(true);
  });
});

describe("docker-compose.yml local dev safety", () => {
  it("binds Postgres to loopback only and documents local-dev-only usage", () => {
    const composePath = path.resolve(import.meta.dirname, "..", "docker-compose.yml");
    const contents = fs.readFileSync(composePath, "utf8");
    expect(contents).toContain('"127.0.0.1:5432:5432"');
    expect(contents.toLowerCase()).toContain("local development only");
  });
});

describe("loadConfig email & SMTP settings", () => {
  it("defaults appBaseUrl in dev and requires APP_BASE_URL and SMTP_HOST in production", () => {
    const devConfig = loadConfig({ NODE_ENV: "development" });
    expect(devConfig.appBaseUrl).toBe("http://localhost:8000");
    expect(devConfig.smtp).toBeUndefined();
    expect(devConfig.emailVerificationTtlMs).toBe(24 * 60 * 60 * 1000);
    expect(devConfig.passwordResetTtlMs).toBe(60 * 60 * 1000);

    expect(() =>
      loadConfig({
        NODE_ENV: "production",
        DATABASE_URL: "postgresql://u:p@localhost:5432/db",
        CSRF_SECRET: "x".repeat(32),
      }),
    ).toThrow(/APP_BASE_URL|SMTP_HOST/);

    expect(() =>
      loadConfig({
        NODE_ENV: "development",
        SMTP_HOST: "smtp.example.com",
        SMTP_USER: "user-without-pass",
      }),
    ).toThrow(/SMTP_PASS/);

    const prodConfig = loadConfig({
      NODE_ENV: "production",
      HOST: "0.0.0.0",
      DATABASE_URL: "postgresql://u:p@rds.example.com:5432/db",
      DB_SSL: "true",
      DB_POOL_MAX: "20",
      CSRF_SECRET: "x".repeat(32),
      TRUST_PROXY: "1",
      APP_BASE_URL: "https://cul.example.com/",
      SMTP_HOST: "smtp.example.com",
      SMTP_USER: "apikey",
      SMTP_PASS: "secret",
    });
    expect(prodConfig.host).toBe("0.0.0.0");
    expect(prodConfig.dbSsl).toBe(true);
    expect(prodConfig.dbPoolMax).toBe(20);
    expect(prodConfig.appBaseUrl).toBe("https://cul.example.com");
    expect(prodConfig.cookieSecure).toBe(true);
  });
});
