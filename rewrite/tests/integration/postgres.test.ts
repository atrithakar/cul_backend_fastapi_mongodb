import crypto from "node:crypto";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runMigrations } from "../../src/db/migrate.js";
import { ConflictError } from "../../src/models/auth.types.js";
import { PgApiTokenRepository } from "../../src/repositories/pg-api-token.repository.js";
import { PgEmailVerificationRepository } from "../../src/repositories/pg-email-verification.repository.js";
import { PgPasswordResetRepository } from "../../src/repositories/pg-password-reset.repository.js";
import { PgSessionRepository } from "../../src/repositories/pg-session.repository.js";
import { PgUserRepository } from "../../src/repositories/pg-user.repository.js";

const databaseUrlTest = process.env.DATABASE_URL_TEST;

if (!databaseUrlTest) {
  console.warn(
    "[integration] Skipping Postgres integration tests because DATABASE_URL_TEST is unset.",
  );
}

describe.skipIf(!databaseUrlTest)("PostgreSQL integration tests", () => {
  const schemaName = `cul_test_${crypto.randomBytes(6).toString("hex")}`;
  let adminPool: Pool;
  let testPool: Pool;
  let userRepo: PgUserRepository;
  let sessionRepo: PgSessionRepository;
  let tokenRepo: PgApiTokenRepository;
  let verificationRepo: PgEmailVerificationRepository;
  let passwordResetRepo: PgPasswordResetRepository;

  beforeAll(async () => {
    adminPool = new Pool({ connectionString: databaseUrlTest });
    await adminPool.query(`CREATE SCHEMA "${schemaName}"`);

    testPool = new Pool({
      connectionString: databaseUrlTest,
      options: `-c search_path=${schemaName}`,
    });

    userRepo = new PgUserRepository(testPool);
    sessionRepo = new PgSessionRepository(testPool);
    tokenRepo = new PgApiTokenRepository(testPool);
    verificationRepo = new PgEmailVerificationRepository(testPool);
    passwordResetRepo = new PgPasswordResetRepository(testPool);
  });

  afterAll(async () => {
    await testPool?.end();
    if (adminPool) {
      await adminPool.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`);
      await adminPool.end();
    }
  });

  it("applies migrations once and is idempotent on subsequent runs", async () => {
    const first = await runMigrations(testPool);
    expect(first).toEqual([
      "001_auth_schema.sql",
      "002_api_tokens.sql",
      "003_email_verification.sql",
      "004_password_reset.sql",
    ]);

    const second = await runMigrations(testPool);
    expect(second).toEqual([]);
  });

  it("maps case-insensitive username and email unique violations in PgUserRepository", async () => {
    const created = await userRepo.create({
      username: "Ada_Lovelace",
      email: "ada@example.com",
      firstName: "Ada",
      lastName: "Lovelace",
      passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$fake$hash",
    });

    expect((await userRepo.findById(created.id))?.username).toBe("Ada_Lovelace");
    expect((await userRepo.findByEmail("ADA@EXAMPLE.COM"))?.id).toBe(created.id);
    expect((await userRepo.findByUsername("ada_lovelace"))?.id).toBe(created.id);

    try {
      await userRepo.create({
        username: "ada_lovelace",
        email: "other@example.com",
        firstName: "Other",
        lastName: "User",
        passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$fake$hash",
      });
      expect.unreachable("Expected duplicate username ConflictError");
    } catch (err) {
      expect(err).toBeInstanceOf(ConflictError);
      expect((err as ConflictError).field).toBe("username");
    }

    try {
      await userRepo.create({
        username: "different_user",
        email: "ADA@Example.com",
        firstName: "Other",
        lastName: "User",
        passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$fake$hash",
      });
      expect.unreachable("Expected duplicate email ConflictError");
    } catch (err) {
      expect(err).toBeInstanceOf(ConflictError);
      expect((err as ConflictError).field).toBe("email");
    }
  });

  it("supports PgSessionRepository create, findValidWithUser, deleteByIdHash, and deleteExpired", async () => {
    const user = await userRepo.create({
      username: "session_user",
      email: "session@example.com",
      firstName: "Session",
      lastName: "User",
      passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$fake$hash",
    });

    const now = new Date("2026-06-01T12:00:00Z");
    const validHash = crypto.randomBytes(32).toString("hex");
    const expiredHash = crypto.randomBytes(32).toString("hex");

    await sessionRepo.create({
      idHash: validHash,
      userId: user.id,
      expiresAt: new Date("2026-06-02T12:00:00Z"),
    });
    await sessionRepo.create({
      idHash: expiredHash,
      userId: user.id,
      expiresAt: new Date("2026-05-31T12:00:00Z"),
    });

    const foundValid = await sessionRepo.findValidWithUser(validHash, now);
    expect(foundValid?.user.id).toBe(user.id);
    expect(await sessionRepo.findValidWithUser(expiredHash, now)).toBeNull();

    const deletedExpired = await sessionRepo.deleteExpired(now);
    expect(deletedExpired).toBe(1);

    await sessionRepo.deleteByIdHash(validHash);
    expect(await sessionRepo.findValidWithUser(validHash, now)).toBeNull();
  });

  it("supports PgApiTokenRepository lifecycle and cascades deletes from users", async () => {
    const owner = await userRepo.create({
      username: "token_owner",
      email: "token_owner@example.com",
      firstName: "Token",
      lastName: "Owner",
      passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$fake$hash",
    });
    const other = await userRepo.create({
      username: "other_user",
      email: "other_user@example.com",
      firstName: "Other",
      lastName: "User",
      passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$fake$hash",
    });

    const hash1 = crypto.randomBytes(32).toString("hex");
    const hash2 = crypto.randomBytes(32).toString("hex");
    const t0 = new Date("2026-06-01T12:00:00Z");

    const tok1 = await tokenRepo.create({
      userId: owner.id,
      name: "cli-1",
      tokenHash: hash1,
      expiresAt: new Date("2026-06-10T12:00:00Z"),
    });
    await tokenRepo.create({
      userId: owner.id,
      name: "cli-2",
      tokenHash: hash2,
      expiresAt: null,
    });

    const list = await tokenRepo.listByUserId(owner.id);
    expect(list).toHaveLength(2);

    const activeMatch = await tokenRepo.findActiveWithUserByHash(hash1, t0);
    expect(activeMatch?.user.id).toBe(owner.id);

    // Throttled touchLastUsed
    await tokenRepo.touchLastUsed(tok1.id, t0, 60_000);
    await tokenRepo.touchLastUsed(tok1.id, new Date(t0.getTime() + 10_000), 60_000);
    const listAfterTouch = await tokenRepo.listByUserId(owner.id);
    const touched = listAfterTouch.find((t) => t.id === tok1.id);
    expect(touched?.lastUsedAt?.getTime()).toBe(t0.getTime());

    // Ownership check on revokeForUser
    expect(await tokenRepo.revokeForUser(tok1.id, other.id, t0)).toBe(false);
    expect(await tokenRepo.revokeForUser(tok1.id, owner.id, t0)).toBe(true);
    expect(await tokenRepo.findActiveWithUserByHash(hash1, t0)).toBeNull();

    // Cleanup removes expired and >30-day revoked tokens
    const expiredHash = crypto.randomBytes(32).toString("hex");
    await tokenRepo.create({
      userId: owner.id,
      name: "expired-tok",
      tokenHash: expiredHash,
      expiresAt: new Date("2026-05-01T00:00:00Z"),
    });
    const deletedTokens = await tokenRepo.deleteExpiredOrOldRevoked(
      new Date("2026-07-05T00:00:00Z"),
    );
    expect(deletedTokens).toBe(2); // tok1 (revoked >30d ago) + expired-tok

    // Cascade delete from users -> deletes sessions and api_tokens
    const sessionHash = crypto.randomBytes(32).toString("hex");
    await sessionRepo.create({
      idHash: sessionHash,
      userId: owner.id,
      expiresAt: new Date("2026-06-10T12:00:00Z"),
    });

    await testPool.query("DELETE FROM users WHERE id = $1", [owner.id]);

    expect(await tokenRepo.listByUserId(owner.id)).toHaveLength(0);
    expect(await sessionRepo.findValidWithUser(sessionHash, t0)).toBeNull();
  });

  it("supports PgEmailVerificationRepository lifecycle, single-use consumption, and cascades", async () => {
    const user = await userRepo.create({
      username: "verify_pg_user",
      email: "verify_pg@example.com",
      firstName: "Verify",
      lastName: "User",
      passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$fake$hash",
    });
    expect(user.emailVerifiedAt).toBeNull();

    const now = new Date("2026-06-01T12:00:00Z");
    const hash1 = crypto.randomBytes(32).toString("hex");
    const hash2 = crypto.randomBytes(32).toString("hex");

    await verificationRepo.create({
      userId: user.id,
      tokenHash: hash1,
      expiresAt: new Date("2026-06-02T12:00:00Z"),
    });
    await verificationRepo.invalidateUnusedForUser(user.id);
    expect(await verificationRepo.consumeToken(hash1, now)).toBeNull();

    await verificationRepo.create({
      userId: user.id,
      tokenHash: hash2,
      expiresAt: new Date("2026-06-02T12:00:00Z"),
    });
    expect(await verificationRepo.consumeToken(hash2, now)).toBe(user.id);
    expect(await verificationRepo.consumeToken(hash2, now)).toBeNull();

    const verified = await userRepo.markEmailVerified(user.id, now);
    expect(verified?.emailVerifiedAt?.getTime()).toBe(now.getTime());

    const deleted = await verificationRepo.deleteExpiredOrOldUsed(
      new Date("2026-07-05T00:00:00Z"),
    );
    expect(deleted).toBe(1);
  });

  it("supports PgPasswordResetRepository, password hash updates, and session bulk revocation", async () => {
    const user = await userRepo.create({
      username: "reset_pg_user",
      email: "reset_pg@example.com",
      firstName: "Reset",
      lastName: "User",
      passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$fake$hash1",
    });

    const now = new Date("2026-06-01T12:00:00Z");
    const sess1 = crypto.randomBytes(32).toString("hex");
    const sess2 = crypto.randomBytes(32).toString("hex");
    await sessionRepo.create({
      idHash: sess1,
      userId: user.id,
      expiresAt: new Date("2026-06-10T12:00:00Z"),
    });
    await sessionRepo.create({
      idHash: sess2,
      userId: user.id,
      expiresAt: new Date("2026-06-10T12:00:00Z"),
    });

    const resetHash1 = crypto.randomBytes(32).toString("hex");
    const resetHash2 = crypto.randomBytes(32).toString("hex");

    await passwordResetRepo.create({
      userId: user.id,
      tokenHash: resetHash1,
      expiresAt: new Date("2026-06-01T13:00:00Z"),
    });
    await passwordResetRepo.invalidateUnusedForUser(user.id);
    expect(await passwordResetRepo.findValidUserByTokenHash(resetHash1, now)).toBeNull();

    await passwordResetRepo.create({
      userId: user.id,
      tokenHash: resetHash2,
      expiresAt: new Date("2026-06-01T13:00:00Z"),
    });
    const matchedUser = await passwordResetRepo.findValidUserByTokenHash(resetHash2, now);
    expect(matchedUser?.id).toBe(user.id);

    expect(await passwordResetRepo.consumeToken(resetHash2, now)).toBe(user.id);
    expect(await passwordResetRepo.consumeToken(resetHash2, now)).toBeNull();

    const updated = await userRepo.updatePasswordHash(
      user.id,
      "$argon2id$v=19$m=19456,t=2,p=1$fake$hash2",
      now,
    );
    expect(updated?.passwordHash).toBe("$argon2id$v=19$m=19456,t=2,p=1$fake$hash2");

    await sessionRepo.deleteAllForUser(user.id);
    expect(await sessionRepo.findValidWithUser(sess1, now)).toBeNull();
    expect(await sessionRepo.findValidWithUser(sess2, now)).toBeNull();

    const deleted = await passwordResetRepo.deleteExpiredOrOldUsed(
      new Date("2026-07-05T00:00:00Z"),
    );
    expect(deleted).toBe(1);
  });
});
