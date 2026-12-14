import { pathToFileURL } from "node:url";
import { createApp } from "./app.js";
import { loadConfig } from "./config/env.js";
import { createPool } from "./db/pool.js";
import { PgApiTokenRepository } from "./repositories/pg-api-token.repository.js";
import { PgEmailVerificationRepository } from "./repositories/pg-email-verification.repository.js";
import { PgPasswordResetRepository } from "./repositories/pg-password-reset.repository.js";
import { PgSessionRepository } from "./repositories/pg-session.repository.js";
import { PgUserRepository } from "./repositories/pg-user.repository.js";
import { AuthService } from "./services/auth.service.js";
import { ConsoleEmailSender, SmtpEmailSender } from "./services/email.service.js";
import { Argon2PasswordService } from "./services/password.service.js";
import {
  HibpBreachedPasswordChecker,
  NoopBreachedPasswordChecker,
} from "./services/pwned-passwords.service.js";
import { TokenService } from "./services/token.service.js";

const CLEANUP_INTERVAL_MS = 60 * 60 * 1000;

export function startServer() {
  const config = loadConfig();
  if (!config.databaseUrl) {
    throw new Error(
      "DATABASE_URL is required to start the server. Copy .env.example to .env and configure PostgreSQL.",
    );
  }

  const pool = createPool(config.databaseUrl, {
    max: config.dbPoolMax,
    ssl: config.dbSsl,
  });
  const userRepo = new PgUserRepository(pool);
  const sessionRepo = new PgSessionRepository(pool);
  const tokenRepo = new PgApiTokenRepository(pool);
  const emailVerificationRepo = new PgEmailVerificationRepository(pool);
  const passwordResetRepo = new PgPasswordResetRepository(pool);
  const passwordService = new Argon2PasswordService();
  void passwordService.warmup().catch((err) => {
    console.error("[startup] Failed to warm up Argon2 dummy hash:", err);
  });

  const breachedChecker = config.pwnedPasswordsCheck
    ? new HibpBreachedPasswordChecker()
    : new NoopBreachedPasswordChecker();
  const emailSender = config.smtp
    ? new SmtpEmailSender(config.smtp, config.emailFrom)
    : new ConsoleEmailSender();

  const authService = new AuthService(
    userRepo,
    sessionRepo,
    passwordService,
    config.sessionTtlMs,
    breachedChecker,
    {
      verifications: emailVerificationRepo,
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

  const runCleanup = async () => {
    try {
      await sessionRepo.deleteExpired();
      await tokenRepo.deleteExpiredOrOldRevoked();
      await emailVerificationRepo.deleteExpiredOrOldUsed();
      await passwordResetRepo.deleteExpiredOrOldUsed();
    } catch (err) {
      console.error("[cleanup] Failed to clean up expired sessions/tokens:", err);
    }
  };

  const cleanupTimer = setInterval(() => {
    void runCleanup();
  }, CLEANUP_INTERVAL_MS);
  cleanupTimer.unref();

  const app = createApp({
    config,
    authService,
    tokenService,
    checkReady: async () => {
      await pool.query("SELECT 1");
      return true;
    },
  });
  const server = app.listen(config.port, config.host, () => {
    console.log(`CUL backend listening on http://${config.host}:${config.port}`);
  });

  // Keep-alive slightly above standard 60s reverse-proxy / ALB idle timeouts to prevent 502s.
  server.keepAliveTimeout = 65_000;
  server.headersTimeout = 66_000;
  server.requestTimeout = 30_000;

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    console.log(`[shutdown] Received ${signal}, draining connections...`);
    clearInterval(cleanupTimer);

    const forceTimer = setTimeout(() => {
      console.error("[shutdown] Timed out waiting for connections to close; forcing exit.");
      process.exit(1);
    }, 10_000);
    forceTimer.unref();

    server.close(async () => {
      try {
        await pool.end();
      } finally {
        clearTimeout(forceTimer);
        process.exit(0);
      }
    });
    server.closeIdleConnections();
  };

  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));

  return { app, server, pool };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  startServer();
}
