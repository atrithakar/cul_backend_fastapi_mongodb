import { pathToFileURL } from "node:url";
import { createApp } from "./app.js";
import { loadConfig } from "./config/env.js";
import { createPool } from "./db/pool.js";
import { PgApiTokenRepository } from "./repositories/pg-api-token.repository.js";
import { PgSessionRepository } from "./repositories/pg-session.repository.js";
import { PgUserRepository } from "./repositories/pg-user.repository.js";
import { AuthService } from "./services/auth.service.js";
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

  const pool = createPool(config.databaseUrl);
  const userRepo = new PgUserRepository(pool);
  const sessionRepo = new PgSessionRepository(pool);
  const tokenRepo = new PgApiTokenRepository(pool);
  const passwordService = new Argon2PasswordService();
  void passwordService.warmup().catch((err) => {
    console.error("[startup] Failed to warm up Argon2 dummy hash:", err);
  });

  const breachedChecker = config.pwnedPasswordsCheck
    ? new HibpBreachedPasswordChecker()
    : new NoopBreachedPasswordChecker();

  const authService = new AuthService(
    userRepo,
    sessionRepo,
    passwordService,
    config.sessionTtlMs,
    breachedChecker,
  );
  const tokenService = new TokenService(tokenRepo);

  const runCleanup = async () => {
    try {
      await sessionRepo.deleteExpired();
      await tokenRepo.deleteExpiredOrOldRevoked();
    } catch (err) {
      console.error("[cleanup] Failed to clean up expired sessions/tokens:", err);
    }
  };

  const cleanupTimer = setInterval(() => {
    void runCleanup();
  }, CLEANUP_INTERVAL_MS);
  cleanupTimer.unref();

  const app = createApp({ config, authService, tokenService });
  const server = app.listen(config.port, () => {
    console.log(`CUL backend listening on http://localhost:${config.port}`);
  });

  const shutdown = async () => {
    clearInterval(cleanupTimer);
    server.close(async () => {
      await pool.end();
      process.exit(0);
    });
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);

  return { app, server, pool };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  startServer();
}
