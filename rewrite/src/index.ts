import { pathToFileURL } from "node:url";
import { createApp } from "./app.js";
import { loadConfig } from "./config/env.js";
import { createPool } from "./db/pool.js";
import { PgSessionRepository } from "./repositories/pg-session.repository.js";
import { PgUserRepository } from "./repositories/pg-user.repository.js";
import { AuthService } from "./services/auth.service.js";
import { Argon2PasswordService } from "./services/password.service.js";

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
  const passwordService = new Argon2PasswordService();
  const authService = new AuthService(
    userRepo,
    sessionRepo,
    passwordService,
    config.sessionTtlMs,
  );

  const app = createApp({ config, authService });
  const server = app.listen(config.port, () => {
    console.log(`CUL backend listening on http://localhost:${config.port}`);
  });

  const shutdown = async () => {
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
