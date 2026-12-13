import fs from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import type { Pool } from "pg";
import { loadConfig } from "../config/env.js";
import { createPool } from "./pool.js";

const MIGRATION_LOCK_NS = 0x63756c; // "cul"
const MIGRATION_LOCK_ID = 1;

/**
 * Applies pending SQL migration files from the migrations directory in lexical order.
 * Uses a PostgreSQL session advisory lock so concurrent instances cannot race.
 */
export async function runMigrations(
  pool: Pool,
  migrationsDir = path.resolve(import.meta.dirname, "..", "..", "migrations"),
): Promise<string[]> {
  const entries = await fs.readdir(migrationsDir);
  const files = entries.filter((f) => f.endsWith(".sql")).sort();
  const applied: string[] = [];

  const client = await pool.connect();
  let lockHeld = false;
  try {
    await client.query("SELECT pg_advisory_lock($1, $2)", [MIGRATION_LOCK_NS, MIGRATION_LOCK_ID]);
    lockHeld = true;

    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        filename TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    const existing = await client.query<{ filename: string }>(
      "SELECT filename FROM schema_migrations",
    );
    const done = new Set(existing.rows.map((r) => r.filename));

    for (const file of files) {
      if (done.has(file)) {
        continue;
      }

      const sql = await fs.readFile(path.join(migrationsDir, file), "utf8");
      await client.query("BEGIN");
      try {
        await client.query(sql);
        await client.query("INSERT INTO schema_migrations (filename) VALUES ($1)", [file]);
        await client.query("COMMIT");
        applied.push(file);
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      }
    }
  } finally {
    if (lockHeld) {
      try {
        await client.query("SELECT pg_advisory_unlock($1, $2)", [
          MIGRATION_LOCK_NS,
          MIGRATION_LOCK_ID,
        ]);
      } catch {
        // Connection may already be closed; session-scoped advisory lock releases automatically.
      }
    }
    client.release();
  }

  return applied;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const config = loadConfig();
  if (!config.databaseUrl) {
    console.error("DATABASE_URL is required to run migrations.");
    process.exit(1);
  }

  const pool = createPool(config.databaseUrl, {
    max: config.dbPoolMax,
    ssl: config.dbSsl,
  });
  runMigrations(pool)
    .then((applied) => {
      console.log(
        applied.length > 0
          ? `Applied migrations: ${applied.join(", ")}`
          : "Database schema is up to date.",
      );
      return pool.end();
    })
    .catch(async (err) => {
      console.error("Migration failed:", err);
      await pool.end();
      process.exit(1);
    });
}
