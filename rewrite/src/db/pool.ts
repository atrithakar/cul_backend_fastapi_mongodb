import { Pool } from "pg";

export interface PoolOptions {
  max?: number;
  ssl?: boolean;
}

/**
 * Creates a PostgreSQL connection pool with an idle-error listener so transient
 * network or database restarts do not crash the process with an unhandled event.
 */
export function createPool(databaseUrl: string, options: PoolOptions = {}): Pool {
  const pool = new Pool({
    connectionString: databaseUrl,
    max: options.max ?? 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5_000,
    ssl: options.ssl ? { rejectUnauthorized: true } : undefined,
  });

  pool.on("error", (err) => {
    console.error("[pg-pool] Idle client error:", err);
  });

  return pool;
}
