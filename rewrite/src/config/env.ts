import crypto from "node:crypto";
import { z } from "zod";

const booleanString = z
  .enum(["true", "false"])
  .optional()
  .transform((val) => val === "true");

const envSchema = z
  .object({
    NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
    PORT: z.coerce.number().int().min(1).max(65535).default(8000),
    DATABASE_URL: z.string().min(1, "DATABASE_URL is required").optional(),
    CSRF_SECRET: z.string().optional(),
    SESSION_TTL_DAYS: z.coerce.number().int().min(1).max(90).default(15),
    COOKIE_SECURE: booleanString,
    TRUST_PROXY: booleanString,
  })
  .superRefine((data, ctx) => {
    if (data.NODE_ENV === "production") {
      if (!data.DATABASE_URL) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["DATABASE_URL"],
          message: "DATABASE_URL must be set in production",
        });
      }
      if (!data.CSRF_SECRET || data.CSRF_SECRET.length < 32) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["CSRF_SECRET"],
          message: "CSRF_SECRET must be at least 32 characters in production",
        });
      }
    } else if (data.CSRF_SECRET !== undefined && data.CSRF_SECRET.length < 32) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["CSRF_SECRET"],
        message: "CSRF_SECRET must be at least 32 characters when provided",
      });
    }
  });

export interface AppConfig {
  nodeEnv: "development" | "test" | "production";
  port: number;
  databaseUrl?: string;
  csrfSecret: string;
  sessionTtlMs: number;
  cookieSecure: boolean;
  trustProxy: boolean;
}

/**
 * Parses and validates environment variables into a typed application config.
 * Never falls back to a static secret in production; in development/test, generates
 * an ephemeral random CSRF secret only when CSRF_SECRET is omitted.
 */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = envSchema.parse(env);
  const csrfSecret = parsed.CSRF_SECRET ?? crypto.randomBytes(32).toString("hex");

  return {
    nodeEnv: parsed.NODE_ENV,
    port: parsed.PORT,
    databaseUrl: parsed.DATABASE_URL,
    csrfSecret,
    sessionTtlMs: parsed.SESSION_TTL_DAYS * 24 * 60 * 60 * 1000,
    cookieSecure: parsed.NODE_ENV === "production" ? true : parsed.COOKIE_SECURE,
    trustProxy: parsed.TRUST_PROXY,
  };
}
