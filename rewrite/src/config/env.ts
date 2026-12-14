import crypto from "node:crypto";
import { z } from "zod";

const booleanString = z
  .enum(["true", "false"])
  .optional()
  .transform((val) => val === "true");

const trustProxySchema = z
  .string()
  .optional()
  .transform((val, ctx): number | false => {
    if (val === undefined || val === "" || val === "false") {
      return false;
    }
    if (val === "true") {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message:
          'TRUST_PROXY cannot be "true" because it trusts a spoofable X-Forwarded-For header; specify a non-negative integer hop count (e.g. 1) or "false"',
      });
      return z.NEVER;
    }
    if (!/^\d+$/.test(val)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'TRUST_PROXY must be "false" or a non-negative integer hop count',
      });
      return z.NEVER;
    }
    const hops = Number.parseInt(val, 10);
    if (!Number.isSafeInteger(hops) || hops < 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'TRUST_PROXY must be "false" or a non-negative integer hop count',
      });
      return z.NEVER;
    }
    return hops;
  });

const envSchema = z
  .object({
    NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
    HOST: z.string().trim().min(1).default("0.0.0.0"),
    PORT: z.coerce.number().int().min(1).max(65535).default(8000),
    DATABASE_URL: z.string().min(1, "DATABASE_URL is required").optional(),
    DB_SSL: booleanString,
    DB_POOL_MAX: z.coerce.number().int().min(1).max(100).default(10),
    CSRF_SECRET: z.string().optional(),
    SESSION_TTL_DAYS: z.coerce.number().int().min(1).max(90).default(15),
    COOKIE_SECURE: booleanString,
    TRUST_PROXY: trustProxySchema,
    MAX_UPLOAD_BYTES: z.coerce.number().int().min(1024).default(10_485_760),
    PWNED_PASSWORDS_CHECK: z.enum(["true", "false"]).optional(),
    APP_BASE_URL: z.string().url("APP_BASE_URL must be a valid URL").optional(),
    SMTP_HOST: z.string().trim().min(1).optional(),
    SMTP_PORT: z.coerce.number().int().min(1).max(65535).default(587),
    SMTP_SECURE: booleanString,
    SMTP_USER: z.string().trim().min(1).optional(),
    SMTP_PASS: z.string().min(1).optional(),
    EMAIL_FROM: z.string().trim().min(1).default("CUL Registry <no-reply@localhost>"),
    EMAIL_VERIFICATION_TTL_HOURS: z.coerce.number().int().min(1).max(168).default(24),
    PASSWORD_RESET_TTL_HOURS: z.coerce.number().int().min(1).max(24).default(1),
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
      if (!data.APP_BASE_URL) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["APP_BASE_URL"],
          message: "APP_BASE_URL must be set in production",
        });
      }
      if (!data.SMTP_HOST) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["SMTP_HOST"],
          message: "SMTP_HOST must be set in production",
        });
      }
    } else if (data.CSRF_SECRET !== undefined && data.CSRF_SECRET.length < 32) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["CSRF_SECRET"],
        message: "CSRF_SECRET must be at least 32 characters when provided",
      });
    }

    if ((data.SMTP_USER && !data.SMTP_PASS) || (!data.SMTP_USER && data.SMTP_PASS)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: [data.SMTP_USER ? "SMTP_PASS" : "SMTP_USER"],
        message: "SMTP_USER and SMTP_PASS must both be set when using SMTP authentication",
      });
    }
  });

export interface SmtpConfig {
  host: string;
  port: number;
  secure: boolean;
  user?: string;
  pass?: string;
}

export interface AppConfig {
  nodeEnv: "development" | "test" | "production";
  host: string;
  port: number;
  databaseUrl?: string;
  dbSsl: boolean;
  dbPoolMax: number;
  csrfSecret: string;
  sessionTtlMs: number;
  cookieSecure: boolean;
  trustProxy: number | false;
  maxUploadBytes: number;
  pwnedPasswordsCheck: boolean;
  appBaseUrl: string;
  emailFrom: string;
  emailVerificationTtlMs: number;
  passwordResetTtlMs: number;
  smtp?: SmtpConfig;
}

/**
 * Parses and validates environment variables into a typed application config.
 * Never falls back to a static secret in production; in development/test, generates
 * an ephemeral random CSRF secret only when CSRF_SECRET is omitted.
 */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = envSchema.parse(env);
  const csrfSecret = parsed.CSRF_SECRET ?? crypto.randomBytes(32).toString("hex");

  const defaultBaseUrl = `http://localhost:${parsed.PORT}`;

  return {
    nodeEnv: parsed.NODE_ENV,
    host: parsed.HOST,
    port: parsed.PORT,
    databaseUrl: parsed.DATABASE_URL,
    dbSsl: parsed.DB_SSL,
    dbPoolMax: parsed.DB_POOL_MAX,
    csrfSecret,
    sessionTtlMs: parsed.SESSION_TTL_DAYS * 24 * 60 * 60 * 1000,
    cookieSecure: parsed.NODE_ENV === "production" ? true : parsed.COOKIE_SECURE,
    trustProxy: parsed.TRUST_PROXY,
    maxUploadBytes: parsed.MAX_UPLOAD_BYTES,
    pwnedPasswordsCheck:
      parsed.PWNED_PASSWORDS_CHECK !== undefined
        ? parsed.PWNED_PASSWORDS_CHECK === "true"
        : parsed.NODE_ENV === "production",
    appBaseUrl: (parsed.APP_BASE_URL ?? defaultBaseUrl).replace(/\/+$/, ""),
    emailFrom: parsed.EMAIL_FROM,
    emailVerificationTtlMs: parsed.EMAIL_VERIFICATION_TTL_HOURS * 60 * 60 * 1000,
    passwordResetTtlMs: parsed.PASSWORD_RESET_TTL_HOURS * 60 * 60 * 1000,
    smtp: parsed.SMTP_HOST
      ? {
          host: parsed.SMTP_HOST,
          port: parsed.SMTP_PORT,
          secure: parsed.SMTP_SECURE,
          user: parsed.SMTP_USER,
          pass: parsed.SMTP_PASS,
        }
      : undefined,
  };
}
