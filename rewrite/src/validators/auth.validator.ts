import { z } from "zod";

export const USERNAME_REGEX = /^[a-zA-Z0-9_]{3,32}$/;

export const RESERVED_USERNAMES: ReadonlySet<string> = new Set([
  "admin",
  "administrator",
  "root",
  "superuser",
  "sysadmin",
  "cul",
  "cul_team",
  "support",
  "security",
  "staff",
  "system",
  "api",
  "www",
  "mail",
  "postmaster",
  "webmaster",
  "hostmaster",
  "noreply",
  "no_reply",
  "abuse",
  "registry",
  "official",
  "moderator",
  "mod",
  "null",
  "undefined",
  "anonymous",
  "me",
  "help",
  "info",
  "contact",
  "about",
  "login",
  "signup",
  "logout",
  "profile",
  "tokens",
  "static",
  "ping",
  "health",
  "status",
  "team",
]);

export const emailSchema = z
  .string()
  .trim()
  .min(1, "Email is required")
  .max(254, "Email must be at most 254 characters")
  .email("Please enter a valid email address")
  .transform((val) => val.toLowerCase());

export const strongPasswordSchema = z
  .string()
  .min(10, "Password must be 10–128 characters")
  .max(128, "Password must be 10–128 characters")
  .regex(/[A-Z]/, "Password must include at least 1 uppercase letter")
  .regex(/[0-9]/, "Password must include at least 1 number")
  .regex(/[^A-Za-z0-9\s]/, "Password must include at least 1 special character");

export function checkPasswordPersonalInfo(
  password: string,
  identity: { username?: string; email?: string },
): string | null {
  const lowerPassword = password.toLowerCase();

  if (
    identity.username &&
    identity.username.length >= 4 &&
    lowerPassword.includes(identity.username.toLowerCase())
  ) {
    return "Password must not contain your username";
  }

  const emailLocalPart = identity.email?.split("@")[0] ?? "";
  if (emailLocalPart.length >= 4 && lowerPassword.includes(emailLocalPart.toLowerCase())) {
    return "Password must not contain your email address";
  }

  return null;
}

export const signupSchema = z
  .object({
    first_name: z
      .string()
      .trim()
      .min(1, "First name is required")
      .max(80, "First name must be at most 80 characters"),
    last_name: z
      .string()
      .trim()
      .max(80, "Last name must be at most 80 characters")
      .optional()
      .default(""),
    email: emailSchema,
    username: z
      .string()
      .trim()
      .superRefine((val, ctx) => {
        if (RESERVED_USERNAMES.has(val.toLowerCase())) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: "That username is reserved",
          });
          return;
        }
        if (!USERNAME_REGEX.test(val)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message:
              "Username must be 3–32 characters and use only letters, numbers, and underscores",
          });
        }
      }),
    password: strongPasswordSchema,
  })
  .superRefine((data, ctx) => {
    const personalInfoError = checkPasswordPersonalInfo(data.password, {
      username: data.username,
      email: data.email,
    });
    if (personalInfoError) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["password"],
        message: personalInfoError,
      });
    }
  });

export const loginSchema = z.object({
  email: emailSchema,
  password: z
    .string()
    .min(1, "Password is required")
    .max(128, "Password is invalid"),
});

export const createTokenSchema = z.object({
  name: z
    .string()
    .trim()
    .min(1, "Token name is required")
    .max(64, "Token name must be at most 64 characters"),
  expires_in_days: z
    .union([z.literal(""), z.coerce.number().int().min(1).max(365)])
    .optional()
    .transform((val) => (val === "" || val === undefined ? null : val)),
});

export const resendVerificationSchema = z.object({
  email: emailSchema,
});

export const passwordResetRequestSchema = z.object({
  email: emailSchema,
});

export const resetPasswordSchema = z
  .object({
    token: z
      .string()
      .trim()
      .regex(/^[0-9a-f]{64}$/i, "This password reset link is invalid or has expired."),
    password: strongPasswordSchema,
    confirm_password: z.string().min(1, "Please confirm your new password"),
  })
  .superRefine((data, ctx) => {
    if (data.password !== data.confirm_password) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["confirm_password"],
        message: "Passwords do not match",
      });
    }
  });

export type SignupFormValues = z.infer<typeof signupSchema>;
export type LoginFormValues = z.infer<typeof loginSchema>;
export type CreateTokenFormValues = z.infer<typeof createTokenSchema>;
export type ResendVerificationFormValues = z.infer<typeof resendVerificationSchema>;
export type PasswordResetRequestFormValues = z.infer<typeof passwordResetRequestSchema>;
export type ResetPasswordFormValues = z.infer<typeof resetPasswordSchema>;
