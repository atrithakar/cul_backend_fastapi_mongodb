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
    email: z
      .string()
      .trim()
      .min(1, "Email is required")
      .max(254, "Email must be at most 254 characters")
      .email("Please enter a valid email address")
      .transform((val) => val.toLowerCase()),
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
    password: z
      .string()
      .min(10, "Password must be 10–128 characters")
      .max(128, "Password must be 10–128 characters")
      .regex(/[A-Z]/, "Password must include at least 1 uppercase letter")
      .regex(/[0-9]/, "Password must include at least 1 number")
      .regex(/[^A-Za-z0-9\s]/, "Password must include at least 1 special character"),
  })
  .superRefine((data, ctx) => {
    const lowerPassword = data.password.toLowerCase();

    if (data.username.length >= 4 && lowerPassword.includes(data.username.toLowerCase())) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["password"],
        message: "Password must not contain your username",
      });
      return;
    }

    const emailLocalPart = data.email.split("@")[0] ?? "";
    if (emailLocalPart.length >= 4 && lowerPassword.includes(emailLocalPart.toLowerCase())) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["password"],
        message: "Password must not contain your email address",
      });
    }
  });

export const loginSchema = z.object({
  email: z
    .string()
    .trim()
    .min(1, "Email is required")
    .max(254, "Email must be at most 254 characters")
    .email("Please enter a valid email address")
    .transform((val) => val.toLowerCase()),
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
  email: z
    .string()
    .trim()
    .min(1, "Email is required")
    .max(254, "Email must be at most 254 characters")
    .email("Please enter a valid email address")
    .transform((val) => val.toLowerCase()),
});

export type SignupFormValues = z.infer<typeof signupSchema>;
export type LoginFormValues = z.infer<typeof loginSchema>;
export type CreateTokenFormValues = z.infer<typeof createTokenSchema>;
export type ResendVerificationFormValues = z.infer<typeof resendVerificationSchema>;
