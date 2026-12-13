import { z } from "zod";

export const USERNAME_REGEX = /^[a-zA-Z0-9_]{3,32}$/;

export const signupSchema = z.object({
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
    .regex(
      USERNAME_REGEX,
      "Username must be 3–32 characters and use only letters, numbers, and underscores",
    ),
  password: z
    .string()
    .min(8, "Password must be 8–64 characters")
    .max(64, "Password must be 8–64 characters")
    .regex(/[A-Z]/, "Password must include at least 1 uppercase letter")
    .regex(/[0-9]/, "Password must include at least 1 number")
    .regex(/[^A-Za-z0-9\s]/, "Password must include at least 1 special character"),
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

export type SignupFormValues = z.infer<typeof signupSchema>;
export type LoginFormValues = z.infer<typeof loginSchema>;
export type CreateTokenFormValues = z.infer<typeof createTokenSchema>;
