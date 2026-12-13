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
    .min(8, "Password must be at least 8 characters")
    .max(128, "Password must be at most 128 characters"),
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

export type SignupFormValues = z.infer<typeof signupSchema>;
export type LoginFormValues = z.infer<typeof loginSchema>;
