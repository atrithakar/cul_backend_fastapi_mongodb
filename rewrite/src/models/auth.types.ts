export interface User {
  id: string;
  username: string;
  email: string;
  firstName: string;
  lastName: string;
  passwordHash: string;
  emailVerifiedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

/** Public user representation; never includes email or passwordHash. */
export interface PublicUser {
  id: string;
  username: string;
}

/** Authenticated user's own profile representation. */
export interface AuthUser {
  id: string;
  username: string;
  email: string;
  firstName: string;
  lastName: string;
  emailVerifiedAt: Date | null;
}

export interface CreateUserInput {
  username: string;
  email: string;
  firstName: string;
  lastName: string;
  passwordHash: string;
}

export interface SessionRecord {
  idHash: string;
  userId: string;
  expiresAt: Date;
  createdAt: Date;
}

export interface CreateSessionInput {
  idHash: string;
  userId: string;
  expiresAt: Date;
}

export type AuthMethod = "session" | "token";

export interface ApiTokenRecord {
  id: string;
  userId: string;
  name: string;
  tokenHash: string;
  createdAt: Date;
  lastUsedAt: Date | null;
  expiresAt: Date | null;
  revokedAt: Date | null;
}

export type ApiTokenStatus = "active" | "revoked" | "expired";

export interface ApiTokenSummary {
  id: string;
  name: string;
  createdAt: Date;
  lastUsedAt: Date | null;
  expiresAt: Date | null;
  revokedAt: Date | null;
  status: ApiTokenStatus;
}

export interface CreateApiTokenInput {
  userId: string;
  name: string;
  tokenHash: string;
  expiresAt: Date | null;
}

export interface EmailVerificationTokenRecord {
  id: string;
  userId: string;
  tokenHash: string;
  expiresAt: Date;
  usedAt: Date | null;
  createdAt: Date;
}

export interface CreateEmailVerificationTokenInput {
  userId: string;
  tokenHash: string;
  expiresAt: Date;
}

export interface PasswordResetTokenRecord {
  id: string;
  userId: string;
  tokenHash: string;
  expiresAt: Date;
  usedAt: Date | null;
  createdAt: Date;
}

export interface CreatePasswordResetTokenInput {
  userId: string;
  tokenHash: string;
  expiresAt: Date;
}

export class AppError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = new.target.name;
    this.statusCode = statusCode;
    this.code = code;
  }
}

export class ConflictError extends AppError {
  readonly field?: "email" | "username";

  constructor(message: string, field?: "email" | "username") {
    super(409, "CONFLICT", message);
    this.field = field;
  }
}

export class UnauthorizedError extends AppError {
  constructor(message = "Authentication required") {
    super(401, "UNAUTHORIZED", message);
  }
}

export class ForbiddenError extends AppError {
  constructor(message = "Forbidden") {
    super(403, "FORBIDDEN", message);
  }
}

export class TooManyRequestsError extends AppError {
  constructor(message = "Too many requests. Please try again later.") {
    super(429, "RATE_LIMITED", message);
  }
}

export class NotFoundError extends AppError {
  constructor(message = "Resource not found") {
    super(404, "NOT_FOUND", message);
  }
}

export class PayloadTooLargeError extends AppError {
  constructor(message = "Upload exceeds maximum allowed size") {
    super(413, "PAYLOAD_TOO_LARGE", message);
  }
}

export class ValidationError extends AppError {
  readonly field?: string;

  constructor(message: string, field?: string) {
    super(400, "VALIDATION_ERROR", message);
    this.field = field;
  }
}

export class EmailNotVerifiedError extends AppError {
  constructor(message = "Please verify your email address before logging in.") {
    super(403, "EMAIL_NOT_VERIFIED", message);
  }
}
