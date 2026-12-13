export interface User {
  id: string;
  username: string;
  email: string;
  firstName: string;
  lastName: string;
  passwordHash: string;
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
