import type { NextFunction, Request, RequestHandler, Response } from "express";
import { type AuthMethod, type AuthUser, UnauthorizedError } from "../models/auth.types.js";
import type { AuthService } from "../services/auth.service.js";
import type { TokenService } from "../services/token.service.js";
import { parseCookies } from "./cookies.js";

export const SESSION_COOKIE_NAME = "cul_session";

declare global {
  namespace Express {
    interface Request {
      authUser?: AuthUser;
      authMethod?: AuthMethod;
      sessionToken?: string;
      apiTokenHash?: string;
    }
  }
}

/**
 * Global session-cookie middleware. Resolves ONLY the browser session cookie and
 * completely ignores Authorization headers so API tokens cannot authenticate on web routes.
 */
export function createSessionMiddleware(
  authService: AuthService,
  cookieSecure: boolean,
): RequestHandler {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const cookies = parseCookies(req.headers.cookie);
    const rawToken = cookies[SESSION_COOKIE_NAME];

    if (!rawToken) {
      res.locals.currentUser = null;
      next();
      return;
    }

    const user = await authService.authenticateSession(rawToken);
    if (!user) {
      res.clearCookie(SESSION_COOKIE_NAME, {
        httpOnly: true,
        sameSite: "lax",
        secure: cookieSecure,
        path: "/",
      });
      res.locals.currentUser = null;
      next();
      return;
    }

    req.authUser = user;
    req.authMethod = "session";
    req.sessionToken = rawToken;
    res.locals.currentUser = user;
    next();
  };
}

/**
 * Bearer token parser scoped strictly to /api/v1.
 * When an Authorization: Bearer header is present, it overrides any session cookie
 * and returns 401 if invalid (never falling back to the cookie).
 */
export function createApiBearerMiddleware(tokenService: TokenService): RequestHandler {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const authHeader = req.headers.authorization;
    if (authHeader === undefined) {
      next();
      return;
    }

    const bearerMatch = authHeader.match(/^Bearer(?:\s+(.*))?$/i);
    if (!bearerMatch) {
      next();
      return;
    }

    const rawBearer = bearerMatch[1]?.trim() ?? "";
    const tokenAuth = rawBearer ? await tokenService.authenticate(rawBearer) : null;
    if (!tokenAuth) {
      req.authUser = undefined;
      req.authMethod = undefined;
      req.sessionToken = undefined;
      req.apiTokenHash = undefined;
      res.locals.currentUser = null;
      next(new UnauthorizedError("Invalid or expired API token"));
      return;
    }

    req.authUser = tokenAuth.user;
    req.authMethod = "token";
    req.sessionToken = undefined;
    req.apiTokenHash = tokenAuth.tokenHash;
    res.locals.currentUser = tokenAuth.user;
    next();
  };
}

/**
 * Guards read-only /api/v1 endpoints (allows either API token or session cookie).
 * Cookie-authenticated API writes are not allowed because /api/v1 is outside CSRF protection.
 */
export function requireApiAuth(req: Request, _res: Response, next: NextFunction): void {
  if (!req.authUser) {
    next(new UnauthorizedError("Authentication required"));
    return;
  }
  next();
}

/**
 * Guards all write endpoints under /api/v1 (API Bearer token authentication only).
 * Cookie-authenticated API writes are not allowed because /api/v1 is outside CSRF protection.
 */
export function requireApiToken(req: Request, _res: Response, next: NextFunction): void {
  if (!req.authUser || req.authMethod !== "token" || !req.apiTokenHash) {
    next(new UnauthorizedError("API token authentication required"));
    return;
  }
  next();
}

/**
 * Requires an authenticated web session; redirects anonymous requests to /login.
 * Defense in depth: only accepts session-cookie auth, never API tokens.
 */
export function requireWebAuth(req: Request, res: Response, next: NextFunction): void {
  if (!req.authUser || req.authMethod !== "session") {
    res.redirect(303, "/login");
    return;
  }
  next();
}
