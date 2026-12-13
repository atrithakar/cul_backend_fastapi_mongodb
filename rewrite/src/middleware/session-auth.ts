import type { NextFunction, Request, RequestHandler, Response } from "express";
import { UnauthorizedError, type AuthUser } from "../models/auth.types.js";
import type { AuthService } from "../services/auth.service.js";
import { parseCookies } from "./cookies.js";

export const SESSION_COOKIE_NAME = "cul_session";

declare global {
  namespace Express {
    interface Request {
      authUser?: AuthUser;
      sessionToken?: string;
    }
  }
}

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
    req.sessionToken = rawToken;
    res.locals.currentUser = user;
    next();
  };
}

export function requireApiAuth(req: Request, _res: Response, next: NextFunction): void {
  if (!req.authUser) {
    next(new UnauthorizedError("Authentication required"));
    return;
  }
  next();
}
