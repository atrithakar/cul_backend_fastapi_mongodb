import crypto from "node:crypto";
import type { NextFunction, Request, RequestHandler, Response } from "express";
import { ForbiddenError } from "../models/auth.types.js";
import { parseCookies } from "./cookies.js";

export const CSRF_COOKIE_NAME = "cul_csrf";
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

function signCsrfNonce(secret: string, cookieSecret: string, nonce: string): string {
  return crypto.createHmac("sha256", secret).update(`${cookieSecret}:${nonce}`).digest("hex");
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0 || a.length % 2 !== 0) {
    return false;
  }
  if (!/^[0-9a-f]+$/i.test(a) || !/^[0-9a-f]+$/i.test(b)) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

export interface CsrfOptions {
  csrfSecret: string;
  cookieSecure: boolean;
}

/**
 * Signed double-submit CSRF protection for server-rendered HTML forms.
 * Binds an HttpOnly SameSite=Lax cookie to an HMAC-signed per-render token.
 */
export function createCsrfMiddleware(options: CsrfOptions): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const cookies = parseCookies(req.headers.cookie);
    let cookieSecret = cookies[CSRF_COOKIE_NAME];
    const hasValidCookie = Boolean(cookieSecret && /^[0-9a-f]{64}$/i.test(cookieSecret));

    if (!SAFE_METHODS.has(req.method.toUpperCase())) {
      if (!hasValidCookie || !cookieSecret) {
        next(new ForbiddenError("Invalid or missing CSRF token. Please reload the page."));
        return;
      }

      const submittedToken =
        (typeof req.body?._csrf === "string" ? req.body._csrf : undefined) ??
        req.get("x-csrf-token");

      if (!submittedToken) {
        next(new ForbiddenError("Invalid or missing CSRF token. Please reload the page."));
        return;
      }

      const parts = submittedToken.split(".");
      if (parts.length !== 2) {
        next(new ForbiddenError("Invalid or missing CSRF token. Please reload the page."));
        return;
      }

      const [nonce, sig] = parts;
      if (!nonce || !sig || !/^[0-9a-f]{32}$/i.test(nonce)) {
        next(new ForbiddenError("Invalid or missing CSRF token. Please reload the page."));
        return;
      }

      const expectedSig = signCsrfNonce(options.csrfSecret, cookieSecret, nonce);
      if (!timingSafeHexEqual(sig, expectedSig)) {
        next(new ForbiddenError("Invalid or missing CSRF token. Please reload the page."));
        return;
      }
    }

    if (!hasValidCookie || !cookieSecret) {
      cookieSecret = crypto.randomBytes(32).toString("hex");
      res.cookie(CSRF_COOKIE_NAME, cookieSecret, {
        httpOnly: true,
        sameSite: "lax",
        secure: options.cookieSecure,
        path: "/",
      });
    }

    const freshNonce = crypto.randomBytes(16).toString("hex");
    const freshSig = signCsrfNonce(options.csrfSecret, cookieSecret, freshNonce);
    res.locals.csrfToken = `${freshNonce}.${freshSig}`;
    next();
  };
}
