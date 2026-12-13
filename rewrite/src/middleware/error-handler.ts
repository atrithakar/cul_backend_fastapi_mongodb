import type { ErrorRequestHandler, RequestHandler } from "express";
import { AppError } from "../models/auth.types.js";

export function createSecurityHeaders(cookieSecure: boolean): RequestHandler {
  return (_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "same-origin");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
    );
    if (cookieSecure) {
      res.setHeader("Strict-Transport-Security", "max-age=15552000");
    }
    next();
  };
}

export const notFoundHandler: RequestHandler = (req, res) => {
  if (req.path.startsWith("/api/")) {
    res.status(404).json({ error: "Not found" });
    return;
  }

  res.status(404).render("error", {
    title: "Not Found",
    statusCode: 404,
    message: "The page you requested could not be found.",
  });
};

function genericClientErrorMessage(statusCode: number): string {
  switch (statusCode) {
    case 400:
      return "Bad request";
    case 401:
      return "Authentication required";
    case 403:
      return "Forbidden";
    case 404:
      return "Not found";
    case 413:
      return "Request body too large";
    case 415:
      return "Unsupported media type";
    default:
      return "Request could not be processed";
  }
}

function classifyError(err: unknown): { statusCode: number; message: string; retryAfter?: string } {
  if (err instanceof AppError) {
    return {
      statusCode: err.statusCode,
      message: err.message,
      retryAfter: err.code === "BUSY" ? "5" : undefined,
    };
  }

  if (typeof err === "object" && err !== null) {
    const record = err as { type?: unknown; status?: unknown; statusCode?: unknown };
    if (record.type === "entity.parse.failed") {
      return { statusCode: 400, message: "Malformed request body" };
    }
    if (record.type === "entity.too.large") {
      return { statusCode: 413, message: "Request body too large" };
    }

    const rawStatus =
      typeof record.statusCode === "number"
        ? record.statusCode
        : typeof record.status === "number"
          ? record.status
          : undefined;
    if (rawStatus !== undefined && rawStatus >= 400 && rawStatus <= 499) {
      return { statusCode: rawStatus, message: genericClientErrorMessage(rawStatus) };
    }
  }

  return { statusCode: 500, message: "An unexpected internal error occurred." };
}

export const errorHandler: ErrorRequestHandler = (err, req, res, next) => {
  if (res.headersSent) {
    next(err);
    return;
  }

  const { statusCode, message, retryAfter } = classifyError(err);

  if (retryAfter) {
    res.setHeader("Retry-After", retryAfter);
  }

  if (statusCode >= 500) {
    console.error("[error]", err);
  }

  if (req.path.startsWith("/api/")) {
    res.status(statusCode).json({ error: message });
    return;
  }

  res.status(statusCode).render("error", {
    title: statusCode === 403 ? "Forbidden" : "Error",
    statusCode,
    message,
  });
};
