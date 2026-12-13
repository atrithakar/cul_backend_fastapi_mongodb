import type { ErrorRequestHandler, RequestHandler } from "express";
import { AppError } from "../models/auth.types.js";

export const securityHeaders: RequestHandler = (_req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "same-origin");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'",
  );
  next();
};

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

export const errorHandler: ErrorRequestHandler = (err, req, res, next) => {
  if (res.headersSent) {
    next(err);
    return;
  }

  const statusCode = err instanceof AppError ? err.statusCode : 500;
  const message =
    err instanceof AppError ? err.message : "An unexpected internal error occurred.";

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
