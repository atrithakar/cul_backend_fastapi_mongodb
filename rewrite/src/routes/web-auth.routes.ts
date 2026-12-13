import { Router } from "express";
import type { WebAuthController } from "../controllers/web-auth.controller.js";
import { createRateLimiter } from "../middleware/rate-limit.js";
import { requireWebAuth } from "../middleware/session-auth.js";

export interface AuthRateLimitConfig {
  windowMs?: number;
  maxLoginAttempts?: number;
  maxSignupAttempts?: number;
}

export function createWebAuthRouter(
  controller: WebAuthController,
  rateLimitConfig: AuthRateLimitConfig = {},
): Router {
  const router = Router();
  const windowMs = rateLimitConfig.windowMs ?? 15 * 60 * 1000;

  const loginLimiter = createRateLimiter({
    keyPrefix: "login",
    windowMs,
    maxRequests: rateLimitConfig.maxLoginAttempts ?? 15,
    onRateLimited: (req, res) => {
      const email = typeof req.body?.email === "string" ? req.body.email.trim() : "";
      res.status(429).render("auth/login", {
        title: "CUL - Login",
        error: "Too many login attempts. Please wait a few minutes and try again.",
        notice: null,
        values: { email },
      });
    },
  });

  const signupLimiter = createRateLimiter({
    keyPrefix: "signup",
    windowMs,
    maxRequests: rateLimitConfig.maxSignupAttempts ?? 10,
    onRateLimited: (req, res) => {
      const values = {
        first_name: typeof req.body?.first_name === "string" ? req.body.first_name.trim() : "",
        last_name: typeof req.body?.last_name === "string" ? req.body.last_name.trim() : "",
        email: typeof req.body?.email === "string" ? req.body.email.trim() : "",
        username: typeof req.body?.username === "string" ? req.body.username.trim() : "",
      };
      res.status(429).render("auth/signup", {
        title: "CUL - Signup",
        error: "Too many signup attempts. Please wait a few minutes and try again.",
        fieldErrors: {},
        values,
      });
    },
  });

  router.get("/", controller.showHome);
  router.get("/profile", requireWebAuth, controller.showProfile);
  router.get("/login", controller.showLogin);
  router.post("/login", loginLimiter, controller.handleLogin);
  router.get("/signup", controller.showSignup);
  router.post("/signup", signupLimiter, controller.handleSignup);
  router.post("/logout", controller.handleLogout);

  return router;
}
