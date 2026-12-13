import { Router } from "express";
import type { WebTokensController } from "../controllers/web-tokens.controller.js";
import { createRateLimiter } from "../middleware/rate-limit.js";
import { requireWebAuth } from "../middleware/session-auth.js";
import type { TokenService } from "../services/token.service.js";

export interface TokenRateLimitConfig {
  windowMs?: number;
  maxTokenCreations?: number;
}

export function createWebTokensRouter(
  controller: WebTokensController,
  tokenService: TokenService,
  rateLimitConfig: TokenRateLimitConfig = {},
): Router {
  const router = Router();
  const windowMs = rateLimitConfig.windowMs ?? 15 * 60 * 1000;

  const createTokenLimiter = createRateLimiter({
    keyPrefix: "token-create",
    windowMs,
    maxRequests: rateLimitConfig.maxTokenCreations ?? 10,
    onRateLimited: async (req, res, next) => {
      try {
        const tokens = req.authUser ? await tokenService.listForUser(req.authUser.id) : [];
        const values = {
          name: typeof req.body?.name === "string" ? req.body.name.trim() : "",
          expires_in_days:
            typeof req.body?.expires_in_days === "string" ? req.body.expires_in_days.trim() : "",
        };
        res.status(429).render("tokens", {
          title: "CUL - API Tokens",
          tokens,
          newToken: null,
          error: "Too many tokens created recently. Please wait a few minutes and try again.",
          notice: null,
          values,
        });
      } catch (err) {
        next(err);
      }
    },
  });

  router.get("/tokens", requireWebAuth, controller.listTokens);
  router.post("/tokens", requireWebAuth, createTokenLimiter, controller.createToken);
  router.post("/tokens/:id/revoke", requireWebAuth, controller.revokeToken);

  return router;
}
