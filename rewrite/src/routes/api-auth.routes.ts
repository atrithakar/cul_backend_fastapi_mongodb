import express, { Router } from "express";
import type { ApiAuthController } from "../controllers/api-auth.controller.js";
import {
  createApiBearerMiddleware,
  requireApiAuth,
  requireApiToken,
} from "../middleware/session-auth.js";
import type { TokenService } from "../services/token.service.js";

export function createApiAuthRouter(
  controller: ApiAuthController,
  tokenService: TokenService,
): Router {
  const router = Router();
  router.use(createApiBearerMiddleware(tokenService));
  router.use(express.json({ limit: "16kb" }));
  router.get("/me", requireApiAuth, controller.me);
  router.delete("/tokens/current", requireApiToken, controller.revokeCurrentToken);
  return router;
}
