import express, { Router } from "express";
import type { ApiAuthController } from "../controllers/api-auth.controller.js";
import { requireApiAuth, requireApiToken } from "../middleware/session-auth.js";

export function createApiAuthRouter(controller: ApiAuthController): Router {
  const router = Router();
  router.use(express.json({ limit: "16kb" }));
  router.get("/me", requireApiAuth, controller.me);
  router.delete("/tokens/current", requireApiToken, controller.revokeCurrentToken);
  return router;
}
