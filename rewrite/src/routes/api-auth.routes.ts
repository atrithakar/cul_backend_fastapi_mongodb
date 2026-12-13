import { Router } from "express";
import type { ApiAuthController } from "../controllers/api-auth.controller.js";
import { requireApiAuth } from "../middleware/session-auth.js";

export function createApiAuthRouter(controller: ApiAuthController): Router {
  const router = Router();
  router.get("/me", requireApiAuth, controller.me);
  return router;
}
