import path from "node:path";
import express from "express";
import type { AppConfig } from "./config/env.js";
import { ApiAuthController } from "./controllers/api-auth.controller.js";
import { WebAuthController } from "./controllers/web-auth.controller.js";
import { createCsrfMiddleware } from "./middleware/csrf.js";
import { errorHandler, notFoundHandler, securityHeaders } from "./middleware/error-handler.js";
import { createSessionMiddleware } from "./middleware/session-auth.js";
import { createApiAuthRouter } from "./routes/api-auth.routes.js";
import { type AuthRateLimitConfig, createWebAuthRouter } from "./routes/web-auth.routes.js";
import type { AuthService } from "./services/auth.service.js";

export interface AppDependencies {
  config: AppConfig;
  authService: AuthService;
  rateLimitConfig?: AuthRateLimitConfig;
}

export function createApp({ config, authService, rateLimitConfig }: AppDependencies) {
  const app = express();
  const rootDir = path.resolve(import.meta.dirname, "..");

  app.set("trust proxy", config.trustProxy);
  app.set("view engine", "ejs");
  app.set("views", path.join(rootDir, "views"));

  app.use(securityHeaders);
  app.use("/static", express.static(path.join(rootDir, "public")));
  app.use(express.urlencoded({ extended: false, limit: "16kb" }));
  app.use(express.json({ limit: "16kb" }));

  app.get("/ping", (_req, res) => {
    res.type("text/plain").send("A");
  });

  app.use(createSessionMiddleware(authService, config.cookieSecure));

  const apiAuthController = new ApiAuthController();
  app.use("/api/v1", createApiAuthRouter(apiAuthController));

  const csrfMiddleware = createCsrfMiddleware({
    csrfSecret: config.csrfSecret,
    cookieSecure: config.cookieSecure,
  });
  const webAuthController = new WebAuthController(authService, config.cookieSecure);
  app.use("/", csrfMiddleware, createWebAuthRouter(webAuthController, rateLimitConfig));

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}
