import path from "node:path";
import express from "express";
import type { AppConfig } from "./config/env.js";
import { ApiAuthController } from "./controllers/api-auth.controller.js";
import { WebAuthController } from "./controllers/web-auth.controller.js";
import { WebTokensController } from "./controllers/web-tokens.controller.js";
import { createCsrfMiddleware } from "./middleware/csrf.js";
import {
  createSecurityHeaders,
  errorHandler,
  notFoundHandler,
} from "./middleware/error-handler.js";
import { createSessionMiddleware } from "./middleware/session-auth.js";
import { createApiAuthRouter } from "./routes/api-auth.routes.js";
import { type AuthRateLimitConfig, createWebAuthRouter } from "./routes/web-auth.routes.js";
import { type TokenRateLimitConfig, createWebTokensRouter } from "./routes/web-tokens.routes.js";
import type { AuthService } from "./services/auth.service.js";
import type { TokenService } from "./services/token.service.js";

export interface AppDependencies {
  config: AppConfig;
  authService: AuthService;
  tokenService: TokenService;
  rateLimitConfig?: AuthRateLimitConfig;
  tokenRateLimitConfig?: TokenRateLimitConfig;
  checkReady?: () => Promise<boolean>;
}

export function createApp({
  config,
  authService,
  tokenService,
  rateLimitConfig,
  tokenRateLimitConfig,
  checkReady,
}: AppDependencies) {
  const app = express();
  const rootDir = path.resolve(import.meta.dirname, "..");

  app.disable("x-powered-by");
  app.set("trust proxy", config.trustProxy);
  app.set("view engine", "ejs");
  app.set("views", path.join(rootDir, "views"));

  app.use(createSecurityHeaders(config.cookieSecure));
  app.use("/static", express.static(path.join(rootDir, "public")));
  app.use((_req, res, next) => {
    res.setHeader("Cache-Control", "no-store");
    next();
  });

  app.get("/ping", (_req, res) => {
    res.type("text/plain").send("A");
  });

  app.get("/healthz", async (_req, res) => {
    if (!checkReady) {
      res.status(200).json({ status: "ok" });
      return;
    }

    try {
      const ok = await checkReady();
      if (ok) {
        res.status(200).json({ status: "ok" });
        return;
      }
    } catch {
      // Handled below with 503
    }
    res.status(503).json({ status: "unavailable" });
  });

  app.use(createSessionMiddleware(authService, config.cookieSecure));

  const apiAuthController = new ApiAuthController(tokenService);
  app.use("/api/v1", createApiAuthRouter(apiAuthController, tokenService));

  const csrfMiddleware = createCsrfMiddleware({
    csrfSecret: config.csrfSecret,
    cookieSecure: config.cookieSecure,
  });
  const webAuthController = new WebAuthController(authService, config.cookieSecure);
  const webTokensController = new WebTokensController(tokenService);

  const webRouter = express.Router();
  webRouter.use((req, _res, next) => {
    if (req.path.startsWith("/api/")) {
      next("router");
      return;
    }
    next();
  });
  webRouter.use(express.urlencoded({ extended: false, limit: "16kb" }));
  webRouter.use(csrfMiddleware);
  webRouter.use(createWebAuthRouter(webAuthController, rateLimitConfig));
  webRouter.use(createWebTokensRouter(webTokensController, tokenService, tokenRateLimitConfig));
  app.use("/", webRouter);

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}
