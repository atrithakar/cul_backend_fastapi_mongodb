import type { Request, Response } from "express";
import { ConflictError } from "../models/auth.types.js";
import type { TokenService } from "../services/token.service.js";
import { createTokenSchema } from "../validators/auth.validator.js";

export class WebTokensController {
  constructor(private readonly tokenService: TokenService) {}

  listTokens = async (req: Request, res: Response): Promise<void> => {
    const tokens = await this.tokenService.listForUser(req.authUser!.id);
    const notice = req.query.revoked === "1" ? "Token revoked." : null;

    res.render("tokens", {
      title: "CUL - API Tokens",
      tokens,
      newToken: null,
      error: null,
      notice,
      values: { name: "", expires_in_days: "" },
    });
  };

  createToken = async (req: Request, res: Response): Promise<void> => {
    const values = {
      name: typeof req.body?.name === "string" ? req.body.name.trim() : "",
      expires_in_days:
        typeof req.body?.expires_in_days === "string" ? req.body.expires_in_days.trim() : "",
    };

    const parsed = createTokenSchema.safeParse(req.body);
    if (!parsed.success) {
      const tokens = await this.tokenService.listForUser(req.authUser!.id);
      res.status(400).render("tokens", {
        title: "CUL - API Tokens",
        tokens,
        newToken: null,
        error: parsed.error.issues[0]?.message ?? "Invalid token details.",
        notice: null,
        values,
      });
      return;
    }

    try {
      const created = await this.tokenService.create(
        req.authUser!.id,
        parsed.data.name,
        parsed.data.expires_in_days,
      );
      const tokens = await this.tokenService.listForUser(req.authUser!.id);

      res.status(201).render("tokens", {
        title: "CUL - API Tokens",
        tokens,
        newToken: {
          name: created.token.name,
          rawToken: created.rawToken,
          expiresAt: created.token.expiresAt,
        },
        error: null,
        notice: null,
        values: { name: "", expires_in_days: "" },
      });
    } catch (err) {
      if (err instanceof ConflictError) {
        const tokens = await this.tokenService.listForUser(req.authUser!.id);
        res.status(409).render("tokens", {
          title: "CUL - API Tokens",
          tokens,
          newToken: null,
          error: err.message,
          notice: null,
          values,
        });
        return;
      }
      throw err;
    }
  };

  revokeToken = async (req: Request, res: Response): Promise<void> => {
    const tokenId = typeof req.params.id === "string" ? req.params.id : "";
    await this.tokenService.revokeOwnToken(tokenId, req.authUser!.id);
    res.redirect(303, "/tokens?revoked=1");
  };
}
