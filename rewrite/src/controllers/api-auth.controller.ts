import type { Request, Response } from "express";
import type { TokenService } from "../services/token.service.js";

export class ApiAuthController {
  constructor(private readonly tokenService: TokenService) {}

  me = (req: Request, res: Response): void => {
    res.json({ user: req.authUser });
  };

  revokeCurrentToken = async (req: Request, res: Response): Promise<void> => {
    if (req.apiTokenHash) {
      await this.tokenService.revokeByHash(req.apiTokenHash);
    }
    res.status(204).send();
  };
}
