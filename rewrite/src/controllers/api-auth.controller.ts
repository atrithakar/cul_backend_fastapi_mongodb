import type { Request, Response } from "express";

export class ApiAuthController {
  me = (req: Request, res: Response): void => {
    res.json({ user: req.authUser });
  };
}
