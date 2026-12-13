import type { Request, Response } from "express";
import { SESSION_COOKIE_NAME } from "../middleware/session-auth.js";
import { ConflictError, UnauthorizedError, ValidationError } from "../models/auth.types.js";
import type { AuthService } from "../services/auth.service.js";
import { loginSchema, signupSchema } from "../validators/auth.validator.js";

function extractFieldErrors(
  issues: { path: PropertyKey[]; message: string }[],
): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const issue of issues) {
    const key = String(issue.path[0] ?? "form");
    if (!errors[key]) {
      errors[key] = issue.message;
    }
  }
  return errors;
}

export class WebAuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly cookieSecure: boolean,
  ) {}

  showHome = (_req: Request, res: Response): void => {
    res.render("home", {
      title: "CUL - C/C++ Module Registry",
    });
  };

  showProfile = (req: Request, res: Response): void => {
    res.render("profile", {
      title: "CUL - Profile",
      user: req.authUser,
    });
  };

  showLogin = (req: Request, res: Response): void => {
    if (req.authUser) {
      res.redirect(303, "/profile");
      return;
    }

    let notice: string | null = null;
    if (req.query.registered === "1") {
      notice = "Account created successfully. Please log in.";
    } else if (req.query.logged_out === "1") {
      notice = "You have been logged out.";
    }

    res.render("auth/login", {
      title: "CUL - Login",
      error: null,
      notice,
      values: { email: "" },
    });
  };

  handleLogin = async (req: Request, res: Response): Promise<void> => {
    if (req.authUser) {
      res.redirect(303, "/profile");
      return;
    }

    const rawEmail = typeof req.body?.email === "string" ? req.body.email.trim() : "";
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).render("auth/login", {
        title: "CUL - Login",
        error: parsed.error.issues[0]?.message ?? "Please check your login details.",
        notice: null,
        values: { email: rawEmail },
      });
      return;
    }

    try {
      const result = await this.authService.login(parsed.data.email, parsed.data.password);
      res.cookie(SESSION_COOKIE_NAME, result.rawSessionToken, {
        httpOnly: true,
        sameSite: "lax",
        secure: this.cookieSecure,
        expires: result.expiresAt,
        path: "/",
      });
      res.redirect(303, "/profile");
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        res.status(401).render("auth/login", {
          title: "CUL - Login",
          error: "Invalid email or password.",
          notice: null,
          values: { email: parsed.data.email },
        });
        return;
      }
      throw err;
    }
  };

  showSignup = (req: Request, res: Response): void => {
    if (req.authUser) {
      res.redirect(303, "/profile");
      return;
    }

    res.render("auth/signup", {
      title: "CUL - Signup",
      error: null,
      fieldErrors: {},
      values: {
        first_name: "",
        last_name: "",
        email: "",
        username: "",
      },
    });
  };

  handleSignup = async (req: Request, res: Response): Promise<void> => {
    if (req.authUser) {
      res.redirect(303, "/profile");
      return;
    }

    const values = {
      first_name: typeof req.body?.first_name === "string" ? req.body.first_name.trim() : "",
      last_name: typeof req.body?.last_name === "string" ? req.body.last_name.trim() : "",
      email: typeof req.body?.email === "string" ? req.body.email.trim() : "",
      username: typeof req.body?.username === "string" ? req.body.username.trim() : "",
    };

    const parsed = signupSchema.safeParse(req.body);
    if (!parsed.success) {
      const fieldErrors = extractFieldErrors(parsed.error.issues);
      res.status(400).render("auth/signup", {
        title: "CUL - Signup",
        error: parsed.error.issues[0]?.message ?? "Please fix the highlighted fields.",
        fieldErrors,
        values,
      });
      return;
    }

    try {
      await this.authService.signup({
        firstName: parsed.data.first_name,
        lastName: parsed.data.last_name,
        email: parsed.data.email,
        username: parsed.data.username,
        password: parsed.data.password,
      });
      res.redirect(303, "/login?registered=1");
    } catch (err) {
      if (err instanceof ConflictError) {
        const fieldErrors = err.field ? { [err.field]: err.message } : {};
        res.status(409).render("auth/signup", {
          title: "CUL - Signup",
          error: err.message,
          fieldErrors,
          values,
        });
        return;
      }
      if (err instanceof ValidationError) {
        const fieldErrors = err.field ? { [err.field]: err.message } : {};
        res.status(400).render("auth/signup", {
          title: "CUL - Signup",
          error: err.message,
          fieldErrors,
          values,
        });
        return;
      }
      throw err;
    }
  };

  handleLogout = async (req: Request, res: Response): Promise<void> => {
    await this.authService.logout(req.sessionToken);
    res.clearCookie(SESSION_COOKIE_NAME, {
      httpOnly: true,
      sameSite: "lax",
      secure: this.cookieSecure,
      path: "/",
    });
    res.redirect(303, "/login?logged_out=1");
  };
}
