import type { Request, Response } from "express";
import { SESSION_COOKIE_NAME } from "../middleware/session-auth.js";
import {
  ConflictError,
  EmailNotVerifiedError,
  UnauthorizedError,
  ValidationError,
} from "../models/auth.types.js";
import type { AuthService } from "../services/auth.service.js";
import {
  loginSchema,
  resendVerificationSchema,
  signupSchema,
} from "../validators/auth.validator.js";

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
    let error: string | null = null;
    if (req.query.registered === "1") {
      notice = "Account created. Please check your email to verify your address before logging in.";
    } else if (req.query.registered === "warn") {
      error =
        "Account created, but we could not send the verification email. Please resend it below.";
    } else if (req.query.verified === "1") {
      notice = "Email verified! You can now log in.";
    } else if (req.query.logged_out === "1") {
      notice = "You have been logged out.";
    }

    res.render("auth/login", {
      title: "CUL - Login",
      error,
      notice,
      showResendLink: req.query.registered === "warn",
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
        showResendLink: false,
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
          showResendLink: false,
          values: { email: parsed.data.email },
        });
        return;
      }
      if (err instanceof EmailNotVerifiedError) {
        res.status(403).render("auth/login", {
          title: "CUL - Login",
          error: err.message,
          notice: null,
          showResendLink: true,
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
      const result = await this.authService.signup({
        firstName: parsed.data.first_name,
        lastName: parsed.data.last_name,
        email: parsed.data.email,
        username: parsed.data.username,
        password: parsed.data.password,
      });
      res.redirect(303, result.verificationEmailSent ? "/login?registered=1" : "/login?registered=warn");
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

  verifyEmail = async (req: Request, res: Response): Promise<void> => {
    const token = typeof req.query.token === "string" ? req.query.token.trim() : "";
    try {
      await this.authService.verifyEmail(token);
      if (req.authUser) {
        res.redirect(303, "/profile");
        return;
      }
      res.redirect(303, "/login?verified=1");
    } catch (err) {
      if (err instanceof ValidationError) {
        res.status(400).render("auth/verify-email", {
          title: "CUL - Email Verification",
          error: err.message,
        });
        return;
      }
      throw err;
    }
  };

  showResendVerification = (req: Request, res: Response): void => {
    if (req.authUser) {
      res.redirect(303, "/profile");
      return;
    }

    res.render("auth/resend-verification", {
      title: "CUL - Resend Verification Email",
      error: null,
      notice: null,
      values: { email: "" },
    });
  };

  handleResendVerification = async (req: Request, res: Response): Promise<void> => {
    if (req.authUser) {
      res.redirect(303, "/profile");
      return;
    }

    const rawEmail = typeof req.body?.email === "string" ? req.body.email.trim() : "";
    const parsed = resendVerificationSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).render("auth/resend-verification", {
        title: "CUL - Resend Verification Email",
        error: parsed.error.issues[0]?.message ?? "Please enter a valid email address.",
        notice: null,
        values: { email: rawEmail },
      });
      return;
    }

    await this.authService.resendVerification(parsed.data.email);
    res.render("auth/resend-verification", {
      title: "CUL - Resend Verification Email",
      error: null,
      notice:
        "If an unverified account matches that email, a new verification link has been sent.",
      values: { email: "" },
    });
  };
}
