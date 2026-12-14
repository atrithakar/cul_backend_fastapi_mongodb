import type { Request, Response } from "express";
import { SESSION_COOKIE_NAME } from "../middleware/session-auth.js";
import {
  type AuthUser,
  ConflictError,
  EmailNotVerifiedError,
  UnauthorizedError,
  ValidationError,
} from "../models/auth.types.js";
import type { AuthService } from "../services/auth.service.js";
import type { PasswordResetMode } from "../services/email.service.js";
import {
  loginSchema,
  passwordResetRequestSchema,
  resendVerificationSchema,
  resetPasswordSchema,
  signupSchema,
} from "../validators/auth.validator.js";

export interface PasswordResetViewMeta {
  mode: PasswordResetMode;
  requestTitle: string;
  requestHeading: string;
  requestSubtitle: string;
  requestAction: string;
  requestButtonLabel: string;
  resetTitle: string;
  resetHeading: string;
  resetSubtitle: string;
  resetButtonLabel: string;
  backHref: string;
  backLabel: string;
  lockedEmail: string | null;
}

export function getPasswordResetViewMeta(authUser?: AuthUser): PasswordResetViewMeta {
  if (authUser) {
    return {
      mode: "change",
      requestTitle: "CUL - Change Password",
      requestHeading: "Change Password",
      requestSubtitle: `We'll send a password change link to your email address (@${authUser.username})`,
      requestAction: "/change-password",
      requestButtonLabel: "Send Change Password Email",
      resetTitle: "CUL - Change Password",
      resetHeading: "Change Password",
      resetSubtitle: "Choose a new password for your account",
      resetButtonLabel: "Change Password",
      backHref: "/profile",
      backLabel: "Back to profile",
      lockedEmail: authUser.email,
    };
  }

  return {
    mode: "forgot",
    requestTitle: "CUL - Forgot Password",
    requestHeading: "Forgot Password",
    requestSubtitle: "Enter your email address to receive a password reset link",
    requestAction: "/forgot-password",
    requestButtonLabel: "Send Reset Link",
    resetTitle: "CUL - Reset Password",
    resetHeading: "Reset Password",
    resetSubtitle: "Choose a new password for your account",
    resetButtonLabel: "Reset Password",
    backHref: "/login",
    backLabel: "Back to login",
    lockedEmail: null,
  };
}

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
    const notice =
      req.query.password_changed === "1" ? "Your password has been updated." : null;
    res.render("profile", {
      title: "CUL - Profile",
      user: req.authUser,
      notice,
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
    } else if (req.query.password_reset === "1") {
      notice = "Password updated! You can now log in with your new password.";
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

  showPasswordResetRequest = (req: Request, res: Response): void => {
    if (req.authUser && req.path === "/forgot-password") {
      res.redirect(303, "/change-password");
      return;
    }
    if (!req.authUser && req.path === "/change-password") {
      res.redirect(303, "/forgot-password");
      return;
    }

    const meta = getPasswordResetViewMeta(req.authUser);
    res.render("auth/password-reset-request", {
      title: meta.requestTitle,
      meta,
      error: null,
      notice: null,
      values: { email: meta.lockedEmail ?? "" },
    });
  };

  handlePasswordResetRequest = async (req: Request, res: Response): Promise<void> => {
    const meta = getPasswordResetViewMeta(req.authUser);

    if (req.authUser) {
      const sent = await this.authService.requestPasswordReset(req.authUser.email, "change");
      if (!sent) {
        res.status(500).render("auth/password-reset-request", {
          title: meta.requestTitle,
          meta,
          error: "We could not send the password change email right now. Please try again later.",
          notice: null,
          values: { email: req.authUser.email },
        });
        return;
      }

      res.render("auth/password-reset-request", {
        title: meta.requestTitle,
        meta,
        error: null,
        notice: "We sent a password change link to your email address.",
        values: { email: req.authUser.email },
      });
      return;
    }

    const rawEmail = typeof req.body?.email === "string" ? req.body.email.trim() : "";
    const parsed = passwordResetRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).render("auth/password-reset-request", {
        title: meta.requestTitle,
        meta,
        error: parsed.error.issues[0]?.message ?? "Please enter a valid email address.",
        notice: null,
        values: { email: rawEmail },
      });
      return;
    }

    await this.authService.requestPasswordReset(parsed.data.email, "forgot");
    res.render("auth/password-reset-request", {
      title: meta.requestTitle,
      meta,
      error: null,
      notice: "If an account matches that email, a password reset link has been sent.",
      values: { email: "" },
    });
  };

  showResetPassword = async (req: Request, res: Response): Promise<void> => {
    const meta = getPasswordResetViewMeta(req.authUser);
    const token = typeof req.query.token === "string" ? req.query.token.trim() : "";
    const isValid = await this.authService.validatePasswordResetToken(token);

    res.status(isValid ? 200 : 400).render("auth/reset-password", {
      title: meta.resetTitle,
      meta,
      token,
      tokenError: isValid ? null : "This password reset link is invalid or has expired.",
      error: null,
      fieldErrors: {},
    });
  };

  handleResetPassword = async (req: Request, res: Response): Promise<void> => {
    const meta = getPasswordResetViewMeta(req.authUser);
    const rawToken = typeof req.body?.token === "string" ? req.body.token.trim() : "";
    const parsed = resetPasswordSchema.safeParse(req.body);

    if (!parsed.success) {
      const tokenInvalid = parsed.error.issues.some((issue) => issue.path[0] === "token");
      if (tokenInvalid) {
        res.status(400).render("auth/reset-password", {
          title: meta.resetTitle,
          meta,
          token: "",
          tokenError: "This password reset link is invalid or has expired.",
          error: null,
          fieldErrors: {},
        });
        return;
      }

      const fieldErrors = extractFieldErrors(parsed.error.issues);
      res.status(400).render("auth/reset-password", {
        title: meta.resetTitle,
        meta,
        token: rawToken,
        tokenError: null,
        error: parsed.error.issues[0]?.message ?? "Please fix the highlighted fields.",
        fieldErrors,
      });
      return;
    }

    try {
      const updatedUser = await this.authService.resetPassword(
        parsed.data.token,
        parsed.data.password,
      );

      if (req.authUser?.id === updatedUser.id) {
        const rotated = await this.authService.createSessionForUser(updatedUser.id);
        res.cookie(SESSION_COOKIE_NAME, rotated.rawSessionToken, {
          httpOnly: true,
          sameSite: "lax",
          secure: this.cookieSecure,
          expires: rotated.expiresAt,
          path: "/",
        });
        res.redirect(303, "/profile?password_changed=1");
        return;
      }

      if (req.authUser) {
        await this.authService.logout(req.sessionToken);
        res.clearCookie(SESSION_COOKIE_NAME, {
          httpOnly: true,
          sameSite: "lax",
          secure: this.cookieSecure,
          path: "/",
        });
      }

      res.redirect(303, "/login?password_reset=1");
    } catch (err) {
      if (err instanceof ValidationError) {
        if (err.field === "password") {
          res.status(400).render("auth/reset-password", {
            title: meta.resetTitle,
            meta,
            token: parsed.data.token,
            tokenError: null,
            error: err.message,
            fieldErrors: { password: err.message },
          });
          return;
        }

        res.status(400).render("auth/reset-password", {
          title: meta.resetTitle,
          meta,
          token: "",
          tokenError: err.message,
          error: null,
          fieldErrors: {},
        });
        return;
      }
      throw err;
    }
  };
}
