import nodemailer, { type Transporter } from "nodemailer";
import type { SmtpConfig } from "../config/env.js";

export interface VerificationEmailPayload {
  to: string;
  username: string;
  verificationUrl: string;
  expiresHours: number;
}

export type PasswordResetMode = "forgot" | "change";

export interface PasswordResetEmailPayload {
  to: string;
  username: string;
  resetUrl: string;
  expiresHours: number;
  mode: PasswordResetMode;
}

export interface EmailSender {
  sendVerificationEmail(payload: VerificationEmailPayload): Promise<void>;
  sendPasswordResetEmail(payload: PasswordResetEmailPayload): Promise<void>;
}

/**
 * Development fallback when SMTP_HOST is not configured: prints email action
 * links to stdout so local auth flows can be tested without an SMTP server.
 */
export class ConsoleEmailSender implements EmailSender {
  async sendVerificationEmail(payload: VerificationEmailPayload): Promise<void> {
    console.log(
      `[email-dev] Verify email for @${payload.username} (${payload.to}): ${payload.verificationUrl} (expires in ${payload.expiresHours}h)`,
    );
  }

  async sendPasswordResetEmail(payload: PasswordResetEmailPayload): Promise<void> {
    const label = payload.mode === "change" ? "Change password" : "Reset password";
    console.log(
      `[email-dev] ${label} for @${payload.username} (${payload.to}): ${payload.resetUrl} (expires in ${payload.expiresHours}h)`,
    );
  }
}

function formatHourLabel(hours: number): string {
  return hours === 1 ? "1 hour" : `${hours} hours`;
}

export class SmtpEmailSender implements EmailSender {
  private readonly transporter: Transporter;

  constructor(
    smtp: SmtpConfig,
    private readonly from: string,
  ) {
    this.transporter = nodemailer.createTransport({
      pool: true,
      maxConnections: 5,
      host: smtp.host,
      port: smtp.port,
      secure: smtp.secure,
      auth: smtp.user ? { user: smtp.user, pass: smtp.pass ?? "" } : undefined,
      connectionTimeout: 5_000,
      greetingTimeout: 5_000,
      socketTimeout: 10_000,
    });
  }

  async sendVerificationEmail(payload: VerificationEmailPayload): Promise<void> {
    const expiryLabel = formatHourLabel(payload.expiresHours);
    const subject = "Verify your CUL Registry email address";
    const text = [
      `Hi @${payload.username},`,
      "",
      "Thanks for signing up for CUL Registry. Please verify your email address by opening the link below:",
      "",
      payload.verificationUrl,
      "",
      `This link expires in ${expiryLabel}. If you did not create this account, you can ignore this email.`,
    ].join("\n");

    const html = `
      <p>Hi <strong>@${escapeHtml(payload.username)}</strong>,</p>
      <p>Thanks for signing up for CUL Registry. Please verify your email address by clicking the link below:</p>
      <p><a href="${escapeHtml(payload.verificationUrl)}">Verify your email address</a></p>
      <p>Or copy and paste this URL into your browser:</p>
      <p><code>${escapeHtml(payload.verificationUrl)}</code></p>
      <p>This link expires in ${escapeHtml(expiryLabel)}. If you did not create this account, you can ignore this email.</p>
    `.trim();

    await this.transporter.sendMail({
      from: this.from,
      to: payload.to,
      subject,
      text,
      html,
    });
  }

  async sendPasswordResetEmail(payload: PasswordResetEmailPayload): Promise<void> {
    const isChange = payload.mode === "change";
    const actionVerb = isChange ? "change" : "reset";
    const linkLabel = isChange ? "Change your password" : "Reset your password";
    const expiryLabel = formatHourLabel(payload.expiresHours);
    const subject = isChange
      ? "Change your CUL Registry password"
      : "Reset your CUL Registry password";

    const text = [
      `Hi @${payload.username},`,
      "",
      `We received a request to ${actionVerb} the password for your CUL Registry account. Open the link below to choose a new password:`,
      "",
      payload.resetUrl,
      "",
      `This link expires in ${expiryLabel}. If you did not request this, you can safely ignore this email — your password will not change.`,
    ].join("\n");

    const html = `
      <p>Hi <strong>@${escapeHtml(payload.username)}</strong>,</p>
      <p>We received a request to ${escapeHtml(actionVerb)} the password for your CUL Registry account. Click the link below to choose a new password:</p>
      <p><a href="${escapeHtml(payload.resetUrl)}">${escapeHtml(linkLabel)}</a></p>
      <p>Or copy and paste this URL into your browser:</p>
      <p><code>${escapeHtml(payload.resetUrl)}</code></p>
      <p>This link expires in ${escapeHtml(expiryLabel)}. If you did not request this, you can safely ignore this email — your password will not change.</p>
    `.trim();

    await this.transporter.sendMail({
      from: this.from,
      to: payload.to,
      subject,
      text,
      html,
    });
  }
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
