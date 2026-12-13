import nodemailer, { type Transporter } from "nodemailer";
import type { SmtpConfig } from "../config/env.js";

export interface VerificationEmailPayload {
  to: string;
  username: string;
  verificationUrl: string;
  expiresHours: number;
}

export interface EmailSender {
  sendVerificationEmail(payload: VerificationEmailPayload): Promise<void>;
}

/**
 * Development fallback when SMTP_HOST is not configured: prints the verification
 * link to stdout so local signup/verification can be tested without an SMTP server.
 */
export class ConsoleEmailSender implements EmailSender {
  async sendVerificationEmail(payload: VerificationEmailPayload): Promise<void> {
    console.log(
      `[email-dev] Verify email for @${payload.username} (${payload.to}): ${payload.verificationUrl} (expires in ${payload.expiresHours}h)`,
    );
  }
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
    const subject = "Verify your CUL Registry email address";
    const text = [
      `Hi @${payload.username},`,
      "",
      "Thanks for signing up for CUL Registry. Please verify your email address by opening the link below:",
      "",
      payload.verificationUrl,
      "",
      `This link expires in ${payload.expiresHours} hours. If you did not create this account, you can ignore this email.`,
    ].join("\n");

    const html = `
      <p>Hi <strong>@${escapeHtml(payload.username)}</strong>,</p>
      <p>Thanks for signing up for CUL Registry. Please verify your email address by clicking the link below:</p>
      <p><a href="${escapeHtml(payload.verificationUrl)}">Verify your email address</a></p>
      <p>Or copy and paste this URL into your browser:</p>
      <p><code>${escapeHtml(payload.verificationUrl)}</code></p>
      <p>This link expires in ${payload.expiresHours} hours. If you did not create this account, you can ignore this email.</p>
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
