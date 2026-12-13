import crypto from "node:crypto";
import {
  ConflictError,
  NotFoundError,
  type ApiTokenRecord,
  type ApiTokenStatus,
  type ApiTokenSummary,
  type AuthUser,
} from "../models/auth.types.js";
import type { ApiTokenRepository } from "../repositories/interfaces.js";

export const MAX_ACTIVE_TOKENS_PER_USER = 25;
const RAW_TOKEN_REGEX = /^cul_[0-9a-f]{64}$/i;
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const LAST_USED_THROTTLE_MS = 60_000;

export function hashApiToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken).digest("hex");
}

function getTokenStatus(record: ApiTokenRecord, now: Date): ApiTokenStatus {
  if (record.revokedAt !== null) {
    return "revoked";
  }
  if (record.expiresAt !== null && record.expiresAt <= now) {
    return "expired";
  }
  return "active";
}

function toSummary(record: ApiTokenRecord, now: Date): ApiTokenSummary {
  return {
    id: record.id,
    name: record.name,
    createdAt: record.createdAt,
    lastUsedAt: record.lastUsedAt,
    expiresAt: record.expiresAt,
    revokedAt: record.revokedAt,
    status: getTokenStatus(record, now),
  };
}

export interface CreateTokenResult {
  token: ApiTokenSummary;
  rawToken: string;
}

export interface AuthenticatedTokenResult {
  user: AuthUser;
  tokenId: string;
  tokenHash: string;
}

export class TokenService {
  constructor(
    private readonly tokens: ApiTokenRepository,
    private readonly maxActiveTokens = MAX_ACTIVE_TOKENS_PER_USER,
  ) {}

  async create(
    userId: string,
    name: string,
    expiresInDays?: number | null,
    now = new Date(),
  ): Promise<CreateTokenResult> {
    const activeCount = await this.tokens.countActiveByUserId(userId, now);
    if (activeCount >= this.maxActiveTokens) {
      throw new ConflictError(
        `You can have at most ${this.maxActiveTokens} active API tokens. Revoke an unused token first.`,
      );
    }

    const rawToken = `cul_${crypto.randomBytes(32).toString("hex")}`;
    const tokenHash = hashApiToken(rawToken);
    const expiresAt =
      expiresInDays && expiresInDays > 0
        ? new Date(now.getTime() + expiresInDays * 24 * 60 * 60 * 1000)
        : null;

    const record = await this.tokens.create({
      userId,
      name: name.trim(),
      tokenHash,
      expiresAt,
    });

    return {
      token: toSummary(record, now),
      rawToken,
    };
  }

  async listForUser(userId: string, now = new Date()): Promise<ApiTokenSummary[]> {
    const records = await this.tokens.listByUserId(userId);
    return records.map((record) => toSummary(record, now));
  }

  async revokeOwnToken(tokenId: string, userId: string, now = new Date()): Promise<void> {
    if (!UUID_REGEX.test(tokenId)) {
      throw new NotFoundError("API token not found");
    }
    const revoked = await this.tokens.revokeForUser(tokenId, userId, now);
    if (!revoked) {
      throw new NotFoundError("API token not found");
    }
  }

  async revokeByHash(tokenHash: string, now = new Date()): Promise<void> {
    await this.tokens.revokeByHash(tokenHash, now);
  }

  async authenticate(
    rawToken: string,
    now = new Date(),
  ): Promise<AuthenticatedTokenResult | null> {
    if (!RAW_TOKEN_REGEX.test(rawToken)) {
      return null;
    }

    const tokenHash = hashApiToken(rawToken);
    const match = await this.tokens.findActiveWithUserByHash(tokenHash, now);
    if (!match) {
      return null;
    }

    if (
      match.token.lastUsedAt === null ||
      now.getTime() - match.token.lastUsedAt.getTime() >= LAST_USED_THROTTLE_MS
    ) {
      await this.tokens.touchLastUsed(match.token.id, now, LAST_USED_THROTTLE_MS);
    }

    return {
      user: match.user,
      tokenId: match.token.id,
      tokenHash,
    };
  }
}
