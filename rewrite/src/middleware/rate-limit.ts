import type { NextFunction, Request, RequestHandler, Response } from "express";
import { TooManyRequestsError } from "../models/auth.types.js";

export const DEFAULT_MAX_BUCKETS = 100_000;

export interface RateLimitOptions {
  windowMs: number;
  maxRequests: number;
  keyPrefix: string;
  maxBuckets?: number;
  onRateLimited?: RequestHandler;
}

interface Bucket {
  count: number;
  resetAt: number;
}

/**
 * Normalizes a client IP for rate-limit bucketing:
 * - Strips ::ffff: IPv4-mapped IPv6 prefixes
 * - Collapses real IPv6 addresses to their /64 prefix (first 4 16-bit groups)
 */
export function normalizeRateLimitIp(rawIp: string): string {
  const withoutZone = rawIp.trim().split("%")[0]?.toLowerCase() ?? "";
  if (!withoutZone) {
    return "unknown";
  }

  const mappedIpv4Match = withoutZone.match(
    /^(?:::ffff:|(?:0+:){5}ffff:)(\d{1,3}(?:\.\d{1,3}){3})$/,
  );
  if (mappedIpv4Match?.[1]) {
    return mappedIpv4Match[1];
  }

  if (!withoutZone.includes(":")) {
    return withoutZone;
  }

  const [leftRaw = "", rightRaw = ""] = withoutZone.split("::");
  const hasCompression = withoutZone.includes("::");
  const leftGroups = leftRaw ? leftRaw.split(":").filter(Boolean) : [];
  const rightGroups = rightRaw ? rightRaw.split(":").filter(Boolean) : [];

  const groups = hasCompression
    ? [
        ...leftGroups,
        ...Array<string>(Math.max(0, 8 - (leftGroups.length + rightGroups.length))).fill("0"),
        ...rightGroups,
      ]
    : withoutZone.split(":");

  if (groups.length < 4) {
    return withoutZone;
  }

  const prefix = groups
    .slice(0, 4)
    .map((group) => group.padStart(4, "0"))
    .join(":");
  return `${prefix}::/64`;
}

/**
 * In-memory fixed-window rate limiter keyed by normalized client IP.
 */
export function createRateLimiter(options: RateLimitOptions): RequestHandler {
  const buckets = new Map<string, Bucket>();
  const maxBuckets = Math.max(1, options.maxBuckets ?? DEFAULT_MAX_BUCKETS);

  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [key, bucket] of buckets.entries()) {
      if (bucket.resetAt <= now) {
        buckets.delete(key);
      }
    }
  }, Math.max(options.windowMs, 60_000));
  cleanup.unref();

  return (req: Request, res: Response, next: NextFunction): void => {
    const rawIp = req.ip || req.socket.remoteAddress || "unknown";
    const key = `${options.keyPrefix}:${normalizeRateLimitIp(rawIp)}`;
    const now = Date.now();

    let bucket = buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      if (bucket) {
        buckets.delete(key);
      }

      if (buckets.size >= maxBuckets) {
        for (const [entryKey, entryBucket] of buckets.entries()) {
          if (entryBucket.resetAt <= now) {
            buckets.delete(entryKey);
          }
        }
      }

      if (buckets.size >= maxBuckets) {
        const oldestKey = buckets.keys().next().value;
        if (oldestKey !== undefined) {
          buckets.delete(oldestKey);
        }
      }

      bucket = { count: 1, resetAt: now + options.windowMs };
      buckets.set(key, bucket);
      next();
      return;
    }

    bucket.count += 1;
    if (bucket.count > options.maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
      res.setHeader("Retry-After", String(retryAfterSec));

      if (options.onRateLimited) {
        options.onRateLimited(req, res, next);
        return;
      }

      next(new TooManyRequestsError());
      return;
    }

    next();
  };
}
