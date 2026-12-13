import express from "express";
import type { Request, Response } from "express";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createRateLimiter, normalizeRateLimitIp } from "../src/middleware/rate-limit.js";

describe("normalizeRateLimitIp", () => {
  it("keeps plain IPv4 unchanged", () => {
    expect(normalizeRateLimitIp("203.0.113.42")).toBe("203.0.113.42");
  });

  it("strips IPv4-mapped IPv6 prefix", () => {
    expect(normalizeRateLimitIp("::ffff:203.0.113.42")).toBe("203.0.113.42");
    expect(normalizeRateLimitIp("::FFFF:10.0.0.1")).toBe("10.0.0.1");
  });

  it("normalizes full and compressed IPv6 to the same /64 prefix", () => {
    const full = normalizeRateLimitIp("2001:0db8:0000:0001:0000:0000:0000:0001");
    const compressed = normalizeRateLimitIp("2001:db8:0:1::42");
    const siblingInSame64 = normalizeRateLimitIp("2001:db8:0:1:abcd:ef01:2345:6789");
    const different64 = normalizeRateLimitIp("2001:db8:0:2::1");

    expect(full).toBe("2001:0db8:0000:0001::/64");
    expect(compressed).toBe(full);
    expect(siblingInSame64).toBe(full);
    expect(different64).toBe("2001:0db8:0000:0002::/64");
    expect(different64).not.toBe(full);
  });
});

describe("createRateLimiter bucket cap", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  function invokeLimiter(
    limiter: ReturnType<typeof createRateLimiter>,
    ip: string,
  ): Promise<number> {
    return new Promise((resolve) => {
      const req = { ip, socket: { remoteAddress: ip } } as unknown as Request;
      const res = {
        setHeader: () => undefined,
      } as unknown as Response;
      limiter(req, res, (err?: unknown) => {
        if (err) {
          resolve(429);
        } else {
          resolve(200);
        }
      });
    });
  }

  it("drops expired buckets first, then evicts oldest-inserted when full", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));

    const limiter = createRateLimiter({
      keyPrefix: "test",
      windowMs: 10_000,
      maxRequests: 1,
      maxBuckets: 2,
    });

    // Fill 2 buckets: ip1 (oldest) and ip2
    expect(await invokeLimiter(limiter, "10.0.0.1")).toBe(200);
    expect(await invokeLimiter(limiter, "10.0.0.2")).toBe(200);

    // ip1 is currently tracked (2nd hit -> 429)
    expect(await invokeLimiter(limiter, "10.0.0.1")).toBe(429);

    // Inserting ip3 while cap=2 and none expired evicts oldest-inserted (ip1)
    expect(await invokeLimiter(limiter, "10.0.0.3")).toBe(200);

    // ip1 was evicted, so it gets a fresh bucket (200), which in turn evicts ip2
    expect(await invokeLimiter(limiter, "10.0.0.1")).toBe(200);

    // Advance past windowMs so ip3 and ip1 expire; inserting ip4 drops expired without error
    vi.advanceTimersByTime(11_000);
    expect(await invokeLimiter(limiter, "10.0.0.4")).toBe(200);
    // Keep reference to express import satisfied if needed
    expect(typeof express).toBe("function");
  });
});
