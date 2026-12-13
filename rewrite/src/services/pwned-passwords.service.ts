import crypto from "node:crypto";

export interface BreachedPasswordChecker {
  isBreached(password: string): Promise<boolean>;
}

export class NoopBreachedPasswordChecker implements BreachedPasswordChecker {
  async isBreached(_password: string): Promise<boolean> {
    return false;
  }
}

/**
 * Checks passwords against the Have I Been Pwned k-anonymity range API.
 * Fails open on network errors, timeouts, or non-200 responses so external
 * downtime never locks out signups.
 */
export class HibpBreachedPasswordChecker implements BreachedPasswordChecker {
  constructor(
    private readonly fetchFn: typeof fetch = fetch,
    private readonly timeoutMs = 2_000,
  ) {}

  async isBreached(password: string): Promise<boolean> {
    const sha1 = crypto.createHash("sha1").update(password, "utf8").digest("hex").toUpperCase();
    const prefix = sha1.slice(0, 5);
    const suffix = sha1.slice(5);

    try {
      const response = await this.fetchFn(`https://api.pwnedpasswords.com/range/${prefix}`, {
        headers: { "Add-Padding": "true" },
        signal: AbortSignal.timeout(this.timeoutMs),
      });

      if (!response.ok) {
        console.warn(`[hibp] Unexpected status ${response.status}; failing open.`);
        return false;
      }

      const body = await response.text();
      for (const line of body.split(/\r?\n/)) {
        const [lineSuffix, countRaw] = line.trim().split(":");
        if (lineSuffix?.toUpperCase() === suffix) {
          const count = Number.parseInt(countRaw ?? "0", 10);
          return Number.isFinite(count) && count > 0;
        }
      }
      return false;
    } catch (err) {
      console.warn("[hibp] Breached password check failed; failing open:", err);
      return false;
    }
  }
}
