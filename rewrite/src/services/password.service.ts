import argon2 from "argon2";
import { AppError } from "../models/auth.types.js";

export const DEFAULT_ARGON2_MAX_CONCURRENT = 4;
export const DEFAULT_ARGON2_MAX_QUEUE = 50;

export interface PasswordService {
  hash(password: string): Promise<string>;
  verify(hash: string, password: string): Promise<boolean>;
  warmup(): Promise<void>;
  verifyDummy(password: string): Promise<void>;
}

export interface Argon2Hasher {
  hash(password: string): Promise<string>;
  verify(hash: string, password: string): Promise<boolean>;
}

export interface Argon2PasswordServiceOptions {
  maxConcurrent?: number;
  maxQueue?: number;
  hasher?: Argon2Hasher;
}

const defaultHasher: Argon2Hasher = {
  hash: (password: string) =>
    argon2.hash(password, {
      type: argon2.argon2id,
      memoryCost: 19456, // 19 MiB (OWASP recommended baseline)
      timeCost: 2,
      parallelism: 1,
    }),
  verify: (hash: string, password: string) => argon2.verify(hash, password),
};

export class Argon2PasswordService implements PasswordService {
  private dummyHashPromise: Promise<string> | null = null;
  private active = 0;
  private readonly queue: (() => void)[] = [];
  private readonly maxConcurrent: number;
  private readonly maxQueue: number;
  private readonly hasher: Argon2Hasher;

  constructor(options: Argon2PasswordServiceOptions = {}) {
    this.maxConcurrent = Math.max(1, options.maxConcurrent ?? DEFAULT_ARGON2_MAX_CONCURRENT);
    this.maxQueue = Math.max(0, options.maxQueue ?? DEFAULT_ARGON2_MAX_QUEUE);
    this.hasher = options.hasher ?? defaultHasher;
  }

  private async withSemaphore<T>(fn: () => Promise<T>): Promise<T> {
    if (this.active < this.maxConcurrent) {
      this.active += 1;
    } else if (this.queue.length >= this.maxQueue) {
      throw new AppError(503, "BUSY", "Authentication service is busy. Please try again shortly.");
    } else {
      await new Promise<void>((resolve) => {
        this.queue.push(resolve);
      });
    }

    try {
      return await fn();
    } finally {
      const next = this.queue.shift();
      if (next) {
        next();
      } else {
        this.active -= 1;
      }
    }
  }

  private getDummyHash(): Promise<string> {
    if (!this.dummyHashPromise) {
      this.dummyHashPromise = this.withSemaphore(() =>
        this.hasher.hash("cul-dummy-password-for-timing-equalization"),
      );
    }
    return this.dummyHashPromise;
  }

  async hash(password: string): Promise<string> {
    return this.withSemaphore(() => this.hasher.hash(password));
  }

  async verify(hash: string, password: string): Promise<boolean> {
    try {
      return await this.withSemaphore(() => this.hasher.verify(hash, password));
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      return false;
    }
  }

  /**
   * Precomputes the dummy Argon2id hash so the first unknown-email login does not
   * incur extra hash-generation latency compared to subsequent attempts.
   */
  async warmup(): Promise<void> {
    await this.getDummyHash();
  }

  /**
   * Executes a dummy Argon2id verification when a login email is unknown so
   * response timing stays consistent and does not leak account existence.
   */
  async verifyDummy(password: string): Promise<void> {
    const dummyHash = await this.getDummyHash();
    await this.verify(dummyHash, password);
  }
}
