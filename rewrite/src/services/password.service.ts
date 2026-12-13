import argon2 from "argon2";

export interface PasswordService {
  hash(password: string): Promise<string>;
  verify(hash: string, password: string): Promise<boolean>;
  warmup(): Promise<void>;
  verifyDummy(password: string): Promise<void>;
}

export class Argon2PasswordService implements PasswordService {
  private dummyHashPromise: Promise<string> | null = null;

  private getDummyHash(): Promise<string> {
    if (!this.dummyHashPromise) {
      this.dummyHashPromise = this.hash("cul-dummy-password-for-timing-equalization");
    }
    return this.dummyHashPromise;
  }

  async hash(password: string): Promise<string> {
    return argon2.hash(password, {
      type: argon2.argon2id,
      memoryCost: 19456, // 19 MiB (OWASP recommended baseline)
      timeCost: 2,
      parallelism: 1,
    });
  }

  async verify(hash: string, password: string): Promise<boolean> {
    try {
      return await argon2.verify(hash, password);
    } catch {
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
