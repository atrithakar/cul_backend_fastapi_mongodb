import argon2 from "argon2";

export interface PasswordService {
  hash(password: string): Promise<string>;
  verify(hash: string, password: string): Promise<boolean>;
  verifyDummy(password: string): Promise<void>;
}

export class Argon2PasswordService implements PasswordService {
  private dummyHashPromise: Promise<string> | null = null;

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
   * Executes a dummy Argon2id verification when a login email is unknown so
   * response timing stays consistent and does not leak account existence.
   */
  async verifyDummy(password: string): Promise<void> {
    if (!this.dummyHashPromise) {
      this.dummyHashPromise = this.hash("cul-dummy-password-for-timing-equalization");
    }
    const dummyHash = await this.dummyHashPromise;
    await this.verify(dummyHash, password);
  }
}
