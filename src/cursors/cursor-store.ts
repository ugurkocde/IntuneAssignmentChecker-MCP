import { randomBytes } from "node:crypto";

interface CursorEntry<T> {
  readonly authorizationPartition: string;
  readonly kind: string;
  readonly expiresAt: number;
  readonly value: T;
}

export class CursorError extends Error {
  readonly code = "invalid_cursor";

  constructor(message: string) {
    super(message);
    this.name = "CursorError";
  }
}

export class CursorStore {
  private readonly entries = new Map<string, CursorEntry<unknown>>();

  constructor(
    private readonly ttlMs = 10 * 60 * 1_000,
    private readonly maximumEntries = 1_000,
  ) {}

  create<T>(kind: string, authorizationPartition: string, value: T): string {
    this.prune();
    if (this.entries.size >= this.maximumEntries) {
      const oldest = this.entries.keys().next().value;
      if (oldest !== undefined) this.entries.delete(oldest);
    }
    const token = randomBytes(24).toString("base64url");
    this.entries.set(token, {
      authorizationPartition,
      kind,
      expiresAt: Date.now() + this.ttlMs,
      value,
    });
    return token;
  }

  consume<T>(
    kind: string,
    authorizationPartition: string,
    token: string,
    validate?: (value: T) => void,
  ): T {
    this.prune();
    const entry = this.entries.get(token);
    if (
      entry === undefined ||
      entry.kind !== kind ||
      entry.authorizationPartition !== authorizationPartition
    ) {
      throw new CursorError(
        "The continuation cursor is invalid, expired, already used, or belongs to another authorization context.",
      );
    }
    const value = entry.value as T;
    validate?.(value);
    this.entries.delete(token);
    return value;
  }

  private prune(): void {
    const now = Date.now();
    for (const [token, entry] of this.entries) {
      if (entry.expiresAt <= now) this.entries.delete(token);
    }
  }
}
