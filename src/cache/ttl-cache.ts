export class TtlCache<V> {
  private readonly entries = new Map<
    string,
    { readonly expiresAt: number; readonly value: V }
  >();

  constructor(
    private readonly ttlMs: number,
    private readonly maximumEntries = 500,
  ) {}

  get(key: string): V | undefined {
    const entry = this.entries.get(key);
    if (entry === undefined) return undefined;
    if (entry.expiresAt <= Date.now()) {
      this.entries.delete(key);
      return undefined;
    }
    return entry.value;
  }

  set(key: string, value: V): void {
    this.prune();
    if (!this.entries.has(key) && this.entries.size >= this.maximumEntries) {
      this.evictEarliestExpiry();
    }
    this.entries.set(key, { expiresAt: Date.now() + this.ttlMs, value });
  }

  private evictEarliestExpiry(): void {
    let earliestKey: string | undefined;
    let earliestExpiry = Number.POSITIVE_INFINITY;
    for (const [key, entry] of this.entries) {
      if (entry.expiresAt < earliestExpiry) {
        earliestExpiry = entry.expiresAt;
        earliestKey = key;
      }
    }
    if (earliestKey !== undefined) this.entries.delete(earliestKey);
  }

  private prune(): void {
    const now = Date.now();
    for (const [key, entry] of this.entries) {
      if (entry.expiresAt <= now) this.entries.delete(key);
    }
  }
}
