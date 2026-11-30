export interface Limit {
  key: string;
  windowMs: number;
  max: number;
}

/** Sliding-window limiter. */
export class RateLimiter {
  private buckets = new Map<string, number[]>();

  constructor(private now: () => number = Date.now) {}

  /**
   * Records one event against every limit, but only if all of them have room.
   * Returns the key of the first exhausted limit, or undefined on success.
   */
  take(limits: Limit[]): string | undefined {
    const now = this.now();
    const recent = limits.map(l => (this.buckets.get(l.key) ?? []).filter(t => now - t < l.windowMs));
    const full = limits.findIndex((l, i) => recent[i].length >= l.max);
    limits.forEach((l, i) => this.buckets.set(l.key, full === -1 ? [...recent[i], now] : recent[i]));
    return full === -1 ? undefined : limits[full].key;
  }
}
