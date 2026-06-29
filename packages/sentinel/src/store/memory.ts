import type { SentinelStore } from "../types";

interface Entry {
  value: string;
  /** Absolute expiry in epoch ms, or `null` for no expiry. */
  expiresAt: number | null;
}

export interface MemoryStoreOptions {
  /**
   * Hard cap on the number of live entries. When exceeded, expired entries are
   * pruned first, then the oldest are evicted. Mirrors Better Auth's in-process
   * rate-limiter cap so spoofed-IP key floods can't OOM the process.
   * Default: 100_000.
   */
  maxSize?: number;
  /** Clock injection for deterministic tests. Default: `Date.now`. */
  now?: () => number;
}

/**
 * A single-instance in-memory TTL store implementing {@link SentinelStore}.
 *
 * - Lazy expiry: entries are checked against the clock on access.
 * - Bounded: capped at `maxSize` entries; on overflow it prunes expired entries
 *   first, then evicts oldest-inserted entries.
 * - Atomic for free under single-threaded JS: `increment` and `getAndDelete`
 *   are read-decide-write with no `await` between steps, so they cannot
 *   interleave within one isolate.
 *
 * Correct for single-instance deployments. For multi-instance, use a
 * Redis/Valkey or secondary-storage driver.
 */
export function memoryStore(options: MemoryStoreOptions = {}): SentinelStore {
  const maxSize = options.maxSize ?? 100_000;
  const clock = options.now ?? Date.now;
  // Insertion order is preserved by Map, giving us oldest-first eviction.
  const map = new Map<string, Entry>();

  function isExpired(entry: Entry, at: number): boolean {
    return entry.expiresAt !== null && entry.expiresAt <= at;
  }

  function readLive(key: string, at: number): Entry | undefined {
    const entry = map.get(key);
    if (!entry) return undefined;
    if (isExpired(entry, at)) {
      map.delete(key);
      return undefined;
    }
    return entry;
  }

  function ensureCapacity(at: number): void {
    if (map.size < maxSize) return;
    // Prune expired first.
    for (const [key, entry] of map) {
      if (isExpired(entry, at)) map.delete(key);
    }
    // Then evict oldest-inserted until under the cap.
    while (map.size >= maxSize) {
      const oldest = map.keys().next().value;
      if (oldest === undefined) break;
      map.delete(oldest);
    }
  }

  function write(key: string, value: string, ttlSeconds?: number): void {
    const at = clock();
    ensureCapacity(at);
    // Re-insert at the end to refresh insertion order on update.
    map.delete(key);
    map.set(key, {
      value,
      expiresAt:
        ttlSeconds === undefined ? null : at + Math.max(0, ttlSeconds) * 1000,
    });
  }

  return {
    // Single-threaded JS: `getAndDelete` reads and deletes with no `await`
    // between steps, so single-use consume cannot interleave within an isolate.
    atomicConsume: true,

    async get(key) {
      const entry = readLive(key, clock());
      return entry ? entry.value : null;
    },

    async set(key, value, ttlSeconds) {
      write(key, value, ttlSeconds);
    },

    async delete(key) {
      map.delete(key);
    },

    async increment(key, ttlSeconds) {
      const at = clock();
      const entry = readLive(key, at);
      if (!entry) {
        // First touch: create at 1 with the TTL (fixed-window semantics).
        write(key, "1", ttlSeconds);
        return 1;
      }
      const next = (Number.parseInt(entry.value, 10) || 0) + 1;
      // Fixed window: keep the original expiry, only bump the value.
      entry.value = String(next);
      return next;
    },

    async getAndDelete(key) {
      const entry = readLive(key, clock());
      if (!entry) return null;
      map.delete(key);
      return entry.value;
    },
  };
}
