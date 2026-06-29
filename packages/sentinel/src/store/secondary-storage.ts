import type { SentinelStore } from "../types";

/**
 * The shape of Better Auth's `options.secondaryStorage`. Declared structurally
 * rather than imported from `better-auth` so the driver has no nominal coupling
 * to a particular version's exported type name — any object matching this
 * contract (Redis/Valkey adapter, Upstash, KV, DynamoDB, an in-test fake) works.
 *
 * Mirrors the upstream contract exactly: **all TTLs are in SECONDS**, `get`
 * returns the stored string (or `null`), and `increment` — when the backend
 * can do it atomically — is an optional fast path.
 */
export interface SecondaryStorageLike {
  get: (key: string) => Promise<string | null> | string | null;
  // `set`/`delete` are fire-and-forget: the resolved value is ignored, so the
  // return is typed `unknown` (await-able). This keeps every implementation
  // assignable — better-auth's `Promise<void>`, a sync no-return, or a
  // Redis/Valkey client's `Promise<"OK">` — without a confusing `void` in a union.
  set: (key: string, value: string, ttl?: number) => unknown;
  delete: (key: string) => unknown;
  /** Optional native atomic counter (Redis/Valkey `INCR`). TTL in seconds. */
  increment?: (key: string, ttl: number) => Promise<number> | number;
  /** Optional native atomic read-and-delete (Redis/Valkey `GETDEL`). */
  getAndDelete?: (key: string) => Promise<string | null> | string | null;
}

/**
 * The minimal slice of a Better Auth context this driver reads from. Accepts
 * either a full `GenericEndpointContext` (`ctx.context.options`) or a bare
 * `{ options }` / `{ secondaryStorage }` object, so callers can adapt the
 * plugin context or pass a storage directly.
 */
export type SecondaryStorageSource =
  | { secondaryStorage?: SecondaryStorageLike | null }
  | { options?: { secondaryStorage?: SecondaryStorageLike | null } | null }
  | {
      context?: {
        options?: { secondaryStorage?: SecondaryStorageLike | null } | null;
      } | null;
    };

function resolveStorage(
  source: SecondaryStorageSource | SecondaryStorageLike,
): SecondaryStorageLike | null {
  const s = source as Record<string, unknown>;
  // A storage passed directly.
  if (typeof s.get === "function" && typeof s.set === "function") {
    return source as SecondaryStorageLike;
  }
  const direct = (source as { secondaryStorage?: SecondaryStorageLike | null })
    .secondaryStorage;
  if (direct) return direct;
  const viaOptions = (
    source as { options?: { secondaryStorage?: SecondaryStorageLike | null } }
  ).options?.secondaryStorage;
  if (viaOptions) return viaOptions;
  const viaContext = (
    source as {
      context?: {
        options?: { secondaryStorage?: SecondaryStorageLike | null };
      };
    }
  ).context?.options?.secondaryStorage;
  return viaContext ?? null;
}

/**
 * Encode an emulated counter as `count|deadlineMs` so the fixed-window deadline
 * survives across increments on a TTL-only KV (see {@link secondaryStorageStore}).
 */
function encodeCounter(count: number, deadlineMs: number): string {
  return `${count}|${deadlineMs}`;
}

function parseCounter(
  raw: string,
): { count: number; deadlineMs: number } | null {
  const i = raw.indexOf("|");
  if (i < 0) return null;
  const count = Number.parseInt(raw.slice(0, i), 10);
  const deadlineMs = Number.parseInt(raw.slice(i + 1), 10);
  if (!Number.isFinite(count) || !Number.isFinite(deadlineMs)) return null;
  return { count, deadlineMs };
}

/**
 * Adapt Better Auth's `secondaryStorage` (Redis / Valkey / Upstash / KV /
 * DynamoDB — whatever already backs sessions) into a {@link SentinelStore}.
 *
 * This is the zero-config multi-instance path: if you already configured
 * `secondaryStorage` for Better Auth, sentinel's counters and challenge
 * anti-replay get the same durable, shared backend for free.
 *
 * ### Atomicity
 * - If the backing storage exposes native `increment` / `getAndDelete`
 *   (e.g. a Redis/Valkey adapter), they are used directly — fully atomic.
 * - Otherwise both are **emulated** with a read→modify→write (`increment`) or
 *   read→delete (`getAndDelete`). On a shared backend two concurrent isolates
 *   can interleave between the read and the write, so the emulation has a
 *   **documented lost-update / double-consume race**: a counter may undercount
 *   under contention, and a `getAndDelete` may, in a tight race, hand the same
 *   value to two callers. For the security counters this is fail-open-leaning
 *   (a threshold trips a hair late) and is acceptable; for proof-of-work
 *   anti-replay, prefer a backend with native `getAndDelete` (Redis `GETDEL`)
 *   when strict single-use is required.
 *
 * @throws if no `secondaryStorage` can be resolved from `source`.
 */
export interface SecondaryStorageStoreOptions {
  /**
   * Clock injection for the emulated fixed-window deadline. Defaults to
   * `Date.now`. Tests pass a controllable clock; production should leave it.
   */
  now?: () => number;
}

export function secondaryStorageStore(
  source: SecondaryStorageSource | SecondaryStorageLike,
  options: SecondaryStorageStoreOptions = {},
): SentinelStore {
  const clock = options.now ?? Date.now;
  const storage = resolveStorage(source);
  if (!storage) {
    throw new Error(
      "[sentinel] secondaryStorageStore: no `secondaryStorage` configured on " +
        "the Better Auth options. Configure one, or use memoryStore()/redisStore().",
    );
  }

  return {
    // Atomic only when the backing storage exposes a native `getAndDelete`
    // (e.g. a Redis/Valkey adapter with GETDEL). The emulated read→delete fallback
    // below is racy under concurrency, so single-use PoW consume is not
    // strictly guaranteed — surfaced so the plugin can warn operators.
    atomicConsume: typeof storage.getAndDelete === "function",

    async get(key) {
      return (await storage.get(key)) ?? null;
    },

    async set(key, value, ttlSeconds) {
      await storage.set(key, value, ttlSeconds);
    },

    async delete(key) {
      await storage.delete(key);
    },

    async increment(key, ttlSeconds) {
      if (storage.increment) {
        return await storage.increment(key, ttlSeconds);
      }
      // Emulated fixed-window counter on a TTL-only KV. The backend's `set`
      // would reset the TTL on every touch (a *sliding* window), so instead we
      // encode the absolute window deadline inside the value (`count|deadlineMs`)
      // and only advance the deadline on first touch. This keeps a true fixed
      // window without needing a TTL-read the contract does not expose. The
      // KV TTL is still set (to the full window each time) purely as a GC
      // backstop; logical expiry is governed by the embedded deadline.
      const now = clock();
      const current = await storage.get(key);
      const parsed = current === null ? null : parseCounter(current);
      if (parsed === null || parsed.deadlineMs <= now) {
        const deadlineMs = now + ttlSeconds * 1000;
        await storage.set(key, encodeCounter(1, deadlineMs), ttlSeconds);
        return 1;
      }
      const next = parsed.count + 1;
      // Keep the original deadline; refresh the KV TTL as a backstop only.
      const remainingSeconds = Math.max(
        1,
        Math.ceil((parsed.deadlineMs - now) / 1000),
      );
      await storage.set(
        key,
        encodeCounter(next, parsed.deadlineMs),
        remainingSeconds,
      );
      return next;
    },

    async getAndDelete(key) {
      if (storage.getAndDelete) {
        return (await storage.getAndDelete(key)) ?? null;
      }
      // Emulated single-use consume: read→delete. See race note above.
      const value = await storage.get(key);
      if (value === null) return null;
      await storage.delete(key);
      return value;
    },
  };
}
