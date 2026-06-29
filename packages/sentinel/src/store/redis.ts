import type { SentinelStore } from "../types";

/**
 * The minimal Redis/Valkey command surface this driver needs, declared
 * structurally so it is satisfied by both `ioredis` and `node-redis` (v4)
 * clients — talking to either Redis or [Valkey](https://valkey.io), the
 * BSD-licensed FOSS fork, since they share the wire protocol — and by a
 * lightweight fake in tests, without a hard dependency on either library.
 *
 * Methods are intentionally typed loosely (`...args`) where the two clients
 * disagree on signatures (e.g. option flags), and the driver passes the
 * lowest-common-denominator argument forms below.
 */
export interface RedisClientLike {
  /** `INCR key` → the new integer value. */
  incr: (key: string) => Promise<number>;
  /**
   * `PEXPIRE key ms NX` — set an expiry only if the key has none. Used to anchor
   * a fixed window on the *first* increment without sliding it on later ones.
   * `node-redis` takes a string flag `"NX"`; `ioredis` takes it as a trailing
   * arg too. Optional: when absent the driver falls back to `pexpire`.
   */
  pexpire: (key: string, ms: number, mode?: string) => Promise<number>;
  /** `GET key`. */
  get: (key: string) => Promise<string | null>;
  /**
   * `SET key value PX ms` (or plain `SET key value`). The driver passes
   * positional `PX`/ttl args understood by both ioredis and node-redis v4.
   */
  set: (...args: unknown[]) => Promise<unknown>;
  /** `DEL key`. */
  del: (key: string) => Promise<number>;
  /**
   * `GETDEL key` — atomic read-and-delete (Redis ≥ 6.2). Optional: when absent
   * the driver emulates with GET then DEL (non-atomic; see {@link redisStore}).
   */
  getdel?: (key: string) => Promise<string | null>;
}

export interface RedisStoreOptions {
  /**
   * Whether `set` should use the node-redis v4 options-object form
   * (`set(key, value, { PX: ms })`) instead of the ioredis positional form
   * (`set(key, value, "PX", ms)`). Auto-detected by default from the presence of
   * a `getdel` returning via the v4 client shape; override if detection is wrong.
   */
  clientStyle?: "ioredis" | "node-redis";
}

/**
 * A Redis/Valkey-backed {@link SentinelStore} for multi-instance deployments.
 * Works against either [Redis](https://redis.io) or
 * [Valkey](https://valkey.io) (the FOSS fork) through any ioredis/node-redis
 * client — the driver only speaks the shared wire commands.
 *
 * Uses native atomic primitives end-to-end:
 * - `increment` → `INCR` + `PEXPIRE … NX` (fixed window anchored on first touch).
 * - `getAndDelete` → `GETDEL` (single-use proof-of-work anti-replay).
 * - `set` with TTL → `SET … PX` (millisecond precision).
 *
 * If the client lacks `getdel` (older Redis / client), `getAndDelete` falls back
 * to a non-atomic GET+DEL — acceptable for counters, but for strict single-use
 * PoW anti-replay use a client/server new enough for `GETDEL` (Redis ≥ 6.2; any
 * Valkey release).
 */
export function redisStore(
  client: RedisClientLike,
  options: RedisStoreOptions = {},
): SentinelStore {
  const style =
    options.clientStyle ??
    // node-redis v4 exposes camelCase `getDel`/`pExpire`; ioredis uses lowercase.
    // We only require the lowercase surface in the type, but detect v4 to choose
    // the SET option form.
    ("getDel" in client || "pExpire" in client ? "node-redis" : "ioredis");

  async function setWithTtl(
    key: string,
    value: string,
    ttlSeconds?: number,
  ): Promise<void> {
    if (ttlSeconds === undefined) {
      await client.set(key, value);
      return;
    }
    const ms = Math.max(1, Math.round(ttlSeconds * 1000));
    if (style === "node-redis") {
      await client.set(key, value, { PX: ms });
    } else {
      await client.set(key, value, "PX", ms);
    }
  }

  return {
    // Atomic only when the client exposes native `GETDEL` (Redis ≥ 6.2). When
    // absent the `getAndDelete` below emulates with GET+DEL, which is racy for
    // strict single-use — surfaced so the plugin can warn.
    atomicConsume: typeof client.getdel === "function",

    async get(key) {
      return (await client.get(key)) ?? null;
    },

    async set(key, value, ttlSeconds) {
      await setWithTtl(key, value, ttlSeconds);
    },

    async delete(key) {
      await client.del(key);
    },

    async increment(key, ttlSeconds) {
      const next = await client.incr(key);
      // Anchor the window only on the first increment. PEXPIRE … NX is a no-op
      // on subsequent touches, so the fixed window does not slide.
      const ms = Math.max(1, Math.round(ttlSeconds * 1000));
      try {
        await client.pexpire(key, ms, "NX");
      } catch {
        // Older Redis (< 7.0) rejects the NX flag (Valkey supports it on every
        // release). Fall back to an unconditional
        // expiry on first touch only (next === 1) to preserve fixed-window-ish
        // semantics without sliding on every increment.
        if (next === 1) await client.pexpire(key, ms);
      }
      return next;
    },

    async getAndDelete(key) {
      if (client.getdel) {
        return (await client.getdel(key)) ?? null;
      }
      const value = await client.get(key);
      if (value === null) return null;
      await client.del(key);
      return value;
    },
  };
}
