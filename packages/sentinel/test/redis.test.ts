import { beforeEach, describe, expect, it } from "vitest";
import type { RedisClientLike } from "../src/store/redis";
import { redisStore } from "../src/store/redis";

/**
 * A minimal in-memory fake of the Redis commands the driver uses, with an
 * injectable clock so PX/PEXPIRE expiry is deterministic. Models ioredis's
 * positional `SET key value PX ms` form and `PEXPIRE … NX` semantics.
 */
function fakeRedis(
  clock: { now: number },
  opts: { getdel?: boolean } = {},
): RedisClientLike & { calls: string[]; _dump: () => Map<string, string> } {
  const values = new Map<string, string>();
  const expiries = new Map<string, number>();
  const calls: string[] = [];

  function isLive(key: string): boolean {
    const exp = expiries.get(key);
    if (exp !== undefined && exp <= clock.now) {
      values.delete(key);
      expiries.delete(key);
      return false;
    }
    return values.has(key);
  }

  const client: RedisClientLike & {
    calls: string[];
    _dump: () => Map<string, string>;
  } = {
    calls,
    _dump: () => values,
    async incr(key) {
      calls.push(`incr ${key}`);
      isLive(key);
      const next = (Number.parseInt(values.get(key) ?? "0", 10) || 0) + 1;
      values.set(key, String(next));
      return next;
    },
    async pexpire(key, ms, mode) {
      calls.push(`pexpire ${key} ${ms} ${mode ?? ""}`.trim());
      if (mode === "NX" && expiries.has(key)) return 0; // NX: don't overwrite
      if (!values.has(key)) return 0;
      expiries.set(key, clock.now + ms);
      return 1;
    },
    async get(key) {
      calls.push(`get ${key}`);
      return isLive(key) ? (values.get(key) ?? null) : null;
    },
    async set(...args) {
      const [key, value, flag, ms] = args as [string, string, string?, number?];
      calls.push(`set ${key} ${flag ?? ""} ${ms ?? ""}`.trim());
      values.set(key, value);
      if (flag === "PX" && typeof ms === "number") {
        expiries.set(key, clock.now + ms);
      } else {
        expiries.delete(key);
      }
      return "OK";
    },
    async del(key) {
      calls.push(`del ${key}`);
      const had = values.delete(key);
      expiries.delete(key);
      return had ? 1 : 0;
    },
  };

  if (opts.getdel) {
    client.getdel = async (key) => {
      calls.push(`getdel ${key}`);
      const live = isLive(key);
      const v = live ? (values.get(key) ?? null) : null;
      values.delete(key);
      expiries.delete(key);
      return v;
    };
  }

  return client;
}

describe("redisStore", () => {
  let clock: { now: number };

  beforeEach(() => {
    clock = { now: 0 };
  });

  it("get/set/delete round-trip; get returns null when absent", async () => {
    const store = redisStore(fakeRedis(clock));
    expect(await store.get("missing")).toBeNull();
    await store.set("k", "v");
    expect(await store.get("k")).toBe("v");
    await store.delete("k");
    expect(await store.get("k")).toBeNull();
  });

  it("set with TTL uses SET … PX and expires (seconds → ms)", async () => {
    const redis = fakeRedis(clock);
    const store = redisStore(redis);
    await store.set("k", "v", 10);
    expect(redis.calls).toContain("set k PX 10000");
    clock.now = 9_000;
    expect(await store.get("k")).toBe("v");
    clock.now = 11_000;
    expect(await store.get("k")).toBeNull();
  });

  it("increment uses INCR + PEXPIRE NX, anchoring a non-sliding window", async () => {
    const redis = fakeRedis(clock);
    const store = redisStore(redis);
    expect(await store.increment!("c", 10)).toBe(1);
    clock.now = 5_000;
    expect(await store.increment!("c", 10)).toBe(2);
    // PEXPIRE NX must be a no-op after the first touch (window not slid).
    const nxCalls = redis.calls.filter((c) => c.startsWith("pexpire c"));
    expect(nxCalls).toEqual(["pexpire c 10000 NX", "pexpire c 10000 NX"]);
    clock.now = 11_000; // past the 10s window anchored at t=0
    expect(await store.get("c")).toBeNull();
    expect(await store.increment!("c", 10)).toBe(1);
  });

  it("getAndDelete uses native GETDEL when available", async () => {
    const redis = fakeRedis(clock, { getdel: true });
    const store = redisStore(redis);
    await store.set("nonce", "payload");
    expect(await store.getAndDelete!("nonce")).toBe("payload");
    expect(redis.calls).toContain("getdel nonce");
    expect(await store.getAndDelete!("nonce")).toBeNull();
  });

  it("getAndDelete falls back to GET+DEL when GETDEL is absent", async () => {
    const redis = fakeRedis(clock); // no getdel
    const store = redisStore(redis);
    await store.set("nonce", "payload");
    expect(await store.getAndDelete!("nonce")).toBe("payload");
    expect(redis.calls).toContain("get nonce");
    expect(redis.calls).toContain("del nonce");
    expect(await store.getAndDelete!("nonce")).toBeNull();
  });

  it("uses the node-redis options form when clientStyle is node-redis", async () => {
    const setArgs: unknown[][] = [];
    const client: RedisClientLike = {
      incr: async () => 1,
      pexpire: async () => 1,
      get: async () => null,
      set: async (...args) => {
        setArgs.push(args);
        return "OK";
      },
      del: async () => 1,
    };
    const store = redisStore(client, { clientStyle: "node-redis" });
    await store.set("k", "v", 5);
    expect(setArgs[0]).toEqual(["k", "v", { PX: 5000 }]);
  });
});
