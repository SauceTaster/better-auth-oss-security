import { describe, expect, it } from "vitest";
import { isAtomicConsume } from "../src/store/keys";
import { memoryStore } from "../src/store/memory";
import type { RedisClientLike } from "../src/store/redis";
import { redisStore } from "../src/store/redis";
import type { SecondaryStorageLike } from "../src/store/secondary-storage";
import { secondaryStorageStore } from "../src/store/secondary-storage";
import type { SentinelStore } from "../src/types";

/** Minimal Redis fake with toggleable native GETDEL. */
function fakeRedis(opts: { getdel?: boolean } = {}): RedisClientLike {
  const values = new Map<string, string>();
  const client: RedisClientLike = {
    async incr(key) {
      const next = (Number.parseInt(values.get(key) ?? "0", 10) || 0) + 1;
      values.set(key, String(next));
      return next;
    },
    async pexpire() {
      return 1;
    },
    async get(key) {
      return values.get(key) ?? null;
    },
    async set(...args) {
      const [key, value] = args as [string, string];
      values.set(key, value);
      return "OK";
    },
    async del(key) {
      return values.delete(key) ? 1 : 0;
    },
  };
  if (opts.getdel) {
    client.getdel = async (key) => {
      const v = values.get(key) ?? null;
      values.delete(key);
      return v;
    };
  }
  return client;
}

/** TTL-only secondaryStorage fake; native primitives are opt-in. */
function fakeSecondaryStorage(
  opts: { getAndDelete?: boolean } = {},
): SecondaryStorageLike {
  const map = new Map<string, string>();
  const storage: SecondaryStorageLike = {
    get: (key) => map.get(key) ?? null,
    set: (key, value) => {
      map.set(key, value);
    },
    delete: (key) => {
      map.delete(key);
    },
  };
  if (opts.getAndDelete) {
    storage.getAndDelete = (key) => {
      const v = map.get(key) ?? null;
      map.delete(key);
      return v;
    };
  }
  return storage;
}

describe("isAtomicConsume", () => {
  it("treats an absent flag as atomic (backward-compat for custom stores)", () => {
    const bare = { atomicConsume: undefined } as Pick<
      SentinelStore,
      "atomicConsume"
    >;
    expect(isAtomicConsume(bare)).toBe(true);
  });

  it("reports atomic only when the flag is not explicitly false", () => {
    expect(isAtomicConsume({ atomicConsume: true })).toBe(true);
    expect(isAtomicConsume({ atomicConsume: false })).toBe(false);
  });
});

describe("store atomicConsume capability", () => {
  it("memoryStore is atomic (single-threaded read-and-delete)", () => {
    expect(memoryStore().atomicConsume).toBe(true);
    expect(isAtomicConsume(memoryStore())).toBe(true);
  });

  it("redisStore is atomic only with a native GETDEL client", () => {
    const withGetdel = redisStore(fakeRedis({ getdel: true }));
    const withoutGetdel = redisStore(fakeRedis({ getdel: false }));
    expect(withGetdel.atomicConsume).toBe(true);
    expect(withoutGetdel.atomicConsume).toBe(false);
    expect(isAtomicConsume(withGetdel)).toBe(true);
    expect(isAtomicConsume(withoutGetdel)).toBe(false);
  });

  it("secondaryStorageStore is atomic only with a native getAndDelete backend", () => {
    const native = secondaryStorageStore(
      fakeSecondaryStorage({ getAndDelete: true }),
    );
    const emulated = secondaryStorageStore(
      fakeSecondaryStorage({ getAndDelete: false }),
    );
    expect(native.atomicConsume).toBe(true);
    expect(emulated.atomicConsume).toBe(false);
    expect(isAtomicConsume(native)).toBe(true);
    expect(isAtomicConsume(emulated)).toBe(false);
  });

  it("the emulated secondaryStorage getAndDelete still works (just non-atomically)", async () => {
    const store = secondaryStorageStore(
      fakeSecondaryStorage({ getAndDelete: false }),
    );
    const getAndDelete = store.getAndDelete;
    if (!getAndDelete) throw new Error("expected an emulated getAndDelete");
    await store.set("k", "v");
    expect(await getAndDelete("k")).toBe("v");
    // single-use: the second consume sees nothing
    expect(await getAndDelete("k")).toBeNull();
  });
});
