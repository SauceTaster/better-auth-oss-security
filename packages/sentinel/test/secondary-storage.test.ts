import { beforeEach, describe, expect, it } from "vitest";
import type { SecondaryStorageLike } from "../src/store/secondary-storage";
import { secondaryStorageStore } from "../src/store/secondary-storage";

/**
 * A TTL-aware fake of Better Auth's `secondaryStorage`, with NO native
 * `increment`/`getAndDelete`, so it exercises sentinel's emulation path. Uses an
 * injectable clock for deterministic expiry. TTLs are in SECONDS (upstream
 * contract).
 */
function fakeSecondaryStorage(clock: { now: number }): SecondaryStorageLike & {
  size: () => number;
} {
  const map = new Map<string, { value: string; expiresAt: number | null }>();
  function live(key: string): string | null {
    const e = map.get(key);
    if (!e) return null;
    if (e.expiresAt !== null && e.expiresAt <= clock.now) {
      map.delete(key);
      return null;
    }
    return e.value;
  }
  return {
    get: (key) => live(key),
    set: (key, value, ttl) => {
      map.set(key, {
        value,
        expiresAt: ttl === undefined ? null : clock.now + ttl * 1000,
      });
    },
    delete: (key) => {
      map.delete(key);
    },
    size: () => {
      // prune expired for an accurate count
      for (const [k] of map) live(k);
      return map.size;
    },
  };
}

describe("secondaryStorageStore", () => {
  let clock: { now: number };

  beforeEach(() => {
    clock = { now: 1_000_000 };
  });

  it("resolves storage from a plugin/endpoint context shape", async () => {
    const storage = fakeSecondaryStorage(clock);
    const store = secondaryStorageStore({
      context: { options: { secondaryStorage: storage } },
    });
    await store.set("k", "v");
    expect(await store.get("k")).toBe("v");
  });

  it("resolves storage passed directly", async () => {
    const storage = fakeSecondaryStorage(clock);
    const store = secondaryStorageStore(storage);
    await store.set("k", "v");
    expect(await store.get("k")).toBe("v");
  });

  it("throws when no secondaryStorage is configured", () => {
    expect(() => secondaryStorageStore({ options: {} })).toThrow(
      /no `secondaryStorage`/,
    );
  });

  it("get/set/delete round-trip; get returns null when absent", async () => {
    const store = secondaryStorageStore(fakeSecondaryStorage(clock));
    expect(await store.get("missing")).toBeNull();
    await store.set("k", "v");
    expect(await store.get("k")).toBe("v");
    await store.delete("k");
    expect(await store.get("k")).toBeNull();
  });

  it("honours TTL expiry (seconds)", async () => {
    const store = secondaryStorageStore(fakeSecondaryStorage(clock));
    await store.set("k", "v", 10);
    clock.now += 9_000;
    expect(await store.get("k")).toBe("v");
    clock.now += 2_000; // total 11s > 10s ttl
    expect(await store.get("k")).toBeNull();
  });

  it("emulates a fixed-window increment that does not slide the TTL", async () => {
    const storage = fakeSecondaryStorage(clock);
    const store = secondaryStorageStore(storage, { now: () => clock.now });
    expect(await store.increment!("c", 10)).toBe(1);
    clock.now += 5_000;
    expect(await store.increment!("c", 10)).toBe(2);
    expect(await store.increment!("c", 10)).toBe(3);
    // Window anchored at first touch (t=0, ttl=10s) → expires at 10s regardless
    // of later increments at t=5s.
    clock.now += 6_000; // total 11s
    // A fresh increment past the embedded deadline restarts the window at 1.
    expect(await store.increment!("c", 10)).toBe(1);
  });

  it("emulates getAndDelete as a single-use consume", async () => {
    const store = secondaryStorageStore(fakeSecondaryStorage(clock));
    await store.set("nonce", "payload", 60);
    expect(await store.getAndDelete!("nonce")).toBe("payload");
    expect(await store.getAndDelete!("nonce")).toBeNull();
    expect(await store.get("nonce")).toBeNull();
  });

  it("prefers the backend's native atomics when present", async () => {
    let incrCalls = 0;
    let getDelCalls = 0;
    const storage: SecondaryStorageLike = {
      get: () => null,
      set: () => {},
      delete: () => {},
      increment: (_key, _ttl) => {
        incrCalls++;
        return 7;
      },
      getAndDelete: (_key) => {
        getDelCalls++;
        return "native";
      },
    };
    const store = secondaryStorageStore(storage);
    expect(await store.increment!("c", 10)).toBe(7);
    expect(await store.getAndDelete!("nonce")).toBe("native");
    expect(incrCalls).toBe(1);
    expect(getDelCalls).toBe(1);
  });
});
