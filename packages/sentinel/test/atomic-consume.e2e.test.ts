import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import { sentinel } from "../src/plugin";
import { memoryStore } from "../src/store/memory";
import type { SecondaryStorageLike } from "../src/store/secondary-storage";
import { secondaryStorageStore } from "../src/store/secondary-storage";
import type { SentinelOptions, SentinelStore } from "../src/types";

/** Memory adapter throws on reads of unseeded models, so seed the standard tables. */
function freshDb(): Record<string, unknown[]> {
  return {
    user: [],
    session: [],
    account: [],
    verification: [],
  };
}

/** A TTL-only secondaryStorage with NO native getAndDelete → emulated (racy). */
function emulatedSecondaryStorage(): SecondaryStorageLike {
  const map = new Map<string, string>();
  return {
    get: (key) => map.get(key) ?? null,
    set: (key, value) => {
      map.set(key, value);
    },
    delete: (key) => {
      map.delete(key);
    },
  };
}

/**
 * Build an auth instance whose Better Auth logger forwards every emitted line
 * into `lines`, so a test can assert the one-time racy-consume warning fires
 * (or not) on the sentinel plugin's `init()`.
 */
async function initWithLogger(
  store: SentinelStore,
  extra: Partial<SentinelOptions> = {},
) {
  const lines: Array<{ level: string; message: string }> = [];
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: "test-secret-test-secret-test-secret",
    database: memoryAdapter(freshDb()),
    emailAndPassword: { enabled: true },
    logger: {
      level: "debug",
      log: (level, message) => {
        lines.push({ level, message });
      },
    },
    plugins: [sentinel({ store, detectors: [], ...extra })],
  });
  // `init()` runs lazily when the auth context is first resolved.
  await auth.$context;
  return lines;
}

const racyWarnings = (lines: Array<{ level: string; message: string }>) =>
  lines.filter((l) => l.message.includes("emulates getAndDelete"));

describe("racy-challenge-consume startup warning (end-to-end)", () => {
  it("warns once when the store cannot do an atomic single-use consume", async () => {
    const store = secondaryStorageStore(emulatedSecondaryStorage());
    const lines = await initWithLogger(store);
    const warnings = racyWarnings(lines);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]?.level).toBe("warn");
    expect(warnings[0]?.message).toContain("GETDEL");
  });

  it("does not warn for an atomic store (in-memory default)", async () => {
    const lines = await initWithLogger(memoryStore());
    expect(racyWarnings(lines)).toHaveLength(0);
  });

  it("is silenced by warnOnRacyChallengeConsume: false", async () => {
    const store = secondaryStorageStore(emulatedSecondaryStorage());
    const lines = await initWithLogger(store, {
      warnOnRacyChallengeConsume: false,
    });
    expect(racyWarnings(lines)).toHaveLength(0);
  });
});
