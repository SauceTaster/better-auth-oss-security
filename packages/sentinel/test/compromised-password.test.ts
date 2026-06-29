import { createHash } from "node:crypto";
import type { GenericEndpointContext } from "better-auth";
import { afterEach, describe, expect, it, vi } from "vitest";
import { compromisedPasswordDetector } from "../src/detectors/compromised-password";
import { key } from "../src/store/keys";
import { memoryStore } from "../src/store/memory";
import type { DetectorContext, SentinelStore } from "../src/types";

/** The full uppercase SHA-1 prefix/suffix HIBP's range API splits a password into. */
function hibpSplit(password: string): { prefix: string; suffix: string } {
  const digest = createHash("sha1")
    .update(password)
    .digest("hex")
    .toUpperCase();
  return { prefix: digest.slice(0, 5), suffix: digest.slice(5) };
}

/**
 * Stub `globalThis.fetch` so HIBP's range endpoint reports `password` as
 * breached (the suffix line carries a positive count); all other URLs throw so
 * an unexpected call is loud. Returns the spy for call-count assertions.
 */
function mockHibpBreached(password: string, count = 42) {
  const { suffix } = hibpSplit(password);
  // Include a padding line (count 0) to prove the scanner ignores zero-counts.
  const body = `0000000000000000000000000000000000A:0\n${suffix}:${count}\n`;
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url.startsWith("https://api.pwnedpasswords.com/range/")) {
      return new Response(body, { status: 200 });
    }
    throw new Error(`unexpected fetch: ${url}`);
  });
}

/** Stub HIBP so the prefix resolves but `password`'s suffix is absent (clean). */
function mockHibpClean() {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url.startsWith("https://api.pwnedpasswords.com/range/")) {
      // A real-looking suffix that won't match any actual password digest.
      return new Response("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:7\n", {
        status: 200,
      });
    }
    throw new Error(`unexpected fetch: ${url}`);
  });
}

/** Stub HIBP to fail (5xx) so the failure policy can be exercised. */
function mockHibpDown(status = 503) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url.startsWith("https://api.pwnedpasswords.com/range/")) {
      return new Response("error", { status });
    }
    throw new Error(`unexpected fetch: ${url}`);
  });
}

const SECRET = "test-secret-test-secret-test-secret";

/** Build a minimal {@link DetectorContext} carrying a password body + store. */
function ctx(opts: {
  password?: string | null;
  store: SentinelStore;
  path?: string;
}): DetectorContext {
  const request = {
    context: { secret: SECRET },
    ...(opts.password !== null
      ? { body: { password: opts.password ?? "hunter2" } }
      : {}),
  } as unknown as GenericEndpointContext;
  return {
    request,
    ipAddress: "203.0.113.7",
    userAgent: "vitest",
    visitorId: null,
    path: opts.path ?? "/sign-up/email",
    store: opts.store,
    now: () => new Date("2026-01-01T00:00:00Z"),
  };
}

describe("compromisedPasswordDetector", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("matches the default new-password paths and not sign-in", () => {
    const d = compromisedPasswordDetector();
    expect(d.matches("/sign-up/email")).toBe(true);
    expect(d.matches("/change-password")).toBe(true);
    expect(d.matches("/reset-password")).toBe(true);
    expect(d.matches("/admin/set-user-password")).toBe(true);
    expect(d.matches("/sign-in/email")).toBe(false);
  });

  it("abstains when there is no password on the request body", async () => {
    const store = memoryStore();
    const fetchSpy = mockHibpBreached("anything");
    const d = compromisedPasswordDetector();
    expect(await d.detect(ctx({ store, password: null }))).toBeNull();
    // Never reached the network — short-circuited on the missing field.
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("blocks a breached password and reports the breach count", async () => {
    const store = memoryStore();
    mockHibpBreached("Password123", 9001);
    const d = compromisedPasswordDetector();
    const result = await d.detect(ctx({ store, password: "Password123" }));
    expect(result?.action).toBe("block");
    expect(result?.event).toBe("security_compromised_password");
    expect(result?.code).toBe("BLOCKED_BY_RULE");
    expect(result?.metadata?.detector).toBe("compromised-password");
    expect(result?.metadata?.breachCount).toBe(9001);
    expect(result?.reason).toContain("9001");
  });

  it("allows a password whose suffix is absent from the prefix range", async () => {
    const store = memoryStore();
    mockHibpClean();
    const d = compromisedPasswordDetector();
    expect(
      await d.detect(ctx({ store, password: "Str0ng!P@ssw0rd-2026" })),
    ).toBeNull();
  });

  it("ignores zero-count padding lines (Add-Padding response)", async () => {
    // The breach helper injects a count-0 padding line; assert it never trips on
    // a *different* password whose suffix only appears as padding-shaped noise.
    const store = memoryStore();
    const password = "uncommon-passphrase-xyz";
    const { suffix } = hibpSplit(password);
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(`${suffix}:0\n`, { status: 200 }),
    );
    const d = compromisedPasswordDetector();
    expect(await d.detect(ctx({ store, password }))).toBeNull();
  });

  it("supports the challenge action with the challenge code", async () => {
    const store = memoryStore();
    mockHibpBreached("Password123");
    const d = compromisedPasswordDetector({ action: "challenge" });
    const result = await d.detect(ctx({ store, password: "Password123" }));
    expect(result?.action).toBe("challenge");
    expect(result?.code).toBe("CHALLENGE_REQUIRED");
  });

  it("sends only the 5-char SHA-1 prefix to HIBP (k-anonymity)", async () => {
    const store = memoryStore();
    const password = "Password123";
    const { prefix } = hibpSplit(password);
    const fetchSpy = mockHibpBreached(password);
    const d = compromisedPasswordDetector();
    await d.detect(ctx({ store, password }));
    const called = fetchSpy.mock.calls[0]?.[0];
    const url = called instanceof Request ? called.url : String(called);
    expect(url).toBe(`https://api.pwnedpasswords.com/range/${prefix}`);
    // The full digest / cleartext must never appear in the request URL.
    expect(url).not.toContain(password);
  });

  it("caches the range response per prefix (one upstream call for repeats)", async () => {
    const store = memoryStore();
    const fetchSpy = mockHibpBreached("Password123");
    const d = compromisedPasswordDetector();
    const c = ctx({ store, password: "Password123" });
    await d.detect(c);
    await d.detect(c);
    await d.detect(c);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    // The prefix is cached, not the password — only the prefix key is present.
    const { prefix } = hibpSplit("Password123");
    expect(
      await store.get(key("compromised-password", "hibp", prefix)),
    ).not.toBe(null);
  });

  it("does not cache when cacheTtlSeconds is 0", async () => {
    const store = memoryStore();
    const fetchSpy = mockHibpBreached("Password123");
    const d = compromisedPasswordDetector({ cacheTtlSeconds: 0 });
    const c = ctx({ store, password: "Password123" });
    await d.detect(c);
    await d.detect(c);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("fails OPEN on a lookup error for a default path (re-throws to abstain)", async () => {
    const store = memoryStore();
    mockHibpDown();
    const d = compromisedPasswordDetector();
    // Sign-up is fail-open: the detector re-throws so the runner abstains.
    await expect(
      d.detect(ctx({ store, password: "x", path: "/sign-up/email" })),
    ).rejects.toThrow(/HIBP/);
  });

  it("fails CLOSED on a lookup error for a fail-closed path (blocks)", async () => {
    const store = memoryStore();
    mockHibpDown();
    const d = compromisedPasswordDetector();
    const result = await d.detect(
      ctx({ store, password: "x", path: "/admin/set-user-password" }),
    );
    expect(result?.action).toBe("block");
    expect(result?.event).toBe("security_compromised_password");
    expect(result?.metadata?.lookupFailed).toBe(true);
    expect(result?.metadata?.breachCount).toBeUndefined();
  });

  it("honours a custom failClosedPaths list", async () => {
    const store = memoryStore();
    mockHibpDown();
    const d = compromisedPasswordDetector({ failClosedPaths: [] });
    // With no fail-closed paths, even set-password re-throws (fail-open).
    await expect(
      d.detect(ctx({ store, password: "x", path: "/admin/set-user-password" })),
    ).rejects.toThrow(/HIBP/);
  });

  it("coalesces concurrent cold-cache lookups for one prefix into a single upstream call", async () => {
    const store = memoryStore();
    const password = "Password123";
    const { suffix } = hibpSplit(password);
    const body = `${suffix}:42\n`;
    // A deliberately slow fetch so every concurrent caller is in-flight before
    // the first one resolves and populates the cache. Without single-flight,
    // each of the N callers would issue its own request.
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input) => {
        const url = input instanceof Request ? input.url : String(input);
        if (!url.startsWith("https://api.pwnedpasswords.com/range/")) {
          throw new Error(`unexpected fetch: ${url}`);
        }
        await new Promise((r) => setTimeout(r, 20));
        return new Response(body, { status: 200 });
      });
    const d = compromisedPasswordDetector();
    const results = await Promise.all(
      Array.from({ length: 8 }, () => d.detect(ctx({ store, password }))),
    );
    // Every concurrent caller saw the breach...
    for (const result of results) {
      expect(result?.action).toBe("block");
      expect(result?.metadata?.breachCount).toBe(42);
    }
    // ...but only one upstream HIBP call was made.
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    // A subsequent (post-settlement) lookup hits the now-populated cache.
    await d.detect(ctx({ store, password }));
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });

  it("does not pin a rejected in-flight promise (a later lookup retries)", async () => {
    const store = memoryStore();
    let call = 0;
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input) => {
        const url = input instanceof Request ? input.url : String(input);
        if (!url.startsWith("https://api.pwnedpasswords.com/range/")) {
          throw new Error(`unexpected fetch: ${url}`);
        }
        call += 1;
        // First call fails, the second succeeds (clean).
        if (call === 1) return new Response("error", { status: 503 });
        return new Response("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:7\n", {
          status: 200,
        });
      });
    const d = compromisedPasswordDetector();
    // First lookup fails-open (default path re-throws to abstain).
    await expect(
      d.detect(ctx({ store, password: "hunter2", path: "/sign-up/email" })),
    ).rejects.toThrow(/HIBP/);
    // The rejected in-flight entry was cleared, so the next attempt re-fetches
    // (and now succeeds) rather than re-awaiting the dead promise.
    expect(
      await d.detect(
        ctx({ store, password: "hunter2", path: "/sign-up/email" }),
      ),
    ).toBeNull();
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("uses a custom getPassword extractor", async () => {
    const store = memoryStore();
    mockHibpBreached("from-extractor");
    const d = compromisedPasswordDetector({
      getPassword: () => "from-extractor",
    });
    const result = await d.detect(ctx({ store, password: null }));
    expect(result?.action).toBe("block");
  });
});
