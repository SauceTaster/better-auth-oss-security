import type { GenericEndpointContext } from "better-auth";
import { describe, expect, it } from "vitest";
import type { DetectorContext, SentinelStore, VelocityRule } from "../src";
import {
  velocityDetector,
  velocityRateLimitRules,
} from "../src/detectors/velocity";
import { memoryStore } from "../src/store/memory";
import { readRiskFlag } from "../src/store/risk";

const SECRET = "test-secret-test-secret-test-secret";

/**
 * Build a minimal {@link DetectorContext} carrying the server secret, an
 * injectable store + clock, and an optional ip / visitor id — exactly what the
 * velocity detector reads. No betterAuth instance required.
 */
function ctx(opts: {
  ip?: string | null;
  visitorId?: string | null;
  store: SentinelStore;
  now: () => Date;
  path?: string;
}): DetectorContext {
  return {
    request: {
      context: { secret: SECRET },
    } as unknown as GenericEndpointContext,
    ipAddress: opts.ip === undefined ? "203.0.113.7" : opts.ip,
    userAgent: "vitest",
    visitorId: opts.visitorId ?? null,
    path: opts.path ?? "/sign-in/email",
    store: opts.store,
    now: opts.now,
  };
}

/** A rule matching exactly one path. */
function rule(path: string, max: number, window = 60): VelocityRule {
  return { pathMatcher: (p) => p === path, window, max };
}

describe("velocityDetector", () => {
  it("matches only paths covered by a rule", () => {
    const d = velocityDetector({ rules: [rule("/sign-in/email", 5)] });
    expect(d.matches("/sign-in/email")).toBe(true);
    expect(d.matches("/sign-up/email")).toBe(false);
  });

  it("allows up to max requests then blocks the one that exceeds it", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = velocityDetector({ rules: [rule("/sign-in/email", 3, 60)] });

    // The first three requests are within the limit and pass.
    for (let i = 0; i < 3; i++) {
      expect(await d.detect(ctx({ store, now }))).toBeNull();
    }
    // The fourth request exceeds max(3) and is blocked.
    const blocked = await d.detect(ctx({ store, now }));
    expect(blocked?.action).toBe("block");
    expect(blocked?.event).toBe("security_velocity_exceeded");
    expect(blocked?.code).toBe("RATE_LIMIT_EXCEEDED");
    expect(blocked?.metadata?.count).toBe(4);
    expect(blocked?.metadata?.max).toBe(3);
  });

  it("reports an accurate X-Retry-After (seconds to window reset)", async () => {
    let nowMs = Date.parse("2026-01-01T00:00:00Z");
    const now = () => new Date(nowMs);
    const store = memoryStore({ now: () => nowMs });
    const d = velocityDetector({ rules: [rule("/sign-in/email", 1, 60)] });

    expect(await d.detect(ctx({ store, now }))).toBeNull(); // count 1 == max
    // 10s into the window, the next request trips: 50s remain.
    nowMs += 10_000;
    const blocked = await d.detect(ctx({ store, now }));
    expect(blocked?.metadata?.retryAfter).toBe(50);
  });

  it("rolls the window over: counts reset after the window elapses", async () => {
    let nowMs = Date.parse("2026-01-01T00:00:00Z");
    const now = () => new Date(nowMs);
    const store = memoryStore({ now: () => nowMs });
    const d = velocityDetector({ rules: [rule("/sign-in/email", 2, 60)] });

    expect(await d.detect(ctx({ store, now }))).toBeNull();
    expect(await d.detect(ctx({ store, now }))).toBeNull();
    expect((await d.detect(ctx({ store, now })))?.action).toBe("block");

    // Advance past the window; the fixed-window counter has expired.
    nowMs += 61_000;
    expect(await d.detect(ctx({ store, now }))).toBeNull();
    expect(await d.detect(ctx({ store, now }))).toBeNull();
    expect((await d.detect(ctx({ store, now })))?.action).toBe("block");
  });

  it("keys per visitor: two IPs have independent buckets", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = velocityDetector({ rules: [rule("/sign-in/email", 1, 60)] });

    expect(await d.detect(ctx({ store, now, ip: "1.1.1.1" }))).toBeNull();
    // A different IP is unaffected by the first IP's count.
    expect(await d.detect(ctx({ store, now, ip: "2.2.2.2" }))).toBeNull();
    // The first IP's next request trips its own bucket.
    expect((await d.detect(ctx({ store, now, ip: "1.1.1.1" })))?.action).toBe(
      "block",
    );
  });

  it("salts the bucket with the visitor id ONLY when useVisitorId is explicitly enabled", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = velocityDetector({
      rules: [rule("/sign-in/email", 1, 60)],
      useVisitorId: true,
    });

    // Same IP, two distinct visitor ids → independent buckets.
    expect(
      await d.detect(ctx({ store, now, ip: "9.9.9.9", visitorId: "alice" })),
    ).toBeNull();
    expect(
      await d.detect(ctx({ store, now, ip: "9.9.9.9", visitorId: "bob" })),
    ).toBeNull();
    // Alice's second request trips her own bucket.
    expect(
      (await d.detect(ctx({ store, now, ip: "9.9.9.9", visitorId: "alice" })))
        ?.action,
    ).toBe("block");
  });

  it("by DEFAULT ignores the client x-visitor-id so the limit cannot be bypassed by rotating it", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    // useVisitorId defaults to false — the rate-limit key is the server IP only.
    const d = velocityDetector({ rules: [rule("/sign-in/email", 1, 60)] });

    // First request from the IP is allowed regardless of visitor id.
    expect(
      await d.detect(ctx({ store, now, ip: "9.9.9.9", visitorId: "id-1" })),
    ).toBeNull();
    // Rotating x-visitor-id must NOT mint a fresh bucket: same IP still trips.
    expect(
      (await d.detect(ctx({ store, now, ip: "9.9.9.9", visitorId: "id-2" })))
        ?.action,
    ).toBe("block");
    expect(
      (await d.detect(ctx({ store, now, ip: "9.9.9.9", visitorId: "id-3" })))
        ?.action,
    ).toBe("block");
  });

  it("can challenge instead of block when configured", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = velocityDetector({
      rules: [rule("/sign-in/email", 1, 60)],
      action: "challenge",
    });

    expect(await d.detect(ctx({ store, now }))).toBeNull();
    const result = await d.detect(ctx({ store, now }));
    expect(result?.action).toBe("challenge");
    expect(result?.code).toBe("CHALLENGE_REQUIRED");
  });

  it("uses the first matching rule and keeps independent counters per rule", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = velocityDetector({
      rules: [
        {
          pathMatcher: (p) => p === "/sign-in/email",
          window: 60,
          max: 1,
          id: "login",
        },
        {
          pathMatcher: (p) => p.startsWith("/sign-in"),
          window: 60,
          max: 5,
          id: "broad",
        },
      ],
    });

    // /sign-in/email hits the stricter "login" rule (max 1) first.
    expect(
      await d.detect(ctx({ store, now, path: "/sign-in/email" })),
    ).toBeNull();
    expect(
      (await d.detect(ctx({ store, now, path: "/sign-in/email" })))?.metadata
        ?.rule,
    ).toBe("login");
  });

  it("score scales with how far past the limit the visitor is", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = velocityDetector({ rules: [rule("/sign-in/email", 2, 60)] });

    await d.detect(ctx({ store, now })); // 1
    await d.detect(ctx({ store, now })); // 2 (== max)
    const justOver = await d.detect(ctx({ store, now })); // 3
    const wayOver1 = await d.detect(ctx({ store, now })); // 4
    const wayOver2 = await d.detect(ctx({ store, now })); // 5
    expect(justOver?.score).toBeGreaterThanOrEqual(50);
    expect(wayOver2?.score).toBeGreaterThan(justOver!.score!);
    void wayOver1;
  });

  it("raises a cross-detector ip risk flag when a rule trips", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const ip = "198.51.100.42";
    const d = velocityDetector({ rules: [rule("/sign-in/email", 2, 60)] });

    // Within the limit: no flag yet.
    await d.detect(ctx({ store, now, ip }));
    await d.detect(ctx({ store, now, ip }));
    expect(await readRiskFlag(store, "ip", ip, SECRET)).toBeNull();

    // The request that exceeds max(2) trips the rule and raises the flag.
    const blocked = await d.detect(ctx({ store, now, ip }));
    expect(blocked?.action).toBe("block");
    const flag = await readRiskFlag(store, "ip", ip, SECRET);
    expect(flag).not.toBeNull();
    expect(flag?.detector).toBe("velocity");
    expect(flag?.reason).toContain("rate limit exceeded");
  });

  it("does not raise a risk flag when raiseRiskFlag:false", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const ip = "198.51.100.43";
    const d = velocityDetector({
      rules: [rule("/sign-in/email", 1, 60)],
      raiseRiskFlag: false,
    });

    await d.detect(ctx({ store, now, ip }));
    const blocked = await d.detect(ctx({ store, now, ip }));
    expect(blocked?.action).toBe("block");
    expect(await readRiskFlag(store, "ip", ip, SECRET)).toBeNull();
  });

  it("does not raise a risk flag for a tripped rule when no IP is present", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = velocityDetector({ rules: [rule("/sign-in/email", 1, 60)] });

    await d.detect(ctx({ store, now, ip: null }));
    const blocked = await d.detect(ctx({ store, now, ip: null }));
    expect(blocked?.action).toBe("block");
    // No real IP → nothing to corroborate, so no flag even though it tripped.
    expect(await readRiskFlag(store, "ip", "unknown", SECRET)).toBeNull();
  });
});

describe("velocityRateLimitRules", () => {
  it("projects rules onto Better Auth's rateLimit field shape", () => {
    const rules: VelocityRule[] = [
      {
        pathMatcher: (p) => p === "/sign-in/email",
        window: 60,
        max: 5,
        id: "x",
      },
    ];
    const projected = velocityRateLimitRules(rules);
    expect(projected).toHaveLength(1);
    expect(projected[0]?.window).toBe(60);
    expect(projected[0]?.max).toBe(5);
    expect(projected[0]?.pathMatcher("/sign-in/email")).toBe(true);
    // The projection drops the sentinel-only `id` field.
    expect("id" in projected[0]!).toBe(false);
  });
});
