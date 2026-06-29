import type { GenericEndpointContext } from "better-auth";
import { describe, expect, it } from "vitest";
import { botDetector } from "../src/detectors/bot";
import { memoryStore } from "../src/store/memory";
import type { DetectorContext, SentinelStore } from "../src/types";

const SECRET = "test-secret-test-secret-test-secret";

/** A realistic, complete browser header set: real UA + Accept + Sec-Fetch-*. */
const BROWSER_HEADERS: Record<string, string> = {
  "user-agent":
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
  accept: "text/html,application/json,*/*",
  "sec-fetch-mode": "cors",
  "sec-fetch-site": "same-origin",
};

/**
 * Build a minimal {@link DetectorContext} from a header bag. The bot detector
 * reads the user-agent off `ctx.userAgent` (mirroring how the plugin threads it)
 * and the remaining headers off `ctx.request.headers`, so we populate both.
 */
function ctx(opts: {
  headers?: Record<string, string>;
  ip?: string | null;
  visitorId?: string | null;
  store?: SentinelStore;
  now?: () => Date;
  path?: string;
}): DetectorContext {
  const headers = new Headers(opts.headers ?? {});
  return {
    request: {
      context: { secret: SECRET },
      headers,
    } as unknown as GenericEndpointContext,
    ipAddress: opts.ip === undefined ? "203.0.113.7" : opts.ip,
    userAgent: headers.get("user-agent"),
    visitorId: opts.visitorId ?? null,
    path: opts.path ?? "/sign-in/email",
    store: opts.store ?? memoryStore(),
    now: opts.now ?? (() => new Date("2026-01-01T00:00:00Z")),
  };
}

describe("botDetector", () => {
  it("matches the default auth paths and nothing else", () => {
    const d = botDetector();
    expect(d.matches("/sign-in/email")).toBe(true);
    expect(d.matches("/sign-up/email")).toBe(true);
    expect(d.matches("/sign-in/username")).toBe(true);
    expect(d.matches("/forget-password")).toBe(true);
    expect(d.matches("/get-session")).toBe(false);
  });

  it("passes a benign browser (real UA + Accept + Sec-Fetch) untouched", async () => {
    const d = botDetector();
    expect(await d.detect(ctx({ headers: BROWSER_HEADERS }))).toBeNull();
  });

  it("blocks a known-bot user-agent", async () => {
    const d = botDetector();
    const result = await d.detect(
      ctx({
        headers: {
          ...BROWSER_HEADERS,
          "user-agent": "curl/8.4.0",
        },
      }),
    );
    expect(result?.action).toBe("block");
    expect(result?.event).toBe("security_bot_blocked");
    expect(result?.code).toBe("BOT_DETECTED");
    expect(result?.score).toBeGreaterThanOrEqual(80);
    expect(result?.metadata?.signals).toContain("bot-ua");
  });

  it("classifies common scripting clients as bots", async () => {
    const d = botDetector();
    for (const ua of [
      "python-requests/2.31.0",
      "Go-http-client/2.0",
      "node-fetch/1.0",
      "Googlebot/2.1 (+http://www.google.com/bot.html)",
      "HeadlessChrome/124.0",
    ]) {
      const result = await d.detect(ctx({ headers: { "user-agent": ua } }));
      expect(result?.action, ua).toBe("block");
    }
  });

  it("challenges a missing user-agent (no positive bot token, but suspicious)", async () => {
    const d = botDetector();
    // Real Accept + Sec-Fetch so only the missing UA contributes (60 → challenge).
    const result = await d.detect(
      ctx({
        headers: {
          accept: "text/html",
          "sec-fetch-mode": "cors",
          "sec-fetch-site": "same-origin",
        },
      }),
    );
    expect(result?.action).toBe("challenge");
    expect(result?.code).toBe("CHALLENGE_REQUIRED");
    expect(result?.metadata?.signals).toContain("missing-ua");
  });

  it("scores header anomalies but does not trip on real-UA + all-missing alone at the default threshold", async () => {
    const d = botDetector();
    // Real UA, but no Accept / Sec-Fetch headers: 3 * 15 = 45 < challenge(50).
    expect(
      await d.detect(
        ctx({
          headers: {
            "user-agent": BROWSER_HEADERS["user-agent"] as string,
          },
        }),
      ),
    ).toBeNull();
  });

  it("a missing UA combined with missing headers tips into block", async () => {
    const d = botDetector();
    // No UA (60) + 3 missing headers (45) = 105 → clamped 100 → block.
    const result = await d.detect(ctx({ headers: {} }));
    expect(result?.action).toBe("block");
    expect(result?.score).toBe(100);
  });

  it("honours a custom isBotUserAgent classifier", async () => {
    const d = botDetector({
      isBotUserAgent: (ua) => ua === "my-internal-scanner",
    });
    // The regex would NOT flag this UA, but the custom classifier does.
    const result = await d.detect(
      ctx({
        headers: { ...BROWSER_HEADERS, "user-agent": "my-internal-scanner" },
      }),
    );
    expect(result?.action).toBe("block");
    // And a normal browser still passes under the custom classifier.
    expect(await d.detect(ctx({ headers: BROWSER_HEADERS }))).toBeNull();
  });

  it("never hard-blocks when action:'challenge' (score in the block band downgrades)", async () => {
    const d = botDetector({ action: "challenge" });
    const result = await d.detect(
      ctx({ headers: { "user-agent": "curl/8.4.0" } }),
    );
    expect(result?.action).toBe("challenge");
    expect(result?.code).toBe("CHALLENGE_REQUIRED");
  });

  it("fires the behavioral burst signal once the per-visitor count is exceeded", async () => {
    const nowMs = Date.parse("2026-01-01T00:00:00Z");
    const now = () => new Date(nowMs);
    const store = memoryStore({ now: () => nowMs });
    // Burst adds 40; combine with a real-UA + all-missing-header request (45) so
    // the burst is what tips the total (85) into the block band. Below the burst
    // cap the request scores 45 and passes.
    const d = botDetector({ burst: { window: 60, max: 3 } });
    const headers = {
      "user-agent": BROWSER_HEADERS["user-agent"] as string,
    };

    // First 3 requests: count 1..3 ≤ max(3), only the 45 header anomaly → allow.
    for (let i = 0; i < 3; i++) {
      expect(await d.detect(ctx({ headers, store, now }))).toBeNull();
    }
    // 4th request: count 4 > max(3), burst fires → 45 + 40 = 85 ≥ block(80).
    const result = await d.detect(ctx({ headers, store, now }));
    expect(result?.action).toBe("block");
    expect(result?.score).toBe(85);
    expect(
      (result?.metadata?.signals as string[]).some((s) =>
        s.startsWith("burst:"),
      ),
    ).toBe(true);
  });

  it("keeps independent burst counters per visitor (hashed IP)", async () => {
    const nowMs = Date.parse("2026-01-01T00:00:00Z");
    const now = () => new Date(nowMs);
    const store = memoryStore({ now: () => nowMs });
    const d = botDetector({ burst: { window: 60, max: 1 } });
    const headers = {
      "user-agent": BROWSER_HEADERS["user-agent"] as string,
    };

    // IP A trips its own burst on the 2nd request...
    expect(
      await d.detect(ctx({ headers, store, now, ip: "198.51.100.1" })),
    ).toBeNull();
    expect(
      (await d.detect(ctx({ headers, store, now, ip: "198.51.100.1" })))
        ?.action,
    ).toBe("block");
    // ...while a different IP starts fresh and is still under its own cap.
    expect(
      await d.detect(ctx({ headers, store, now, ip: "198.51.100.2" })),
    ).toBeNull();
  });

  it("by DEFAULT ignores x-visitor-id so the burst counter cannot be bypassed by rotating it", async () => {
    const nowMs = Date.parse("2026-01-01T00:00:00Z");
    const now = () => new Date(nowMs);
    const store = memoryStore({ now: () => nowMs });
    // UA-only headers: missing Accept + Sec-Fetch-* = 45 static, so the burst (40)
    // is what tips the total into the block band on the 2nd request.
    const headers = { "user-agent": BROWSER_HEADERS["user-agent"] as string };
    const d = botDetector({ burst: { window: 60, max: 1 } });

    expect(
      await d.detect(
        ctx({ headers, store, now, ip: "9.9.9.9", visitorId: "id-1" }),
      ),
    ).toBeNull();
    // Rotating x-visitor-id must NOT mint a fresh burst window: same IP trips.
    expect(
      (
        await d.detect(
          ctx({ headers, store, now, ip: "9.9.9.9", visitorId: "id-2" }),
        )
      )?.action,
    ).toBe("block");
  });

  it("keys the burst on x-visitor-id ONLY when useVisitorId is explicitly enabled", async () => {
    const nowMs = Date.parse("2026-01-01T00:00:00Z");
    const now = () => new Date(nowMs);
    const store = memoryStore({ now: () => nowMs });
    const headers = { "user-agent": BROWSER_HEADERS["user-agent"] as string };
    const d = botDetector({
      burst: { window: 60, max: 1 },
      useVisitorId: true,
    });

    expect(
      await d.detect(
        ctx({ headers, store, now, ip: "9.9.9.9", visitorId: "id-1" }),
      ),
    ).toBeNull();
    // Distinct visitor id → independent burst window, still under its own cap.
    expect(
      await d.detect(
        ctx({ headers, store, now, ip: "9.9.9.9", visitorId: "id-2" }),
      ),
    ).toBeNull();
    // Re-using id-1 trips that visitor's own burst.
    expect(
      (
        await d.detect(
          ctx({ headers, store, now, ip: "9.9.9.9", visitorId: "id-1" }),
        )
      )?.action,
    ).toBe("block");
  });

  it("respects custom block/challenge thresholds", async () => {
    // Lower the challenge threshold so a real-UA + all-missing-header (45) request
    // now challenges, and the block band to 50.
    const d = botDetector({ challengeScore: 40, blockScore: 50 });
    const result = await d.detect(
      ctx({
        headers: { "user-agent": BROWSER_HEADERS["user-agent"] as string },
      }),
    );
    expect(result?.action).toBe("challenge");
  });
});
