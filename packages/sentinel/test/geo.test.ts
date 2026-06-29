import type { GenericEndpointContext } from "better-auth";
import { describe, expect, it } from "vitest";
import {
  type GeoLocation,
  type GeoLookup,
  geoBlockDetector,
  haversineKm,
  impossibleTravelDetector,
} from "../src/detectors/geo";
import { memoryStore } from "../src/store/memory";
import type { DetectorContext, SentinelStore } from "../src/types";

const SECRET = "test-secret-test-secret-test-secret";

/** Well-known city coordinates for distance/speed scenarios. */
const LONDON: GeoLocation = {
  latitude: 51.5074,
  longitude: -0.1278,
  country: "GB",
};
const NEW_YORK: GeoLocation = {
  latitude: 40.7128,
  longitude: -74.006,
  country: "US",
};
const PARIS: GeoLocation = {
  latitude: 48.8566,
  longitude: 2.3522,
  country: "FR",
};

/**
 * Build a minimal {@link DetectorContext}. The geo detectors read the user
 * subject off the body/session and the IP off `ctx.ipAddress`.
 */
function ctx(opts: {
  ip?: string | null;
  body?: Record<string, unknown>;
  userId?: string | null;
  store?: SentinelStore;
  now?: () => Date;
  path?: string;
}): DetectorContext {
  return {
    request: {
      context: {
        secret: SECRET,
        ...(opts.userId ? { newSession: { user: { id: opts.userId } } } : {}),
      },
      body: opts.body ?? {},
    } as unknown as GenericEndpointContext,
    ipAddress: opts.ip === undefined ? "203.0.113.7" : opts.ip,
    userAgent: null,
    visitorId: null,
    path: opts.path ?? "/sign-in/email",
    store: opts.store ?? memoryStore(),
    now: opts.now ?? (() => new Date("2026-01-01T00:00:00Z")),
  };
}

/** A {@link GeoLookup} mapping a fixed IP→location map, abstaining on a miss. */
function lookup(map: Record<string, GeoLocation>): GeoLookup {
  return (ip) => map[ip] ?? null;
}

describe("haversineKm", () => {
  it("is zero for identical points", () => {
    expect(haversineKm({ lat: 51.5, lon: 0 }, { lat: 51.5, lon: 0 })).toBe(0);
  });

  it("computes the London↔New York great-circle distance (~5570 km)", () => {
    const km = haversineKm(
      { lat: LONDON.latitude!, lon: LONDON.longitude! },
      { lat: NEW_YORK.latitude!, lon: NEW_YORK.longitude! },
    );
    expect(km).toBeGreaterThan(5500);
    expect(km).toBeLessThan(5650);
  });
});

describe("impossibleTravelDetector", () => {
  it("matches the default sign-in paths and nothing else", () => {
    const d = impossibleTravelDetector({ geo: lookup({}) });
    expect(d.matches("/sign-in/email")).toBe(true);
    expect(d.matches("/sign-in/social")).toBe(true);
    expect(d.matches("/sign-up/email")).toBe(false);
  });

  it("records a first observation without flagging (nothing to compare)", async () => {
    const store = memoryStore();
    const d = impossibleTravelDetector({
      geo: lookup({ "1.1.1.1": LONDON }),
    });
    await d.observe!(ctx({ ip: "1.1.1.1", userId: "u1", store }), {
      status: "success",
    });
    // No flag → a subsequent detect abstains.
    expect(await d.detect(ctx({ userId: "u1", store }))).toBeNull();
  });

  it("does NOT flag a same-region jump", async () => {
    const store = memoryStore();
    let t = Date.UTC(2026, 0, 1, 0, 0, 0);
    const now = () => new Date(t);
    const d = impossibleTravelDetector({
      geo: lookup({ "1.1.1.1": LONDON, "2.2.2.2": PARIS }),
    });
    // London then Paris ~344 km apart, below the 500 km floor → not impossible.
    await d.observe!(ctx({ ip: "1.1.1.1", userId: "u1", store, now }), {
      status: "success",
    });
    t += 60 * 60 * 1000; // 1 hour later
    await d.observe!(ctx({ ip: "2.2.2.2", userId: "u1", store, now }), {
      status: "success",
    });
    expect(await d.detect(ctx({ userId: "u1", store, now }))).toBeNull();
  });

  it("flags a far + fast jump and challenges the next attempt", async () => {
    const store = memoryStore();
    let t = Date.UTC(2026, 0, 1, 0, 0, 0);
    const now = () => new Date(t);
    const d = impossibleTravelDetector({
      geo: lookup({ "1.1.1.1": LONDON, "9.9.9.9": NEW_YORK }),
    });
    await d.observe!(ctx({ ip: "1.1.1.1", userId: "u1", store, now }), {
      status: "success",
    });
    // 1 hour later, signed in from New York (~5570 km ⇒ ~5570 km/h >> 900).
    t += 60 * 60 * 1000;
    await d.observe!(ctx({ ip: "9.9.9.9", userId: "u1", store, now }), {
      status: "success",
    });

    const result = await d.detect(ctx({ userId: "u1", store, now }));
    expect(result).not.toBeNull();
    expect(result?.action).toBe("challenge");
    expect(result?.event).toBe("security_impossible_travel");
    expect(result?.code).toBe("CHALLENGE_REQUIRED");
    expect(result?.metadata?.fromCountry).toBe("GB");
    expect(result?.metadata?.toCountry).toBe("US");
    expect(result?.metadata?.distanceKm as number).toBeGreaterThan(5000);
  });

  it("treats a near-simultaneous distant jump (zero elapsed) as impossible", async () => {
    const store = memoryStore();
    const fixed = new Date("2026-01-01T00:00:00Z");
    const d = impossibleTravelDetector({
      geo: lookup({ "1.1.1.1": LONDON, "9.9.9.9": NEW_YORK }),
    });
    await d.observe!(
      ctx({ ip: "1.1.1.1", userId: "u1", store, now: () => fixed }),
      { status: "success" },
    );
    await d.observe!(
      ctx({ ip: "9.9.9.9", userId: "u1", store, now: () => fixed }),
      { status: "success" },
    );
    const result = await d.detect(ctx({ userId: "u1", store }));
    expect(result?.action).toBe("challenge");
    expect(result?.metadata?.speedKmh).toBeNull(); // infinite ⇒ serialized null
  });

  it("does not observe a failed sign-in (no session to place)", async () => {
    const store = memoryStore();
    const d = impossibleTravelDetector({
      geo: lookup({ "1.1.1.1": LONDON }),
    });
    await d.observe!(ctx({ ip: "1.1.1.1", userId: "u1", store }), {
      status: "failure",
    });
    // Nothing stored → no last-seen, detect abstains.
    expect(await d.detect(ctx({ userId: "u1", store }))).toBeNull();
  });

  it("can hard-block instead of challenge when configured", async () => {
    const store = memoryStore();
    let t = Date.UTC(2026, 0, 1, 0, 0, 0);
    const now = () => new Date(t);
    const d = impossibleTravelDetector({
      geo: lookup({ "1.1.1.1": LONDON, "9.9.9.9": NEW_YORK }),
      action: "block",
    });
    await d.observe!(ctx({ ip: "1.1.1.1", userId: "u1", store, now }), {
      status: "success",
    });
    t += 60 * 60 * 1000;
    await d.observe!(ctx({ ip: "9.9.9.9", userId: "u1", store, now }), {
      status: "success",
    });
    const result = await d.detect(ctx({ userId: "u1", store, now }));
    expect(result?.action).toBe("block");
    expect(result?.code).toBe("IMPOSSIBLE_TRAVEL");
  });

  it("abstains when the lookup cannot place the IP (no coordinates)", async () => {
    const store = memoryStore();
    const countryOnly: GeoLocation = {
      latitude: null,
      longitude: null,
      country: "GB",
    };
    const d = impossibleTravelDetector({
      geo: lookup({ "1.1.1.1": countryOnly }),
    });
    await d.observe!(ctx({ ip: "1.1.1.1", userId: "u1", store }), {
      status: "success",
    });
    expect(await d.detect(ctx({ userId: "u1", store }))).toBeNull();
  });

  it("isolates flags per user (one flagged user does not gate another)", async () => {
    const store = memoryStore();
    let t = Date.UTC(2026, 0, 1, 0, 0, 0);
    const now = () => new Date(t);
    const d = impossibleTravelDetector({
      geo: lookup({ "1.1.1.1": LONDON, "9.9.9.9": NEW_YORK }),
    });
    await d.observe!(ctx({ ip: "1.1.1.1", userId: "u1", store, now }), {
      status: "success",
    });
    t += 60 * 60 * 1000;
    await d.observe!(ctx({ ip: "9.9.9.9", userId: "u1", store, now }), {
      status: "success",
    });
    expect(await d.detect(ctx({ userId: "u1", store, now }))).not.toBeNull();
    expect(await d.detect(ctx({ userId: "u2", store, now }))).toBeNull();
  });
});

describe("geoBlockDetector", () => {
  it("matches sign-in and sign-up by default", () => {
    const d = geoBlockDetector({ geo: lookup({}) });
    expect(d.matches("/sign-in/email")).toBe(true);
    expect(d.matches("/sign-up/email")).toBe(true);
    expect(d.matches("/get-session")).toBe(false);
  });

  it("allow-list: blocks a country not on the list, permits one that is", async () => {
    const d = geoBlockDetector({
      geo: lookup({ "1.1.1.1": NEW_YORK, "2.2.2.2": LONDON }),
      allow: ["us"], // lowercase to prove case-insensitivity
    });
    expect(await d.detect(ctx({ ip: "1.1.1.1" }))).toBeNull(); // US allowed
    const blocked = await d.detect(ctx({ ip: "2.2.2.2" })); // GB not allowed
    expect(blocked?.action).toBe("block");
    expect(blocked?.code).toBe("GEO_BLOCKED");
    expect(blocked?.event).toBe("security_geo_blocked");
    expect(blocked?.metadata?.country).toBe("GB");
    expect(blocked?.metadata?.policy).toBe("allow");
  });

  it("deny-list: blocks a listed country, permits the rest", async () => {
    const d = geoBlockDetector({
      geo: lookup({ "1.1.1.1": NEW_YORK, "2.2.2.2": LONDON }),
      deny: ["US"],
    });
    expect((await d.detect(ctx({ ip: "1.1.1.1" })))?.action).toBe("block");
    expect(await d.detect(ctx({ ip: "2.2.2.2" }))).toBeNull();
  });

  it("abstains on an unknown country (fail-open)", async () => {
    const d = geoBlockDetector({ geo: lookup({}), allow: ["US"] });
    expect(await d.detect(ctx({ ip: "1.1.1.1" }))).toBeNull();
  });

  it("abstains when there is no IP to place", async () => {
    const d = geoBlockDetector({
      geo: lookup({ "1.1.1.1": LONDON }),
      deny: ["GB"],
    });
    expect(await d.detect(ctx({ ip: null }))).toBeNull();
  });

  it("can challenge instead of block", async () => {
    const d = geoBlockDetector({
      geo: lookup({ "2.2.2.2": LONDON }),
      deny: ["GB"],
      action: "challenge",
    });
    const result = await d.detect(ctx({ ip: "2.2.2.2" }));
    expect(result?.action).toBe("challenge");
    expect(result?.code).toBe("CHALLENGE_REQUIRED");
  });
});
