import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import {
  type GeoLocation,
  geoBlockDetector,
  impossibleTravelDetector,
} from "../src/detectors/geo";
import { sentinel } from "../src/plugin";
import { memoryStore } from "../src/store/memory";
import type { SecurityEvent } from "../src/types";

/** Memory adapter throws on reads of unseeded models, so seed the standard tables. */
function freshDb(): Record<string, unknown[]> {
  return { user: [], session: [], account: [], verification: [] };
}

function captureEmitter(): {
  emit: (event: SecurityEvent) => void;
  events: SecurityEvent[];
} {
  const events: SecurityEvent[] = [];
  return { emit: (event) => events.push(event), events };
}

/** A public-routable IP each location maps to (single-value XFF resolves directly). */
const LONDON_IP = "203.0.113.10";
const NEW_YORK_IP = "198.51.100.20";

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

const GEO: Record<string, GeoLocation> = {
  [LONDON_IP]: LONDON,
  [NEW_YORK_IP]: NEW_YORK,
};

/** Build a headers bag pinning the request to an IP via x-forwarded-for. */
function fromIp(ip: string): Headers {
  return new Headers({ "x-forwarded-for": ip });
}

describe("impossible-travel detector (end-to-end)", () => {
  it("flags a far+fast jump and challenges the next sign-in", async () => {
    const cap = captureEmitter();
    // Injectable clock advanced between requests.
    let t = Date.UTC(2026, 0, 1, 0, 0, 0);
    const db = freshDb();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      plugins: [
        sentinel({
          store: memoryStore(),
          now: () => new Date(t),
          detectors: [
            impossibleTravelDetector({
              geo: (ip) => GEO[ip] ?? null,
            }),
          ],
          emit: cap.emit,
        }),
      ],
    });

    await auth.api.signUpEmail({
      body: {
        email: "traveller@example.com",
        password: "Correct-Password-1!",
        name: "T",
      },
    });

    // Sign in from London — establishes the last-seen location.
    const first = await auth.api.signInEmail({
      body: { email: "traveller@example.com", password: "Correct-Password-1!" },
      headers: fromIp(LONDON_IP),
    });
    expect(first.user.email).toBe("traveller@example.com");

    // One hour later, sign in from New York — ~5570 km in 1 h ⇒ impossible.
    t += 60 * 60 * 1000;
    const second = await auth.api.signInEmail({
      body: { email: "traveller@example.com", password: "Correct-Password-1!" },
      headers: fromIp(NEW_YORK_IP),
    });
    // The jump is only knowable after the (already successful) sign-in, so this
    // one succeeds; the account is flagged for the NEXT attempt.
    expect(second.user.email).toBe("traveller@example.com");

    // The third sign-in (back in London) is now challenged BEFORE the credential
    // check, because the account was flagged by the impossible jump.
    await expect(
      auth.api.signInEmail({
        body: {
          email: "traveller@example.com",
          password: "Correct-Password-1!",
        },
        headers: fromIp(LONDON_IP),
      }),
    ).rejects.toMatchObject({
      status: "FORBIDDEN",
      body: { code: "CHALLENGE_REQUIRED" },
    });

    const flagged = cap.events.find(
      (e) =>
        e.eventName === "security_impossible_travel" &&
        e.action === "challenge",
    );
    expect(flagged).toBeTruthy();
    expect(flagged?.detector).toBe("impossible-travel");
    expect(flagged?.metadata?.fromCountry).toBe("GB");
    expect(flagged?.metadata?.toCountry).toBe("US");
  });

  it("does not flag two sign-ins from the same location", async () => {
    const cap = captureEmitter();
    let t = Date.UTC(2026, 0, 1, 0, 0, 0);
    const db = freshDb();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      plugins: [
        sentinel({
          store: memoryStore(),
          now: () => new Date(t),
          detectors: [
            impossibleTravelDetector({ geo: (ip) => GEO[ip] ?? null }),
          ],
          emit: cap.emit,
        }),
      ],
    });

    await auth.api.signUpEmail({
      body: {
        email: "homebody@example.com",
        password: "Correct-Password-1!",
        name: "H",
      },
    });

    await auth.api.signInEmail({
      body: { email: "homebody@example.com", password: "Correct-Password-1!" },
      headers: fromIp(LONDON_IP),
    });
    t += 60 * 60 * 1000;
    const second = await auth.api.signInEmail({
      body: { email: "homebody@example.com", password: "Correct-Password-1!" },
      headers: fromIp(LONDON_IP),
    });
    expect(second.user.email).toBe("homebody@example.com");

    // A third sign-in is not challenged.
    const third = await auth.api.signInEmail({
      body: { email: "homebody@example.com", password: "Correct-Password-1!" },
      headers: fromIp(LONDON_IP),
    });
    expect(third.user.email).toBe("homebody@example.com");
    expect(
      cap.events.some((e) => e.eventName === "security_impossible_travel"),
    ).toBe(false);
  });
});

describe("geo-block detector (end-to-end)", () => {
  it("blocks a sign-in from a denied country before the credential check", async () => {
    const cap = captureEmitter();
    const db = freshDb();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      plugins: [
        sentinel({
          store: memoryStore(),
          detectors: [
            geoBlockDetector({ geo: (ip) => GEO[ip] ?? null, deny: ["US"] }),
          ],
          emit: cap.emit,
        }),
      ],
    });

    await auth.api.signUpEmail({
      body: {
        email: "user@example.com",
        password: "Correct-Password-1!",
        name: "U",
      },
    });

    // From the denied country (US) — blocked with the correct password, before
    // the credential check even runs.
    await expect(
      auth.api.signInEmail({
        body: { email: "user@example.com", password: "Correct-Password-1!" },
        headers: fromIp(NEW_YORK_IP),
      }),
    ).rejects.toMatchObject({
      status: "FORBIDDEN",
      body: { code: "GEO_BLOCKED" },
    });

    const event = cap.events.find(
      (e) => e.eventName === "security_geo_blocked",
    );
    expect(event).toBeTruthy();
    expect(event?.action).toBe("block");
    expect(event?.metadata?.country).toBe("US");

    // From a permitted country (GB) the sign-in succeeds.
    const ok = await auth.api.signInEmail({
      body: { email: "user@example.com", password: "Correct-Password-1!" },
      headers: fromIp(LONDON_IP),
    });
    expect(ok.user.email).toBe("user@example.com");
  });
});
