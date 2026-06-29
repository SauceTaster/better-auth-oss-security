import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import { velocityDetector } from "../src/detectors/velocity";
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

function makeAuth(opts: { max?: number; emit?: (e: SecurityEvent) => void }) {
  const db = freshDb();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: "test-secret-test-secret-test-secret",
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [
      sentinel({
        // Shared single-instance store so successive requests share a counter.
        store: memoryStore(),
        detectors: [
          velocityDetector({
            rules: [
              {
                pathMatcher: (p) => p === "/sign-in/email",
                window: 60,
                max: opts.max ?? 2,
              },
            ],
          }),
        ],
        ...(opts.emit ? { emit: opts.emit } : {}),
      }),
    ],
  });
  return { auth, db };
}

async function seedUser(
  auth: ReturnType<typeof makeAuth>["auth"],
  email: string,
) {
  await auth.api.signUpEmail({
    body: { email, password: "Correct-Password-1!", name: "U" },
  });
}

describe("velocity detector (end-to-end)", () => {
  it("allows requests up to the limit, then 429s with X-Retry-After", async () => {
    const cap = captureEmitter();
    const { auth } = makeAuth({ max: 2, emit: cap.emit });
    await seedUser(auth, "victim@example.com");

    // Two sign-in attempts are within the limit (wrong password, but allowed
    // through the velocity gate — they reach the credential check and fail there).
    await expect(
      auth.api.signInEmail({
        body: { email: "victim@example.com", password: "Wrong-Password-9!" },
      }),
    ).rejects.toBeTruthy();
    await expect(
      auth.api.signInEmail({
        body: { email: "victim@example.com", password: "Wrong-Password-9!" },
      }),
    ).rejects.toBeTruthy();

    // The third attempt exceeds the velocity limit and is blocked BEFORE the
    // credential check with a 429 + RATE_LIMIT_EXCEEDED.
    const err = await auth.api
      .signInEmail({
        body: { email: "victim@example.com", password: "Wrong-Password-9!" },
      })
      .then(
        () => null,
        (e: unknown) => e,
      );
    expect(err).toMatchObject({
      status: "TOO_MANY_REQUESTS",
      body: { code: "RATE_LIMIT_EXCEEDED" },
    });

    // The thrown APIError carries the X-Retry-After header.
    const headers = new Headers(
      (err as { headers?: HeadersInit }).headers ?? {},
    );
    const retryAfter = headers.get("X-Retry-After");
    expect(retryAfter).not.toBeNull();
    expect(Number(retryAfter)).toBeGreaterThan(0);
    expect(Number(retryAfter)).toBeLessThanOrEqual(60);

    const event = cap.events.find(
      (e) => e.eventName === "security_velocity_exceeded",
    );
    expect(event).toBeTruthy();
    expect(event?.action).toBe("block");
    expect(event?.detector).toBe("velocity");
    expect(event?.metadata?.count).toBe(3);
  });

  it("does not block before the limit is reached", async () => {
    const cap = captureEmitter();
    const { auth } = makeAuth({ max: 5, emit: cap.emit });
    await seedUser(auth, "calm@example.com");

    // Two attempts (< limit 5) must not produce a velocity event.
    await expect(
      auth.api.signInEmail({
        body: { email: "calm@example.com", password: "Wrong-Password-9!" },
      }),
    ).rejects.toBeTruthy();
    await expect(
      auth.api.signInEmail({
        body: { email: "calm@example.com", password: "Wrong-Password-9!" },
      }),
    ).rejects.toBeTruthy();

    expect(
      cap.events.some((e) => e.eventName === "security_velocity_exceeded"),
    ).toBe(false);
  });
});
