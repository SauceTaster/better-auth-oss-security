import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import { sentinel } from "../src/plugin";
import type { Detector, SecurityEvent } from "../src/types";

/** Memory adapter throws on reads of unseeded models, so seed the standard tables. */
function freshDb(): Record<string, unknown[]> {
  return {
    user: [],
    session: [],
    account: [],
    verification: [],
  };
}

/** A capturing emitter so tests can assert on emitted security events. */
function captureEmitter(): {
  emit: (event: SecurityEvent) => void;
  events: SecurityEvent[];
} {
  const events: SecurityEvent[] = [];
  return { emit: (event) => events.push(event), events };
}

/**
 * A detector whose verdict is driven by the sign-in email, so a single auth
 * instance can exercise block / challenge / log / allow paths deterministically.
 */
function emailDrivenDetector(): Detector {
  return {
    id: "email-driven",
    matches: (p) => p === "/sign-in/email",
    detect: (ctx) => {
      const body = (ctx.request as unknown as { body?: { email?: string } })
        .body;
      const email = body?.email ?? "";
      if (email.startsWith("block@")) {
        return {
          action: "block",
          event: "security_blocked",
          reason: "blocklisted email",
          code: "BLOCKED_BY_RULE",
          metadata: { detector: "email-driven" },
        };
      }
      if (email.startsWith("challenge@")) {
        return {
          action: "challenge",
          event: "security_velocity_exceeded",
          reason: "velocity",
          score: 42,
        };
      }
      if (email.startsWith("log@")) {
        return {
          action: "log",
          event: "security_suspicious_ip",
          reason: "watchlist",
        };
      }
      return null;
    },
  };
}

function makeAuth(opts: {
  mode?: "enforce" | "log";
  detectors?: Detector[];
  emit?: (event: SecurityEvent) => void;
}) {
  const db = freshDb();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: "test-secret-test-secret-test-secret",
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [
      sentinel({
        detectors: opts.detectors ?? [emailDrivenDetector()],
        ...(opts.mode ? { mode: opts.mode } : {}),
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
    body: { email, password: "Password123!", name: "User" },
  });
}

describe("sentinel plugin (end-to-end)", () => {
  it("blocks a sign-in when a detector returns block, with the resolved error code", async () => {
    const cap = captureEmitter();
    const { auth } = makeAuth({ emit: cap.emit });
    await seedUser(auth, "block@example.com");

    await expect(
      auth.api.signInEmail({
        body: { email: "block@example.com", password: "Password123!" },
      }),
    ).rejects.toMatchObject({
      // APIError carries the sentinel code/message on its body.
      body: { code: "BLOCKED_BY_RULE" },
    });

    const blocked = cap.events.find((e) => e.eventName === "security_blocked");
    expect(blocked).toBeTruthy();
    expect(blocked?.action).toBe("block");
    expect(blocked?.detector).toBe("email-driven");
    expect(blocked?.path).toBe("/sign-in/email");
  });

  it("challenges (403 CHALLENGE_REQUIRED) and carries the verdict score", async () => {
    const cap = captureEmitter();
    const { auth } = makeAuth({ emit: cap.emit });
    await seedUser(auth, "challenge@example.com");

    await expect(
      auth.api.signInEmail({
        body: { email: "challenge@example.com", password: "Password123!" },
      }),
    ).rejects.toMatchObject({
      status: "FORBIDDEN",
      body: { code: "CHALLENGE_REQUIRED" },
    });

    const event = cap.events.find(
      (e) => e.eventName === "security_velocity_exceeded",
    );
    expect(event?.action).toBe("challenge");
    expect(event?.score).toBe(42);
  });

  it("log verdict emits an event but allows the request through", async () => {
    const cap = captureEmitter();
    const { auth } = makeAuth({ emit: cap.emit });
    await seedUser(auth, "log@example.com");

    const result = await auth.api.signInEmail({
      body: { email: "log@example.com", password: "Password123!" },
    });
    expect(result.user.email).toBe("log@example.com");

    const event = cap.events.find(
      (e) => e.eventName === "security_suspicious_ip",
    );
    expect(event?.action).toBe("log");
  });

  it("allows (no event) when every detector abstains", async () => {
    const cap = captureEmitter();
    const { auth } = makeAuth({ emit: cap.emit });
    await seedUser(auth, "allow@example.com");

    const result = await auth.api.signInEmail({
      body: { email: "allow@example.com", password: "Password123!" },
    });
    expect(result.user.email).toBe("allow@example.com");
    expect(cap.events).toHaveLength(0);
  });

  it("mode:'log' downgrades a block to observe-only (emits but does not block)", async () => {
    const cap = captureEmitter();
    const { auth } = makeAuth({ mode: "log", emit: cap.emit });
    await seedUser(auth, "block@example.com");

    const result = await auth.api.signInEmail({
      body: { email: "block@example.com", password: "Password123!" },
    });
    expect(result.user.email).toBe("block@example.com");
    // The event still fires so the verdict is observable in shadow mode.
    expect(cap.events.map((e) => e.eventName)).toContain("security_blocked");
    // ...but its action must be downgraded to "log" — shadow mode reports what
    // actually happened (allowed), never the enforce-mode "block"/"challenge".
    const ev = cap.events.find((e) => e.eventName === "security_blocked");
    expect(ev?.action).toBe("log");
  });

  it("runs the observe phase after a successful (allowed) sign-in", async () => {
    const seen: Array<{ status: string }> = [];
    const observer: Detector = {
      id: "observer",
      matches: (p) => p === "/sign-in/email",
      detect: () => null,
      observe: (_ctx, outcome) => {
        seen.push(outcome);
      },
    };
    const { auth } = makeAuth({ detectors: [observer] });
    await seedUser(auth, "watch@example.com");

    await auth.api.signInEmail({
      body: { email: "watch@example.com", password: "Password123!" },
    });

    expect(seen).toEqual([{ status: "success" }]);
  });
});
