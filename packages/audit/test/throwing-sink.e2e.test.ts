import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it, vi } from "vitest";
import { audit } from "../src/plugin";
import type { AuditEvent, AuditOptions, AuditSink } from "../src/types";

/** A capturing sink so tests can assert the fan-out survived a failing peer. */
function captureSink(): AuditSink & { events: AuditEvent[] } {
  const events: AuditEvent[] = [];
  return {
    id: "capture",
    events,
    write(event) {
      events.push(event);
    },
  };
}

/** A sink that throws synchronously from `write` on every event. */
function throwingSink(opts: { critical?: boolean } = {}): AuditSink {
  return {
    id: "throwing",
    critical: opts.critical,
    write() {
      throw new Error("boom (sync)");
    },
  };
}

/** A sink whose `write` returns a rejected promise on every event. */
function rejectingSink(opts: { critical?: boolean } = {}): AuditSink {
  return {
    id: "rejecting",
    critical: opts.critical,
    async write() {
      await Promise.resolve();
      throw new Error("boom (async)");
    },
  };
}

/** Memory adapter throws on reads of unseeded models, so seed the standard tables. */
function freshDb(): Record<string, any[]> {
  return {
    user: [],
    session: [],
    account: [],
    verification: [],
    auditLog: [],
    member: [],
    organization: [],
  };
}

function makeAuth(sinks: AuditSink[], options: Partial<AuditOptions> = {}) {
  const db = freshDb();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: "test-secret-test-secret-test-secret",
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [audit({ sinks, ...options })],
  });
  return { auth, db };
}

const signUpBody = (email: string) => ({
  body: { email, password: "Password123!", name: "User" },
});

describe("throwing/rejecting sink isolation (end-to-end)", () => {
  it("a sink that throws synchronously never breaks the auth response", async () => {
    const capture = captureSink();
    const { auth } = makeAuth([throwingSink(), capture]);

    // The sign-up must resolve normally even though one sink throws.
    const result = await auth.api.signUpEmail(signUpBody("sync@example.com"));
    expect(result.user.email).toBe("sync@example.com");

    // The healthy sink still received the events — fan-out continued past the
    // failing peer rather than aborting the batch.
    await vi.waitFor(
      () =>
        expect(capture.events.map((e) => e.eventType)).toContain(
          "user_signed_up",
        ),
      { timeout: 3000, interval: 25 },
    );
  });

  it("a sink that rejects asynchronously never breaks the auth response", async () => {
    const capture = captureSink();
    const { auth } = makeAuth([rejectingSink(), capture]);

    const result = await auth.api.signUpEmail(signUpBody("async@example.com"));
    expect(result.user.email).toBe("async@example.com");

    await vi.waitFor(
      () =>
        expect(capture.events.map((e) => e.eventType)).toContain(
          "user_signed_up",
        ),
      { timeout: 3000, interval: 25 },
    );
  });

  it("a CRITICAL sink failure is still swallowed (logged, not thrown) so auth succeeds", async () => {
    const capture = captureSink();
    // critical:true only changes the log level (error vs warn); it must NOT
    // turn the swallow into a re-throw onto the response.
    const { auth } = makeAuth([
      rejectingSink({ critical: true }),
      throwingSink({ critical: true }),
      capture,
    ]);

    const result = await auth.api.signUpEmail(
      signUpBody("critical@example.com"),
    );
    expect(result.user.email).toBe("critical@example.com");

    await vi.waitFor(
      () =>
        expect(capture.events.map((e) => e.eventType)).toContain(
          "user_signed_up",
        ),
      { timeout: 3000, interval: 25 },
    );
  });

  it("the per-request logger receives the swallowed failure (logged as error for a critical sink)", async () => {
    // A spy sink placed FIRST in the array patches the request-scoped logger
    // (shared across all sinks in the same record() batch) before the throwing
    // critical sink runs, so we can prove the failure is routed to logger.error
    // rather than escaping as an unhandled rejection.
    const errorCalls: string[] = [];
    const spy: AuditSink = {
      id: "logger-error-spy",
      write(_event, ctx) {
        const orig = ctx.logger.error;
        ctx.logger.error = (message: string, ...args: unknown[]) => {
          errorCalls.push(String(message));
          orig(message, ...args);
        };
      },
    };
    const { auth } = makeAuth([spy, throwingSink({ critical: true })], {
      // background mode runs sinks in array order, so the spy patches first.
      mode: "background",
    });

    const result = await auth.api.signUpEmail(signUpBody("logged@example.com"));
    expect(result.user.email).toBe("logged@example.com");

    await vi.waitFor(
      () => {
        expect(
          errorCalls.some((m) => m.includes("sink 'throwing' failed")),
        ).toBe(true);
      },
      { timeout: 3000, interval: 25 },
    );
  });

  it("await mode: a rejected critical sink does not reject the auth call", async () => {
    const capture = captureSink();
    const { auth } = makeAuth([rejectingSink({ critical: true }), capture], {
      mode: "await",
    });

    await expect(
      auth.api.signUpEmail(signUpBody("awaitmode@example.com")),
    ).resolves.toMatchObject({ user: { email: "awaitmode@example.com" } });

    await vi.waitFor(
      () =>
        expect(capture.events.map((e) => e.eventType)).toContain(
          "user_signed_up",
        ),
      { timeout: 3000, interval: 25 },
    );
  });

  it("await-critical mode: a rejected critical sink does not reject the auth call", async () => {
    const capture = captureSink();
    const { auth } = makeAuth([rejectingSink({ critical: true }), capture], {
      mode: "await-critical",
    });

    await expect(
      auth.api.signUpEmail(signUpBody("awaitcrit@example.com")),
    ).resolves.toMatchObject({ user: { email: "awaitcrit@example.com" } });

    // Non-critical capture sink still runs after the critical batch settles.
    await vi.waitFor(
      () =>
        expect(capture.events.map((e) => e.eventType)).toContain(
          "user_signed_up",
        ),
      { timeout: 3000, interval: 25 },
    );
  });

  it("an init failure does not prevent later writes from landing", async () => {
    const capture = captureSink();
    const failingInit: AuditSink = {
      id: "bad-init",
      critical: true,
      init() {
        throw new Error("init boom");
      },
      write() {
        /* no-op: only its init throws */
      },
    };
    const { auth } = makeAuth([failingInit, capture]);

    const result = await auth.api.signUpEmail(signUpBody("init@example.com"));
    expect(result.user.email).toBe("init@example.com");

    await vi.waitFor(
      () =>
        expect(capture.events.map((e) => e.eventType)).toContain(
          "user_signed_up",
        ),
      { timeout: 3000, interval: 25 },
    );
  });
});
