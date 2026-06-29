import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it, vi } from "vitest";
import { audit } from "../src/plugin";
import { databaseSink } from "../src/sinks/database";
import type { AuditEvent, AuditSink } from "../src/types";

/** A capturing sink so tests can assert on emitted events deterministically. */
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

function makeAuth(extraSinks: AuditSink[] = []) {
  const db = freshDb();
  const capture = captureSink();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: "test-secret-test-secret-test-secret",
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [audit({ sinks: [databaseSink(), capture, ...extraSinks] })],
  });
  return { auth, capture, db };
}

async function auditRows(
  auth: ReturnType<typeof makeAuth>["auth"],
  eventType?: string,
) {
  const ctx = await auth.$context;
  return ctx.adapter.findMany<Record<string, any>>({
    model: "auditLog",
    where: eventType ? [{ field: "eventType", value: eventType }] : [],
  });
}

describe("audit plugin (end-to-end)", () => {
  it("captures sign-up (user_signed_up + session_created) and persists to the DB", async () => {
    const { auth, capture } = makeAuth();

    await auth.api.signUpEmail({
      body: {
        email: "alice@example.com",
        password: "Password123!",
        name: "Alice",
      },
    });

    await vi.waitFor(
      () => {
        const types = capture.events.map((e) => e.eventType);
        expect(types).toContain("user_signed_up");
        expect(types).toContain("session_created");
      },
      { timeout: 3000, interval: 25 },
    );

    // user_signed_in must NOT fire for a sign-up.
    expect(capture.events.map((e) => e.eventType)).not.toContain(
      "user_signed_in",
    );

    await vi.waitFor(
      async () => {
        const rows = await auditRows(auth, "user_signed_up");
        expect(rows).toHaveLength(1);
        expect(rows[0]!.identifier).toBe("alice@example.com");
        expect(rows[0]!.userId).toBeTruthy();
        expect(rows[0]!.status).toBe("success");
      },
      { timeout: 3000, interval: 25 },
    );
  });

  it("captures sign-in (user_signed_in) distinctly from sign-up", async () => {
    const { auth, capture } = makeAuth();

    await auth.api.signUpEmail({
      body: { email: "bob@example.com", password: "Password123!", name: "Bob" },
    });
    await auth.api.signInEmail({
      body: { email: "bob@example.com", password: "Password123!" },
    });

    await vi.waitFor(
      () => {
        expect(capture.events.map((e) => e.eventType)).toContain(
          "user_signed_in",
        );
      },
      { timeout: 3000, interval: 25 },
    );

    const signIn = capture.events.find((e) => e.eventType === "user_signed_in");
    expect(signIn?.method).toBe("email");
    expect(signIn?.userId).toBeTruthy();
  });

  it("serves the current user's logs from the /audit/list endpoint", async () => {
    const { auth } = makeAuth();

    const signUp = await auth.api.signUpEmail({
      body: {
        email: "carol@example.com",
        password: "Password123!",
        name: "Carol",
      },
      returnHeaders: true,
    });
    const setCookie = signUp.headers.get("set-cookie") ?? "";
    const cookie = setCookie.split(";")[0] ?? "";
    const headers = new Headers({ cookie });

    // Wait until the durable write has landed.
    await vi.waitFor(
      async () =>
        expect((await auditRows(auth, "user_signed_up")).length).toBe(1),
      { timeout: 3000, interval: 25 },
    );

    const result: any = await (auth.api as any).getAuditLogs({
      headers,
      query: {},
    });
    expect(result.total).toBeGreaterThanOrEqual(1);
    expect(Array.isArray(result.events)).toBe(true);
    expect(result.events.map((e: any) => e.eventType)).toContain(
      "user_signed_up",
    );
    expect(result.limit).toBe(50);
    expect(result.offset).toBe(0);
  });

  it("captures a failed sign-in (user_sign_in_failed) with status failure + errorCode", async () => {
    const { auth, capture } = makeAuth();

    await auth.api.signUpEmail({
      body: {
        email: "erin@example.com",
        password: "Password123!",
        name: "Erin",
      },
    });

    // Wrong password: the endpoint throws an APIError, which lands on
    // ctx.context.returned for the after-hook to observe.
    await expect(
      auth.api.signInEmail({
        body: { email: "erin@example.com", password: "wrong-password" },
      }),
    ).rejects.toMatchObject({ status: "UNAUTHORIZED" });

    await vi.waitFor(
      () => {
        expect(capture.events.map((e) => e.eventType)).toContain(
          "user_sign_in_failed",
        );
      },
      { timeout: 3000, interval: 25 },
    );

    const failed = capture.events.find(
      (e) => e.eventType === "user_sign_in_failed",
    );
    expect(failed?.status).toBe("failure");
    expect(failed?.method).toBe("email");
    expect(failed?.identifier).toBe("erin@example.com");
    expect(failed?.metadata?.errorCode).toBe("INVALID_EMAIL_OR_PASSWORD");
    expect(failed?.metadata?.statusCode).toBe(401);

    // A failed sign-in must NOT also emit a success-side user_signed_in.
    const signedInAfterFail = capture.events.filter(
      (e) => e.eventType === "user_signed_in",
    );
    expect(signedInAfterFail).toHaveLength(0);

    // The durable DB row records the failure too.
    await vi.waitFor(
      async () => {
        const rows = await auditRows(auth, "user_sign_in_failed");
        expect(rows).toHaveLength(1);
        expect(rows[0]!.status).toBe("failure");
      },
      { timeout: 3000, interval: 25 },
    );
  });

  it("does not emit user_sign_in_failed for a successful sign-in", async () => {
    const { auth, capture } = makeAuth();

    await auth.api.signUpEmail({
      body: {
        email: "frank@example.com",
        password: "Password123!",
        name: "Frank",
      },
    });
    await auth.api.signInEmail({
      body: { email: "frank@example.com", password: "Password123!" },
    });

    await vi.waitFor(
      () => {
        expect(capture.events.map((e) => e.eventType)).toContain(
          "user_signed_in",
        );
      },
      { timeout: 3000, interval: 25 },
    );
    expect(capture.events.map((e) => e.eventType)).not.toContain(
      "user_sign_in_failed",
    );
  });

  it("respects an event allow-list filter", async () => {
    const db = freshDb();
    const capture = captureSink();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      plugins: [audit({ sinks: [capture], events: ["user_signed_up"] })],
    });

    await auth.api.signUpEmail({
      body: {
        email: "dave@example.com",
        password: "Password123!",
        name: "Dave",
      },
    });

    await vi.waitFor(() => expect(capture.events.length).toBeGreaterThan(0), {
      timeout: 3000,
      interval: 25,
    });
    // Only the allow-listed event should have been recorded.
    expect(new Set(capture.events.map((e) => e.eventType))).toEqual(
      new Set(["user_signed_up"]),
    );
  });
});
