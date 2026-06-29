import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { emailOTP } from "better-auth/plugins";
import { describe, expect, it, vi } from "vitest";
import { audit } from "../src/plugin";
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

/**
 * Wait until the background-dispatched event of a given type has been captured
 * and return it. Sinks run detached from the response, so a poll is required.
 */
async function waitForEvent(
  capture: ReturnType<typeof captureSink>,
  eventType: string,
): Promise<AuditEvent> {
  await vi.waitFor(
    () => expect(capture.events.map((e) => e.eventType)).toContain(eventType),
    { timeout: 3000, interval: 25 },
  );
  return capture.events.find((e) => e.eventType === eventType)!;
}

describe("failure capture beyond sign-in (end-to-end)", () => {
  it("captures a wrong current password on /change-password (password_change_failed)", async () => {
    const capture = captureSink();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(freshDb()),
      emailAndPassword: { enabled: true },
      plugins: [audit({ sinks: [capture] })],
    });

    const signUp = await auth.api.signUpEmail({
      body: {
        email: "grace@example.com",
        password: "Password123!",
        name: "Grace",
      },
      returnHeaders: true,
    });
    const cookie = (signUp.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
    const headers = new Headers({ cookie });

    await expect(
      (auth.api as any).changePassword({
        headers,
        body: {
          currentPassword: "totally-wrong-password",
          newPassword: "NewPassword123!",
        },
      }),
    ).rejects.toMatchObject({ status: "BAD_REQUEST" });

    const failed = await waitForEvent(capture, "password_change_failed");
    expect(failed.status).toBe("failure");
    expect(failed.metadata?.errorCode).toBe("INVALID_PASSWORD");
    expect(failed.metadata?.statusCode).toBe(400);

    // The success-side password_changed event must NOT fire for a failed change.
    expect(capture.events.map((e) => e.eventType)).not.toContain(
      "password_changed",
    );
  });

  it("captures a bad reset token on /reset-password (password_reset_failed)", async () => {
    const capture = captureSink();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(freshDb()),
      emailAndPassword: {
        enabled: true,
        sendResetPassword: async () => {},
      },
      plugins: [audit({ sinks: [capture] })],
    });

    await auth.api.signUpEmail({
      body: {
        email: "heidi@example.com",
        password: "Password123!",
        name: "Heidi",
      },
    });

    await expect(
      (auth.api as any).resetPassword({
        body: { newPassword: "NewPassword123!", token: "not-a-real-token" },
      }),
    ).rejects.toMatchObject({ status: "BAD_REQUEST" });

    const failed = await waitForEvent(capture, "password_reset_failed");
    expect(failed.status).toBe("failure");
    expect(failed.metadata?.errorCode).toBe("INVALID_TOKEN");
    expect(failed.metadata?.statusCode).toBe(400);

    // The success-side password_reset_completed event must NOT fire.
    expect(capture.events.map((e) => e.eventType)).not.toContain(
      "password_reset_completed",
    );
  });

  it("captures a wrong OTP on /email-otp/verify-email (email_otp_verification_failed)", async () => {
    const capture = captureSink();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(freshDb()),
      emailAndPassword: { enabled: true },
      plugins: [
        emailOTP({ sendVerificationOTP: async () => {} }),
        audit({ sinks: [capture] }),
      ],
    });

    await auth.api.signUpEmail({
      body: {
        email: "ivan@example.com",
        password: "Password123!",
        name: "Ivan",
      },
    });

    await expect(
      (auth.api as any).verifyEmailOTP({
        body: { email: "ivan@example.com", otp: "000000" },
      }),
    ).rejects.toMatchObject({ status: "BAD_REQUEST" });

    const failed = await waitForEvent(capture, "email_otp_verification_failed");
    expect(failed.status).toBe("failure");
    expect(failed.identifier).toBe("ivan@example.com");
    expect(typeof failed.metadata?.errorCode).toBe("string");
    expect(failed.metadata?.statusCode).toBe(400);
  });

  it("does not emit a failure event for a successful change-password", async () => {
    const capture = captureSink();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(freshDb()),
      emailAndPassword: { enabled: true },
      plugins: [audit({ sinks: [capture] })],
    });

    const signUp = await auth.api.signUpEmail({
      body: {
        email: "judy@example.com",
        password: "Password123!",
        name: "Judy",
      },
      returnHeaders: true,
    });
    const cookie = (signUp.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
    const headers = new Headers({ cookie });

    await (auth.api as any).changePassword({
      headers,
      body: {
        currentPassword: "Password123!",
        newPassword: "NewPassword123!",
      },
    });

    await waitForEvent(capture, "password_changed");
    expect(capture.events.map((e) => e.eventType)).not.toContain(
      "password_change_failed",
    );
  });
});
