import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { organization, twoFactor } from "better-auth/plugins";
import { describe, expect, it, vi } from "vitest";
import { DEFAULT_PATH_EVENTS, eventsForPath } from "../src/events";
import { audit } from "../src/plugin";
import type { AuditEvent, AuditEventName, AuditSink } from "../src/types";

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
    invitation: [],
    twoFactor: [],
  };
}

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

describe("security-relevant path map (unit)", () => {
  // The exact paths the roadmap task requires, and the event each must resolve
  // to. A regression here (a renamed path, a dropped mapping) fails loudly.
  const expected: Array<[string, AuditEventName]> = [
    ["/change-email", "user_email_change_requested"],
    ["/two-factor/enable", "two_factor_enabled"],
    ["/two-factor/disable", "two_factor_disabled"],
    ["/two-factor/generate-backup-codes", "two_factor_backup_codes_generated"],
    ["/admin/create-user", "admin_user_created"],
    ["/admin/set-role", "admin_user_role_set"],
    ["/admin/set-user-password", "admin_user_password_set"],
    ["/admin/revoke-user-session", "admin_user_session_revoked"],
    ["/admin/revoke-user-sessions", "admin_user_sessions_revoked"],
    ["/organization/delete", "organization_deleted"],
    ["/organization/leave", "member_left"],
    ["/organization/create-role", "organization_role_created"],
    ["/organization/update-role", "organization_role_updated"],
    ["/organization/delete-role", "organization_role_deleted"],
  ];

  it.each(expected)("maps %s -> %s", (path, eventName) => {
    expect(DEFAULT_PATH_EVENTS[path]).toBe(eventName);
    expect(eventsForPath(path, DEFAULT_PATH_EVENTS)).toEqual([eventName]);
  });

  it("does not map the 2FA verify-* paths as success events (they mint a session)", () => {
    // A *successful* verify is already covered by the session.create hook's
    // user_signed_in; only its *failure* is a distinct path event.
    expect(DEFAULT_PATH_EVENTS["/two-factor/verify-totp"]).toBeUndefined();
    expect(DEFAULT_PATH_EVENTS["/two-factor/verify-otp"]).toBeUndefined();
    expect(
      DEFAULT_PATH_EVENTS["/two-factor/verify-backup-code"],
    ).toBeUndefined();
  });
});

describe("security-relevant path map (end-to-end)", () => {
  it("emits two_factor_enabled when a user enables two-factor", async () => {
    const capture = captureSink();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(freshDb()),
      emailAndPassword: { enabled: true },
      plugins: [twoFactor(), audit({ sinks: [capture] })],
    });

    const signUp = await auth.api.signUpEmail({
      body: {
        email: "tina@example.com",
        password: "Password123!",
        name: "Tina",
      },
      returnHeaders: true,
    });
    const cookie = (signUp.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
    const headers = new Headers({ cookie });

    await (auth.api as any).enableTwoFactor({
      headers,
      body: { password: "Password123!" },
    });

    const enabled = await waitForEvent(capture, "two_factor_enabled");
    expect(enabled.status ?? "success").not.toBe("failure");
    expect(enabled.userId).toBeTruthy();
    expect(enabled.path).toBe("/two-factor/enable");
  });

  it("emits organization_created then organization_deleted across the org lifecycle", async () => {
    const capture = captureSink();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(freshDb()),
      emailAndPassword: { enabled: true },
      plugins: [organization(), audit({ sinks: [capture] })],
    });

    const signUp = await auth.api.signUpEmail({
      body: {
        email: "olga@example.com",
        password: "Password123!",
        name: "Olga",
      },
      returnHeaders: true,
    });
    const cookie = (signUp.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
    const headers = new Headers({ cookie });

    const org: any = await (auth.api as any).createOrganization({
      headers,
      body: { name: "Acme", slug: "acme" },
    });
    await waitForEvent(capture, "organization_created");

    await (auth.api as any).deleteOrganization({
      headers,
      body: { organizationId: org.id },
    });

    const deleted = await waitForEvent(capture, "organization_deleted");
    expect(deleted.path).toBe("/organization/delete");
    expect(deleted.status ?? "success").not.toBe("failure");
  });
});
