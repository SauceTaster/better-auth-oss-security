import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { symmetricEncrypt } from "better-auth/crypto";
import { twoFactor } from "better-auth/plugins";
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
    // The two-factor plugin reads/writes its own model; seed it so reads of an
    // empty table during sign-in do not throw on the memory adapter.
    twoFactor: [],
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

describe("two-factor failure capture (end-to-end)", () => {
  it("captures a rejected TOTP on /two-factor/verify-totp (two_factor_failed)", async () => {
    const secret = "test-secret-test-secret-test-secret";
    const db = freshDb();
    const capture = captureSink();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret,
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      plugins: [twoFactor(), audit({ sinks: [capture] })],
    });

    // Create the account, then promote it to a *verified* TOTP enrollment by
    // writing the `twoFactor` row and flipping `twoFactorEnabled` directly. This
    // skips the interactive enroll-and-confirm dance (which would require a
    // live valid TOTP) while still exercising the real sign-in 2FA challenge and
    // the verify-totp endpoint that the audit failure map targets.
    await auth.api.signUpEmail({
      body: {
        email: "trent@example.com",
        password: "Password123!",
        name: "Trent",
      },
    });
    const user = db.user![0]!;
    user.twoFactorEnabled = true;
    db.twoFactor!.push({
      id: "tf-trent",
      userId: user.id,
      // The secret is decrypted (not thrown on) and then checked against the
      // submitted code; an encrypted dummy secret makes any wrong code fail.
      secret: await symmetricEncrypt({ key: secret, data: "JBSWY3DPEHPK3PXP" }),
      backupCodes: await symmetricEncrypt({
        key: secret,
        data: JSON.stringify([]),
      }),
      verified: true,
    });

    // Sign in: because `twoFactorEnabled` is set, Better Auth withholds the
    // session and issues the `better-auth.two_factor` challenge cookie instead.
    const signIn = await auth.api.signInEmail({
      body: { email: "trent@example.com", password: "Password123!" },
      returnHeaders: true,
    });
    expect(
      (signIn.response as { twoFactorRedirect?: boolean }).twoFactorRedirect,
    ).toBe(true);
    const setCookie = signIn.headers.get("set-cookie") ?? "";
    expect(setCookie).toContain("better-auth.two_factor");
    // Forward every challenge cookie (two_factor + dont_remember) to verify-totp.
    const cookie = setCookie
      .split(/,(?=[^;]+=[^;]+)/)
      .map((c) => c.split(";")[0]?.trim())
      .filter(Boolean)
      .join("; ");
    const headers = new Headers({ cookie });

    await expect(
      (auth.api as any).verifyTOTP({
        headers,
        body: { code: "000000" },
      }),
    ).rejects.toMatchObject({ status: "UNAUTHORIZED" });

    const failed = await waitForEvent(capture, "two_factor_failed");
    expect(failed.status).toBe("failure");
    expect(failed.metadata?.errorCode).toBe("INVALID_CODE");
    expect(failed.metadata?.statusCode).toBe(401);

    // The credential (first factor) succeeds and is recorded as `user_signed_in`
    // before 2FA withholds the session; the rejected second factor adds exactly
    // one `two_factor_failed` and nothing else from the verify-totp request.
    expect(
      capture.events.filter((e) => e.eventType === "two_factor_failed"),
    ).toHaveLength(1);
  });
});
