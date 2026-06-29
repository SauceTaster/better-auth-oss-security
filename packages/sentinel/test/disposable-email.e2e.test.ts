import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import { disposableEmailDetector } from "../src/detectors/disposable-email";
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

function makeAuth(opts: { emit?: (e: SecurityEvent) => void } = {}) {
  const db = freshDb();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: "test-secret-test-secret-test-secret",
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [
      sentinel({
        store: memoryStore(),
        detectors: [disposableEmailDetector()],
        ...(opts.emit ? { emit: opts.emit } : {}),
      }),
    ],
  });
  return { auth, db };
}

describe("disposable-email detector (end-to-end)", () => {
  it("blocks a sign-up from a disposable domain before the account is created", async () => {
    const cap = captureEmitter();
    const { auth, db } = makeAuth({ emit: cap.emit });

    const err = await auth.api
      .signUpEmail({
        body: {
          email: "burner@mailinator.com",
          password: "Correct-Password-1!",
          name: "Throwaway",
        },
      })
      .then(
        () => null,
        (e: unknown) => e,
      );

    expect(err).toMatchObject({
      status: "FORBIDDEN",
      body: { code: "BLOCKED_BY_RULE" },
    });

    // No user row was written — the block fired in the BEFORE hook.
    expect(db.user).toHaveLength(0);

    const event = cap.events.find(
      (e) => e.eventName === "security_free_trial_abuse",
    );
    expect(event).toBeTruthy();
    expect(event?.action).toBe("block");
    expect(event?.detector).toBe("disposable-email");
    expect(event?.metadata?.domain).toBe("mailinator.com");
  });

  it("allows a sign-up from an ordinary domain", async () => {
    const cap = captureEmitter();
    const { auth, db } = makeAuth({ emit: cap.emit });

    const res = await auth.api.signUpEmail({
      body: {
        email: "real.person@company.com",
        password: "Correct-Password-1!",
        name: "Real Person",
      },
    });

    expect(res.user.email).toBe("real.person@company.com");
    expect(db.user).toHaveLength(1);
    expect(
      cap.events.some((e) => e.eventName === "security_free_trial_abuse"),
    ).toBe(false);
  });
});
