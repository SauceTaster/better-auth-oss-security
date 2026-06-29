import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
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

/** A fresh `sentinel()` with NO `detectors` arg → the conservative default set. */
function makeBareAuth(opts: { emit?: (e: SecurityEvent) => void } = {}) {
  const db = freshDb();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: "test-secret-test-secret-test-secret",
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [
      sentinel({
        // Shared single-instance store so detect() sees what observe() wrote.
        // NOTE: no `detectors` — exercises the `defaultDetectors()` fallback.
        store: memoryStore(),
        ...(opts.emit ? { emit: opts.emit } : {}),
      }),
    ],
  });
  return { auth, db };
}

async function seedUser(
  auth: ReturnType<typeof makeBareAuth>["auth"],
  email: string,
) {
  await auth.api.signUpEmail({
    body: { email, password: "Correct-Password-1!", name: "U" },
  });
}

async function badSignIn(
  auth: ReturnType<typeof makeBareAuth>["auth"],
  email: string,
) {
  await expect(
    auth.api.signInEmail({ body: { email, password: "Wrong-Password-9!" } }),
  ).rejects.toBeTruthy();
}

describe("sentinel() default detector set (end-to-end)", () => {
  it("a bare sentinel() (no detectors) challenges a credential-stuffing burst", async () => {
    const cap = captureEmitter();
    const { auth } = makeBareAuth({ emit: cap.emit });
    await seedUser(auth, "victim@example.com");

    // The default emailThreshold is 10; drive past it on the hashed-email axis.
    for (let i = 0; i < 10; i++) await badSignIn(auth, "victim@example.com");

    // The next attempt is challenged in the BEFORE hook, before the credential
    // check — proving the default credential-stuffing detector is wired.
    await expect(
      auth.api.signInEmail({
        body: { email: "victim@example.com", password: "Wrong-Password-9!" },
      }),
    ).rejects.toMatchObject({
      status: "FORBIDDEN",
      body: { code: "CHALLENGE_REQUIRED" },
    });

    const event = cap.events.find(
      (e) => e.eventName === "security_credential_stuffing",
    );
    expect(event).toBeTruthy();
    expect(event?.action).toBe("challenge");
  });

  it("a bare sentinel() challenges a velocity burst on a watched route", async () => {
    const cap = captureEmitter();
    const { auth } = makeBareAuth({ emit: cap.emit });

    // The default velocity rule caps each watched path at 30/min. `/sign-up/email`
    // is watched by velocity (but NOT by credential-stuffing), so a burst of
    // distinct sign-ups isolates the velocity axis. Each request succeeds until
    // the per-IP counter exceeds 30, at which point the BEFORE hook challenges.
    let challenged = false;
    for (let i = 0; i < 32; i++) {
      try {
        await auth.api.signUpEmail({
          body: {
            email: `burst-${i}@example.com`,
            password: "Correct-Password-1!",
            name: "U",
          },
        });
      } catch (error) {
        if (
          (error as { body?: { code?: string } })?.body?.code ===
          "CHALLENGE_REQUIRED"
        ) {
          challenged = true;
          break;
        }
      }
    }

    expect(challenged).toBe(true);
    expect(
      cap.events.some((e) => e.eventName === "security_velocity_exceeded"),
    ).toBe(true);
  });

  it("detectors:[] opts out — no challenge even past the burst", async () => {
    const cap = captureEmitter();
    const db = freshDb();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      plugins: [
        sentinel({ store: memoryStore(), detectors: [], emit: cap.emit }),
      ],
    });
    await auth.api.signUpEmail({
      body: {
        email: "calm@example.com",
        password: "Correct-Password-1!",
        name: "U",
      },
    });

    for (let i = 0; i < 15; i++) {
      await expect(
        auth.api.signInEmail({
          body: { email: "calm@example.com", password: "Wrong-Password-9!" },
        }),
      ).rejects.toBeTruthy();
    }

    expect(cap.events).toHaveLength(0);
  });
});
