import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import { credentialStuffingDetector } from "../src/detectors/credential-stuffing";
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

function makeAuth(opts: {
  emailThreshold?: number;
  emit?: (e: SecurityEvent) => void;
}) {
  const db = freshDb();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: "test-secret-test-secret-test-secret",
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [
      sentinel({
        // Shared single-instance store so detect() sees what observe() wrote.
        store: memoryStore(),
        detectors: [
          credentialStuffingDetector({
            ipThreshold: 1_000, // keep the IP axis out of the way for this test
            emailThreshold: opts.emailThreshold ?? 3,
            action: "challenge",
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

/** A bad-credential sign-in that the handler rejects (counts as a failure). */
async function badSignIn(
  auth: ReturnType<typeof makeAuth>["auth"],
  email: string,
) {
  await expect(
    auth.api.signInEmail({ body: { email, password: "Wrong-Password-9!" } }),
  ).rejects.toBeTruthy();
}

describe("credential-stuffing detector (end-to-end)", () => {
  it("counts failed sign-ins and challenges once the account threshold trips", async () => {
    const cap = captureEmitter();
    const { auth } = makeAuth({ emailThreshold: 3, emit: cap.emit });
    await seedUser(auth, "victim@example.com");

    // Three bad-credential attempts accrue on the hashed-email axis.
    await badSignIn(auth, "victim@example.com");
    await badSignIn(auth, "victim@example.com");
    await badSignIn(auth, "victim@example.com");

    // The next attempt is challenged in the BEFORE hook, before the credential
    // check — even though these credentials would also be wrong.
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
    expect(event?.detector).toBe("credential-stuffing");
    expect(event?.metadata?.axis).toBe("email");
  });

  it("does not challenge before the threshold is reached", async () => {
    const cap = captureEmitter();
    const { auth } = makeAuth({ emailThreshold: 5, emit: cap.emit });
    await seedUser(auth, "calm@example.com");

    // Two failures (< threshold 5) must NOT produce a stuffing challenge.
    await badSignIn(auth, "calm@example.com");
    await badSignIn(auth, "calm@example.com");

    expect(
      cap.events.some((e) => e.eventName === "security_credential_stuffing"),
    ).toBe(false);
  });

  it("a successful sign-in resets the account streak so the user is not locked out", async () => {
    const cap = captureEmitter();
    const { auth } = makeAuth({ emailThreshold: 3, emit: cap.emit });
    await seedUser(auth, "honest@example.com");

    // Two wrong attempts, then the correct password succeeds and resets the count.
    await badSignIn(auth, "honest@example.com");
    await badSignIn(auth, "honest@example.com");
    const ok = await auth.api.signInEmail({
      body: { email: "honest@example.com", password: "Correct-Password-1!" },
    });
    expect(ok.user.email).toBe("honest@example.com");

    // A subsequent fresh failure starts over — no challenge yet.
    await badSignIn(auth, "honest@example.com");
    expect(
      cap.events.some((e) => e.eventName === "security_credential_stuffing"),
    ).toBe(false);
  });
});
