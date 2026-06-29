import { createHash } from "node:crypto";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { afterEach, describe, expect, it, vi } from "vitest";
import { compromisedPasswordDetector } from "../src/detectors/compromised-password";
import { sentinel } from "../src/plugin";
import { memoryStore } from "../src/store/memory";
import type { SecurityEvent } from "../src/types";

/** Memory adapter throws on reads of unseeded models, so seed the standard tables. */
function freshDb(): Record<string, unknown[]> {
  return { user: [], session: [], account: [], verification: [] };
}

/**
 * Stub `globalThis.fetch` so HIBP's range endpoint reports `password` as
 * breached. Only the 5-char prefix is sent, so the response carries the
 * remaining 35-char suffix for the local comparison to match.
 */
function mockBreached(password: string, count = 17) {
  const suffix = createHash("sha1")
    .update(password)
    .digest("hex")
    .toUpperCase()
    .slice(5);
  const realFetch = globalThis.fetch;
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url.startsWith("https://api.pwnedpasswords.com/range/")) {
      return new Response(`${suffix}:${count}\n`, { status: 200 });
    }
    return realFetch(input, init);
  });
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
        detectors: [compromisedPasswordDetector()],
        ...(opts.emit ? { emit: opts.emit } : {}),
      }),
    ],
  });
  return { auth, db };
}

describe("compromised-password detector (end-to-end)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("blocks a sign-up with a breached password before the account is created", async () => {
    const breached = "Password123";
    mockBreached(breached, 9001);
    const cap = captureEmitter();
    const { auth, db } = makeAuth({ emit: cap.emit });

    const err = await auth.api
      .signUpEmail({
        body: {
          email: "victim@company.com",
          password: breached,
          name: "Victim",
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
    expect(db.user).toHaveLength(0);

    const event = cap.events.find(
      (e) => e.eventName === "security_compromised_password",
    );
    expect(event).toBeTruthy();
    expect(event?.action).toBe("block");
    expect(event?.detector).toBe("compromised-password");
    expect(event?.metadata?.breachCount).toBe(9001);
  });

  it("allows a sign-up with an uncompromised password", async () => {
    // HIBP returns a prefix range that does not contain this password's suffix.
    const realFetch = globalThis.fetch;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.startsWith("https://api.pwnedpasswords.com/range/")) {
        return new Response("ABCDEFABCDEFABCDEFABCDEFABCDEFABCDE:3\n", {
          status: 200,
        });
      }
      return realFetch(input, init);
    });
    const cap = captureEmitter();
    const { auth, db } = makeAuth({ emit: cap.emit });

    const res = await auth.api.signUpEmail({
      body: {
        email: "real.person@company.com",
        password: `Str0ng!P@ssw0rd-${Date.now()}`,
        name: "Real Person",
      },
    });

    expect(res.user.email).toBe("real.person@company.com");
    expect(db.user).toHaveLength(1);
    expect(
      cap.events.some((e) => e.eventName === "security_compromised_password"),
    ).toBe(false);
  });

  it("fails open: a HIBP outage never blocks sign-up", async () => {
    const realFetch = globalThis.fetch;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.startsWith("https://api.pwnedpasswords.com/range/")) {
        return new Response("upstream down", { status: 503 });
      }
      return realFetch(input, init);
    });
    const { auth, db } = makeAuth();

    const res = await auth.api.signUpEmail({
      body: {
        email: "resilient@company.com",
        password: "Password123",
        name: "Resilient",
      },
    });

    expect(res.user.email).toBe("resilient@company.com");
    expect(db.user).toHaveLength(1);
  });
});
