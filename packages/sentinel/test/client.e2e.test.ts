import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { createAuthClient } from "better-auth/client";
import { beforeEach, describe, expect, it } from "vitest";
import { sentinelClient } from "../src/client";
import { sentinel } from "../src/plugin";
import { memoryStore } from "../src/store/memory";
import type { Detector, DetectorContext } from "../src/types";

/** Memory adapter throws on reads of unseeded models, so seed the standard tables. */
function freshDb(): Record<string, unknown[]> {
  return { user: [], session: [], account: [], verification: [] };
}

const SECRET = "test-secret-test-secret-test-secret";

/**
 * A detector that challenges `/sign-in/email` until a valid pow-ok token is
 * present, then allows it — exactly the path the client auto-solver must walk.
 * It inspects the raw header off the request context so the test does not depend
 * on the server having already verified the token.
 */
function challengeUntilTokenDetector(): Detector {
  return {
    id: "challenge-until-token",
    matches: (p) => p === "/sign-in/email",
    detect: (dctx: DetectorContext) => {
      const anyCtx = dctx.request as unknown as {
        headers?: Headers;
        request?: Request;
      };
      const token =
        anyCtx.headers?.get("x-sentinel-pow") ??
        anyCtx.request?.headers?.get("x-sentinel-pow") ??
        null;
      if (token) return null;
      return {
        action: "challenge",
        event: "security_velocity_exceeded",
        reason: "challenge-until-token (test)",
      };
    },
  };
}

/** A detector that records every visitor id it observes, for fingerprint assertions. */
function visitorRecorderDetector(seen: Array<string | null>): Detector {
  return {
    id: "visitor-recorder",
    matches: (p) => p === "/sign-in/email",
    detect: (dctx: DetectorContext) => {
      seen.push(dctx.visitorId ?? null);
      return null;
    },
  };
}

function makeAuth(detectors: Detector[], opts: { fingerprint?: boolean } = {}) {
  const db = freshDb();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: SECRET,
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [
      sentinel({
        store: memoryStore(),
        // Low difficulty so the in-test solver is fast.
        challengeDifficulty: 8,
        detectors,
        // The client-side fingerprint header (getVisitorId / fingerprint:false)
        // is only honoured as the detector's visitor id when the *server*
        // fingerprint is OFF; with it on, the server-signed id wins. These
        // client-behaviour tests opt out of server fingerprinting so the raw
        // client header reaches the detector unchanged.
        ...(opts.fingerprint === undefined
          ? {}
          : { fingerprint: opts.fingerprint }),
      }),
    ],
  });
  const customFetchImpl = (url: string | URL | Request, init?: RequestInit) =>
    auth.handler(new Request(url as string, init));
  return { auth, customFetchImpl };
}

function makeClient(
  customFetchImpl: (
    url: string | URL | Request,
    init?: RequestInit,
  ) => Promise<Response>,
  plugin = sentinelClient(),
) {
  return createAuthClient({
    baseURL: "http://localhost:3000/api/auth",
    fetchOptions: { customFetchImpl: customFetchImpl as never },
    plugins: [plugin],
  });
}

async function seedUser(
  auth: ReturnType<typeof makeAuth>["auth"],
  email: string,
) {
  await auth.api.signUpEmail({
    body: { email, password: "Password123!", name: "User" },
  });
}

describe("sentinelClient (end-to-end)", () => {
  beforeEach(() => {
    // Each test starts from a clean visitor-id (no DOM localStorage in node).
    (globalThis as { localStorage?: Storage }).localStorage = undefined;
  });

  it("attaches a stable X-Visitor-Id header on every request", async () => {
    const seen: Array<string | null> = [];
    const { auth, customFetchImpl } = makeAuth(
      [visitorRecorderDetector(seen)],
      { fingerprint: false },
    );
    await seedUser(auth, "user@example.com");
    const client = makeClient(customFetchImpl);

    await client.signIn.email({
      email: "user@example.com",
      password: "Password123!",
    });
    await client.signIn.email({
      email: "user@example.com",
      password: "Password123!",
    });

    expect(seen).toHaveLength(2);
    expect(seen[0]).toBeTruthy();
    // The id is stable across requests from the same client instance.
    expect(seen[1]).toBe(seen[0]);
  });

  it("auto-solves a CHALLENGE_REQUIRED 403 and transparently retries the request", async () => {
    const { auth, customFetchImpl } = makeAuth([challengeUntilTokenDetector()]);
    await seedUser(auth, "user@example.com");
    const client = makeClient(customFetchImpl);

    // The first response is a 403 CHALLENGE_REQUIRED; the client solves the PoW
    // and replays the request, so the caller observes a successful sign-in.
    const result = await client.signIn.email({
      email: "user@example.com",
      password: "Password123!",
    });

    expect(result.error).toBeNull();
    expect(result.data?.user.email).toBe("user@example.com");
  });

  it("surfaces the 403 unchanged when auto-solve is disabled", async () => {
    const { auth, customFetchImpl } = makeAuth([challengeUntilTokenDetector()]);
    await seedUser(auth, "user@example.com");
    const client = makeClient(
      customFetchImpl,
      sentinelClient({ autoSolveChallenge: false }),
    );

    const result = await client.signIn.email({
      email: "user@example.com",
      password: "Password123!",
    });

    expect(result.data).toBeNull();
    expect(result.error?.status).toBe(403);
    expect(result.error?.code).toBe("CHALLENGE_REQUIRED");
  });

  it("does not attach a visitor id when fingerprint is disabled", async () => {
    const seen: Array<string | null> = [];
    const { auth, customFetchImpl } = makeAuth(
      [visitorRecorderDetector(seen)],
      { fingerprint: false },
    );
    await seedUser(auth, "user@example.com");
    const client = makeClient(
      customFetchImpl,
      sentinelClient({ fingerprint: false }),
    );

    await client.signIn.email({
      email: "user@example.com",
      password: "Password123!",
    });

    expect(seen).toEqual([null]);
  });

  it("uses an explicit getVisitorId override", async () => {
    const seen: Array<string | null> = [];
    const { auth, customFetchImpl } = makeAuth(
      [visitorRecorderDetector(seen)],
      { fingerprint: false },
    );
    await seedUser(auth, "user@example.com");
    const client = makeClient(
      customFetchImpl,
      sentinelClient({ getVisitorId: () => "fixed-visitor-123" }),
    );

    await client.signIn.email({
      email: "user@example.com",
      password: "Password123!",
    });

    expect(seen).toEqual(["fixed-visitor-123"]);
  });
});
