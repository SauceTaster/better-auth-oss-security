import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import { POW_TOKEN_HEADER } from "../src/challenge/endpoints";
import {
  type Challenge,
  type Solution,
  solveChallenge,
} from "../src/challenge/pow";
import { sentinel } from "../src/plugin";
import type { Detector, SecurityEvent } from "../src/types";

/** Memory adapter throws on reads of unseeded models, so seed the standard tables. */
function freshDb(): Record<string, unknown[]> {
  return { user: [], session: [], account: [], verification: [] };
}

const SECRET = "test-secret-test-secret-test-secret";

/** A detector that challenges every sign-in, so the pow-ok gate is exercised. */
function alwaysChallengeDetector(): Detector {
  return {
    id: "always-challenge",
    matches: (p) => p === "/sign-in/email",
    detect: () => ({
      action: "challenge",
      event: "security_velocity_exceeded",
      reason: "always-challenge (test)",
    }),
  };
}

function makeAuth(
  opts: { detectors?: Detector[]; emit?: (e: SecurityEvent) => void } = {},
) {
  const db = freshDb();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: SECRET,
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [
      sentinel({
        // Low difficulty so the brute-force solver is fast in CI.
        challengeDifficulty: 8,
        ...(opts.detectors ? { detectors: opts.detectors } : {}),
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
    body: { email, password: "Password123!", name: "User" },
  });
}

/**
 * The `satisfies BetterAuthPlugin` on `sentinel()` widens the plugin's endpoint
 * map, so the typed `auth.api` does not surface the custom sentinel routes. Cast
 * to the concrete endpoint shapes (mirroring the audit package's e2e test, which
 * uses `auth.api as any` for the same reason).
 */
function api(auth: ReturnType<typeof makeAuth>["auth"]): {
  getSentinelChallenge: (args: Record<string, unknown>) => Promise<Challenge>;
  verifySentinelChallenge: (args: {
    body: Solution;
  }) => Promise<{ verified: boolean; token?: string; reason?: string }>;
} {
  return auth.api as unknown as ReturnType<typeof api>;
}

describe("sentinel proof-of-work challenge (end-to-end)", () => {
  it("issues a signed challenge, solves it, and verifies it for a pow-ok token", async () => {
    const { auth } = makeAuth();

    const challenge = await api(auth).getSentinelChallenge({});
    expect(challenge.algorithm).toBe("SHA-256");
    expect(challenge.difficulty).toBe(8);
    expect(challenge.signature).toMatch(/^[0-9a-f]{64}$/);
    expect(challenge.salt).toContain(".");

    const solution = await solveChallenge(challenge);
    const verify = await api(auth).verifySentinelChallenge({ body: solution });
    expect(verify.verified).toBe(true);
    expect(verify.token).toBeTruthy();
  });

  it("rejects a replayed solution (anti-replay consumes the salt once)", async () => {
    const { auth } = makeAuth();
    const challenge = await api(auth).getSentinelChallenge({});
    const solution = await solveChallenge(challenge);

    const first = await api(auth).verifySentinelChallenge({ body: solution });
    expect(first.verified).toBe(true);

    const second = await api(auth).verifySentinelChallenge({ body: solution });
    expect(second.verified).toBe(false);
    expect(second.reason).toBe("replayed");
  });

  it("rejects a forged solution signature at the verify endpoint", async () => {
    const { auth } = makeAuth();
    const challenge = await api(auth).getSentinelChallenge({});
    const solution = await solveChallenge(challenge);
    const forged: Solution = { ...solution, signature: "0".repeat(64) };

    const result = await api(auth).verifySentinelChallenge({ body: forged });
    expect(result.verified).toBe(false);
    expect(result.reason).toBe("bad_signature");
  });

  it("a challenge verdict blocks without a token, and passes with a valid pow-ok token", async () => {
    const { auth } = makeAuth({ detectors: [alwaysChallengeDetector()] });
    await seedUser(auth, "user@example.com");

    // Without a pow-ok token, the always-challenge detector forces a 403.
    await expect(
      auth.api.signInEmail({
        body: { email: "user@example.com", password: "Password123!" },
      }),
    ).rejects.toMatchObject({
      status: "FORBIDDEN",
      body: { code: "CHALLENGE_REQUIRED" },
    });

    // Solve a challenge to obtain a pow-ok token bound to this (anonymous) visitor.
    const challenge = await api(auth).getSentinelChallenge({});
    const solution = await solveChallenge(challenge);
    const verify = await api(auth).verifySentinelChallenge({ body: solution });
    expect(verify.token).toBeTruthy();

    // Presenting the token clears the challenge verdict, so the sign-in proceeds.
    const result = await auth.api.signInEmail({
      body: { email: "user@example.com", password: "Password123!" },
      headers: new Headers({ [POW_TOKEN_HEADER]: verify.token as string }),
    });
    expect(result.user.email).toBe("user@example.com");
  });
});
