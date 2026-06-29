import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import { credentialStuffingDetector } from "../src/detectors/credential-stuffing";
import { sentinel } from "../src/plugin";
import { memoryStore } from "../src/store/memory";
import type { Detector, SecurityEvent } from "../src/types";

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

/**
 * A detector that blocks every sign-in (so the before hook always throws) and
 * records each `observe()` outcome it sees into `seen`, so a test can assert
 * whether the blocked request reached the observe phase.
 */
function blockingObserver(seen: Array<{ status: string }>): Detector {
  return {
    id: "blocking-observer",
    matches: (p) => p === "/sign-in/email",
    detect: () => ({
      action: "block",
      event: "security_blocked",
      reason: "always block",
      code: "BLOCKED_BY_RULE",
      metadata: { detector: "blocking-observer" },
    }),
    observe: (_ctx, outcome) => {
      seen.push(outcome);
    },
  };
}

function makeAuth(opts: {
  detectors: Detector[];
  observeOnBlock?: boolean;
  mode?: "enforce" | "log";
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
        store: memoryStore(),
        detectors: opts.detectors,
        ...(opts.observeOnBlock !== undefined
          ? { observeOnBlock: opts.observeOnBlock }
          : {}),
        ...(opts.mode ? { mode: opts.mode } : {}),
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

describe("sentinel observe-on-block (end-to-end)", () => {
  it("runs observe({status:'failure'}) on a blocked pre-auth request by default", async () => {
    const seen: Array<{ status: string }> = [];
    const { auth } = makeAuth({ detectors: [blockingObserver(seen)] });
    await seedUser(auth, "victim@example.com");

    await expect(
      auth.api.signInEmail({
        body: { email: "victim@example.com", password: "Correct-Password-1!" },
      }),
    ).rejects.toMatchObject({ body: { code: "BLOCKED_BY_RULE" } });

    // The before hook threw, so the `after` hook is skipped — yet the detector
    // still observed exactly one failure via the on-block observe pass.
    expect(seen).toEqual([{ status: "failure" }]);
  });

  it("observeOnBlock:false leaves a blocked pre-auth request unobserved", async () => {
    const seen: Array<{ status: string }> = [];
    const { auth } = makeAuth({
      detectors: [blockingObserver(seen)],
      observeOnBlock: false,
    });
    await seedUser(auth, "victim@example.com");

    await expect(
      auth.api.signInEmail({
        body: { email: "victim@example.com", password: "Correct-Password-1!" },
      }),
    ).rejects.toMatchObject({ body: { code: "BLOCKED_BY_RULE" } });

    // With the opt-out, the blocked request is never observed (the after hook
    // is skipped on throw and the on-block pass is disabled).
    expect(seen).toEqual([]);
  });

  it("does not double-observe: a single failure per blocked request", async () => {
    const seen: Array<{ status: string }> = [];
    const { auth } = makeAuth({ detectors: [blockingObserver(seen)] });
    await seedUser(auth, "victim@example.com");

    for (let i = 0; i < 3; i++) {
      await expect(
        auth.api.signInEmail({
          body: {
            email: "victim@example.com",
            password: "Correct-Password-1!",
          },
        }),
      ).rejects.toBeTruthy();
    }

    // Three blocked requests ⇒ exactly three failure observations (the after
    // hook never runs on a throw, so there is no double count).
    expect(seen).toEqual([
      { status: "failure" },
      { status: "failure" },
      { status: "failure" },
    ]);
  });

  it("mode:'log' does not on-block observe (the after hook still runs and sees the real outcome)", async () => {
    const seen: Array<{ status: string }> = [];
    const { auth } = makeAuth({
      detectors: [blockingObserver(seen)],
      mode: "log",
    });
    await seedUser(auth, "passes@example.com");

    // In log mode the block is downgraded — the request proceeds and succeeds,
    // so the normal after hook observes a single success (NOT an on-block failure).
    const ok = await auth.api.signInEmail({
      body: { email: "passes@example.com", password: "Correct-Password-1!" },
    });
    expect(ok.user.email).toBe("passes@example.com");
    expect(seen).toEqual([{ status: "success" }]);
  });

  it("keeps the credential-stuffing counter climbing while it blocks (no aging-out)", async () => {
    // Threshold 3: the 4th attempt is challenged in the before hook. Without
    // on-block observe, that challenged attempt would NOT count, so the counter
    // would plateau at 3 and could age out mid-attack. With it, every blocked
    // attempt still increments the failure count.
    const cap = captureEmitter();
    const { auth } = makeAuth({
      detectors: [
        credentialStuffingDetector({
          ipThreshold: 1_000,
          emailThreshold: 3,
          action: "challenge",
        }),
      ],
      emit: cap.emit,
    });
    await seedUser(auth, "target@example.com");

    const bad = async () =>
      auth.api
        .signInEmail({
          body: { email: "target@example.com", password: "Wrong-Password-9!" },
        })
        .catch(() => {});

    // 3 real failures trip the threshold; 3 more are blocked in the before hook.
    for (let i = 0; i < 6; i++) await bad();

    const stuffing = cap.events.filter(
      (e) => e.eventName === "security_credential_stuffing",
    );
    // The 4th, 5th, 6th attempts each emitted a stuffing event...
    expect(stuffing.length).toBe(3);
    // ...and the reported emailFailures climbs across the blocked attempts
    // (3 → 4 → 5), proving the on-block observe pass kept incrementing the
    // counter rather than letting it plateau at the threshold.
    const counts = stuffing.map((e) => e.metadata?.emailFailures);
    expect(counts).toEqual([3, 4, 5]);
  });
});
