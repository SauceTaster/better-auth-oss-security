import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import {
  type IpReputation,
  staleAccountDetector,
  suspiciousIpDetector,
} from "../src/detectors/reputation";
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

/** Build a headers bag pinning the request to an IP via x-forwarded-for. */
function fromIp(ip: string): Headers {
  return new Headers({ "x-forwarded-for": ip });
}

/** A public-routable IP standing in for a Tor exit node. */
const TOR_IP = "198.51.100.20";
/** A clean residential IP. */
const CLEAN_IP = "203.0.113.10";

const REPUTATION: Record<string, IpReputation> = {
  [TOR_IP]: { tor: true, asn: 65000, org: "TorExit" },
  [CLEAN_IP]: { datacenter: false },
};

describe("suspicious-ip detector (end-to-end)", () => {
  it("blocks a Tor-exit sign-in before the credential check, permits a clean IP", async () => {
    const cap = captureEmitter();
    const db = freshDb();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      plugins: [
        sentinel({
          store: memoryStore(),
          detectors: [
            suspiciousIpDetector({
              reputation: (ip) => REPUTATION[ip] ?? null,
            }),
          ],
          emit: cap.emit,
        }),
      ],
    });

    await auth.api.signUpEmail({
      body: {
        email: "user@example.com",
        password: "Correct-Password-1!",
        name: "U",
      },
    });

    // From the Tor exit — blocked with the correct password, before the
    // credential check even runs.
    await expect(
      auth.api.signInEmail({
        body: { email: "user@example.com", password: "Correct-Password-1!" },
        headers: fromIp(TOR_IP),
      }),
    ).rejects.toMatchObject({
      status: "FORBIDDEN",
      body: { code: "SUSPICIOUS_IP" },
    });

    const event = cap.events.find(
      (e) => e.eventName === "security_suspicious_ip",
    );
    expect(event).toBeTruthy();
    expect(event?.action).toBe("block");
    expect(event?.metadata?.signals).toContain("tor");

    // From a clean residential IP the sign-in succeeds.
    const ok = await auth.api.signInEmail({
      body: { email: "user@example.com", password: "Correct-Password-1!" },
      headers: fromIp(CLEAN_IP),
    });
    expect(ok.user.email).toBe("user@example.com");
  });

  it("blocks via a CIDR deny-list regardless of reputation", async () => {
    const cap = captureEmitter();
    const db = freshDb();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      plugins: [
        sentinel({
          store: memoryStore(),
          detectors: [suspiciousIpDetector({ denyCidrs: ["198.51.100.0/24"] })],
          emit: cap.emit,
        }),
      ],
    });

    await auth.api.signUpEmail({
      body: {
        email: "user@example.com",
        password: "Correct-Password-1!",
        name: "U",
      },
    });

    await expect(
      auth.api.signInEmail({
        body: { email: "user@example.com", password: "Correct-Password-1!" },
        headers: fromIp("198.51.100.77"),
      }),
    ).rejects.toMatchObject({
      status: "FORBIDDEN",
      body: { code: "SUSPICIOUS_IP" },
    });
    expect(
      cap.events.some((e) => e.eventName === "security_suspicious_ip"),
    ).toBe(true);
  });
});

describe("stale-account detector (end-to-end)", () => {
  it("does NOT step up an uncorroborated dormant re-activation", async () => {
    const cap = captureEmitter();
    const store = memoryStore();
    let t = Date.UTC(2026, 0, 1, 0, 0, 0);
    const db = freshDb();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      plugins: [
        sentinel({
          store,
          now: () => new Date(t),
          detectors: [staleAccountDetector()],
          emit: cap.emit,
        }),
      ],
    });

    await auth.api.signUpEmail({
      body: {
        email: "homebody@example.com",
        password: "Correct-Password-1!",
        name: "H",
      },
    });

    await auth.api.signInEmail({
      body: { email: "homebody@example.com", password: "Correct-Password-1!" },
      headers: fromIp(CLEAN_IP),
    });

    // 200 days dormant, but no second risk signal → benign, no step-up.
    t += 200 * 24 * 60 * 60 * 1000;
    const second = await auth.api.signInEmail({
      body: { email: "homebody@example.com", password: "Correct-Password-1!" },
      headers: fromIp(CLEAN_IP),
    });
    expect(second.user.email).toBe("homebody@example.com");

    const third = await auth.api.signInEmail({
      body: { email: "homebody@example.com", password: "Correct-Password-1!" },
      headers: fromIp(CLEAN_IP),
    });
    expect(third.user.email).toBe("homebody@example.com");
    expect(
      cap.events.some((e) => e.eventName === "security_stale_account"),
    ).toBe(false);
  });

  it("steps up the NEXT login after a flagged dormant re-activation succeeds", async () => {
    const cap = captureEmitter();
    const store = memoryStore();
    let t = Date.UTC(2026, 0, 1, 0, 0, 0);
    const db = freshDb();
    // A datacenter IP that does NOT block on its own (score 40 < 60), but DOES
    // raise the corroboration path once flagged. We pre-flag it so the dormant
    // login lands on an already-risky IP without being blocked first.
    const DC_IP = "203.0.113.55";
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "test-secret-test-secret-test-secret",
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      plugins: [
        sentinel({
          store,
          now: () => new Date(t),
          detectors: [staleAccountDetector()],
          emit: cap.emit,
        }),
      ],
    });

    await auth.api.signUpEmail({
      body: {
        email: "sleeper@example.com",
        password: "Correct-Password-1!",
        name: "S",
      },
    });

    // First sign-in establishes last-seen.
    await auth.api.signInEmail({
      body: { email: "sleeper@example.com", password: "Correct-Password-1!" },
      headers: fromIp(DC_IP),
    });

    // Independently flag the IP (as suspicious-ip / stuffing would have).
    const { flagRisk } = await import("../src/store/risk");
    t += 200 * 24 * 60 * 60 * 1000;
    await flagRisk(
      store,
      "ip",
      DC_IP,
      { reason: "datacenter+corroborated", detector: "suspicious-ip", at: t },
      3600,
      "test-secret-test-secret-test-secret",
    );

    // 200 days later: a dormant re-activation on the flagged IP succeeds, but
    // flags the account for the NEXT attempt.
    const second = await auth.api.signInEmail({
      body: { email: "sleeper@example.com", password: "Correct-Password-1!" },
      headers: fromIp(DC_IP),
    });
    expect(second.user.email).toBe("sleeper@example.com");

    // The next sign-in is now challenged BEFORE the credential check.
    await expect(
      auth.api.signInEmail({
        body: { email: "sleeper@example.com", password: "Correct-Password-1!" },
        headers: fromIp(DC_IP),
      }),
    ).rejects.toMatchObject({
      status: "FORBIDDEN",
      body: { code: "CHALLENGE_REQUIRED" },
    });

    const flagged = cap.events.find(
      (e) => e.eventName === "security_stale_account",
    );
    expect(flagged).toBeTruthy();
    expect(flagged?.detector).toBe("stale-account");
    expect(flagged?.metadata?.idleDays).toBe(200);
    expect(flagged?.metadata?.secondSignal).toBe("ip:suspicious-ip");
  });
});
