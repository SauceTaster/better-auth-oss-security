import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import { credentialStuffingDetector } from "../src/detectors/credential-stuffing";
import {
  type IpReputation,
  suspiciousIpDetector,
} from "../src/detectors/reputation";
import { velocityDetector } from "../src/detectors/velocity";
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

/** A datacenter (hosting-provider) IP — scores 40 alone, below the 60 block band. */
const DC_IP = "198.51.100.30";
/** A clean residential IP. */
const CLEAN_IP = "203.0.113.30";

const REPUTATION: Record<string, IpReputation> = {
  [DC_IP]: { datacenter: true, asn: 14618, org: "AmazonAWS" },
  [CLEAN_IP]: { datacenter: false },
};

const SECRET = "test-secret-test-secret-test-secret";

describe("cross-detector risk-flag corroboration (end-to-end)", () => {
  it("a credential-stuffing burst on a datacenter IP later blocks via suspicious-IP corroboration", async () => {
    const cap = captureEmitter();
    const store = memoryStore();
    const db = freshDb();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: SECRET,
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      plugins: [
        sentinel({
          store,
          detectors: [
            // A datacenter IP alone scores 40 (< 60 block band). Only once a
            // SECOND signal (the stuffing risk flag) corroborates does it block.
            suspiciousIpDetector({
              reputation: (ip) => REPUTATION[ip] ?? null,
            }),
            // Trip the IP axis quickly; keep the email axis out of the way so
            // distinct victim accounts don't trip it independently.
            credentialStuffingDetector({
              ipThreshold: 3,
              emailThreshold: 1_000,
              action: "challenge",
            }),
          ],
          emit: cap.emit,
        }),
      ],
    });

    await auth.api.signUpEmail({
      body: {
        email: "victim@example.com",
        password: "Correct-Password-1!",
        name: "V",
      },
    });

    // Sanity: before any stuffing, the datacenter IP is NOT blocked (40 < 60).
    const okBefore = await auth.api.signInEmail({
      body: { email: "victim@example.com", password: "Correct-Password-1!" },
      headers: fromIp(DC_IP),
    });
    expect(okBefore.user.email).toBe("victim@example.com");
    expect(
      cap.events.some((e) => e.eventName === "security_suspicious_ip"),
    ).toBe(false);

    // A stuffing burst from the datacenter IP: bad-credential sign-ins across
    // distinct accounts. The IP axis trips at ipThreshold(3) and raises the
    // cross-detector IP risk flag.
    for (let i = 0; i < 3; i++) {
      await expect(
        auth.api.signInEmail({
          body: {
            email: `victim${i}@example.com`,
            password: "Wrong-Password-9!",
          },
          headers: fromIp(DC_IP),
        }),
      ).rejects.toBeTruthy();
    }

    // The next sign-in from that datacenter IP is now BLOCKED by suspicious-IP:
    // datacenter(40) + corroboration(50) = 90 ≥ 60, before the credential check.
    await expect(
      auth.api.signInEmail({
        body: { email: "victim@example.com", password: "Correct-Password-1!" },
        headers: fromIp(DC_IP),
      }),
    ).rejects.toMatchObject({
      status: "FORBIDDEN",
      body: { code: "SUSPICIOUS_IP" },
    });

    const suspicious = cap.events.find(
      (e) => e.eventName === "security_suspicious_ip",
    );
    expect(suspicious).toBeTruthy();
    expect(suspicious?.metadata?.signals).toContain("datacenter");
    expect(suspicious?.metadata?.signals).toContain("corroborated");

    // A clean residential IP that never stuffed is unaffected.
    const okClean = await auth.api.signInEmail({
      body: { email: "victim@example.com", password: "Correct-Password-1!" },
      headers: fromIp(CLEAN_IP),
    });
    expect(okClean.user.email).toBe("victim@example.com");
  });

  it("a velocity burst on a datacenter IP later blocks via suspicious-IP corroboration", async () => {
    const cap = captureEmitter();
    const store = memoryStore();
    const db = freshDb();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: SECRET,
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      plugins: [
        sentinel({
          store,
          detectors: [
            // suspicious-ip watches /sign-in/email (its default) — distinct from
            // the velocity burst path, so it doesn't run on the burst requests.
            suspiciousIpDetector({
              reputation: (ip) => REPUTATION[ip] ?? null,
              paths: ["/sign-in/email"],
            }),
            // Burst on /sign-up/email so the suspicious-ip path (/sign-in/email)
            // is distinct from the burst path.
            velocityDetector({
              rules: [
                {
                  pathMatcher: (p) => p === "/sign-up/email",
                  window: 60,
                  max: 2,
                },
              ],
              action: "block",
            }),
          ],
          emit: cap.emit,
        }),
      ],
    });

    await auth.api.signUpEmail({
      body: {
        email: "target@example.com",
        password: "Correct-Password-1!",
        name: "T",
      },
    });

    // Sanity: the datacenter IP signs in fine before any burst.
    const okBefore = await auth.api.signInEmail({
      body: { email: "target@example.com", password: "Correct-Password-1!" },
      headers: fromIp(DC_IP),
    });
    expect(okBefore.user.email).toBe("target@example.com");

    // A velocity burst on /sign-up/email from the datacenter IP. The third
    // request trips the rule (max 2) and raises the IP risk flag. (The sign-ups
    // themselves may 422 on a duplicate email — that's fine, the velocity
    // detector counts in the BEFORE hook regardless of outcome.)
    for (let i = 0; i < 2; i++) {
      await auth.api
        .signUpEmail({
          body: {
            email: `burst${i}@example.com`,
            password: "Correct-Password-1!",
            name: "B",
          },
          headers: fromIp(DC_IP),
        })
        .catch(() => undefined);
    }
    await expect(
      auth.api.signUpEmail({
        body: {
          email: "burst2@example.com",
          password: "Correct-Password-1!",
          name: "B",
        },
        headers: fromIp(DC_IP),
      }),
    ).rejects.toMatchObject({ body: { code: "RATE_LIMIT_EXCEEDED" } });

    // Now a sign-in from that IP is blocked by suspicious-IP corroboration.
    await expect(
      auth.api.signInEmail({
        body: { email: "target@example.com", password: "Correct-Password-1!" },
        headers: fromIp(DC_IP),
      }),
    ).rejects.toMatchObject({
      status: "FORBIDDEN",
      body: { code: "SUSPICIOUS_IP" },
    });

    const suspicious = cap.events.find(
      (e) => e.eventName === "security_suspicious_ip",
    );
    expect(suspicious?.metadata?.signals).toContain("corroborated");
  });

  it("raiseRiskFlag:false leaves the datacenter IP un-corroborated (still passes)", async () => {
    const cap = captureEmitter();
    const store = memoryStore();
    const db = freshDb();
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: SECRET,
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      plugins: [
        sentinel({
          store,
          detectors: [
            suspiciousIpDetector({
              reputation: (ip) => REPUTATION[ip] ?? null,
            }),
            credentialStuffingDetector({
              ipThreshold: 3,
              emailThreshold: 1_000,
              action: "challenge",
              raiseRiskFlag: false,
            }),
          ],
          emit: cap.emit,
        }),
      ],
    });

    await auth.api.signUpEmail({
      body: {
        email: "victim@example.com",
        password: "Correct-Password-1!",
        name: "V",
      },
    });

    for (let i = 0; i < 4; i++) {
      await expect(
        auth.api.signInEmail({
          body: {
            email: `victim${i}@example.com`,
            password: "Wrong-Password-9!",
          },
          headers: fromIp(DC_IP),
        }),
      ).rejects.toBeTruthy();
    }

    // With flagging disabled, no cross-detector IP risk flag was ever written —
    // so suspicious-IP only ever sees datacenter(40) < 60 and never blocks. We
    // assert the flag directly rather than re-signing-in from DC_IP, because
    // credential-stuffing's own IP axis has tripped and would challenge that IP
    // independently of corroboration.
    const { readRiskFlag } = await import("../src/store/risk");
    expect(await readRiskFlag(store, "ip", DC_IP, SECRET)).toBeNull();
    expect(
      cap.events.some((e) => e.eventName === "security_suspicious_ip"),
    ).toBe(false);
  });
});
