import type { GenericEndpointContext } from "better-auth";
import { describe, expect, it } from "vitest";
import {
  type IpReputation,
  type IpReputationLookup,
  staleAccountDetector,
  suspiciousIpDetector,
} from "../src/detectors/reputation";
import { memoryStore } from "../src/store/memory";
import { flagRisk } from "../src/store/risk";
import type { DetectorContext, SentinelStore } from "../src/types";

const SECRET = "test-secret-test-secret-test-secret";

/** Build a minimal {@link DetectorContext}. */
function ctx(opts: {
  ip?: string | null;
  body?: Record<string, unknown>;
  userId?: string | null;
  store?: SentinelStore;
  now?: () => Date;
  path?: string;
}): DetectorContext {
  return {
    request: {
      context: {
        secret: SECRET,
        ...(opts.userId ? { newSession: { user: { id: opts.userId } } } : {}),
      },
      body: opts.body ?? {},
    } as unknown as GenericEndpointContext,
    ipAddress: opts.ip === undefined ? "203.0.113.7" : opts.ip,
    userAgent: null,
    visitorId: null,
    path: opts.path ?? "/sign-in/email",
    store: opts.store ?? memoryStore(),
    now: opts.now ?? (() => new Date("2026-01-01T00:00:00Z")),
  };
}

/** A reputation lookup over a fixed IP→reputation map, abstaining on a miss. */
function rep(map: Record<string, IpReputation>): IpReputationLookup {
  return (ip) => map[ip] ?? null;
}

describe("suspiciousIpDetector", () => {
  it("matches sign-in and sign-up by default", () => {
    const d = suspiciousIpDetector();
    expect(d.matches("/sign-in/email")).toBe(true);
    expect(d.matches("/sign-up/email")).toBe(true);
    expect(d.matches("/get-session")).toBe(false);
  });

  it("abstains with no signals at all", async () => {
    const d = suspiciousIpDetector();
    expect(await d.detect(ctx({ ip: "203.0.113.7" }))).toBeNull();
  });

  it("abstains when there is no IP to place", async () => {
    const d = suspiciousIpDetector({
      denyCidrs: ["10.0.0.0/8"],
    });
    expect(await d.detect(ctx({ ip: null }))).toBeNull();
  });

  it("hard-blocks a CIDR deny-list match before any other signal", async () => {
    const d = suspiciousIpDetector({ denyCidrs: ["198.51.100.0/24"] });
    const result = await d.detect(ctx({ ip: "198.51.100.9" }));
    expect(result?.action).toBe("block");
    expect(result?.code).toBe("SUSPICIOUS_IP");
    expect(result?.event).toBe("security_suspicious_ip");
    expect(result?.score).toBe(100);
    expect(result?.metadata?.signals).toEqual(["deny_cidr"]);
  });

  it("an allow-list CIDR short-circuits the soft signals", async () => {
    const d = suspiciousIpDetector({
      reputation: rep({ "203.0.113.7": { tor: true } }),
      allowCidrs: ["203.0.113.0/24"],
    });
    // Tor alone would otherwise cross blockScore (60), but the allow range wins.
    expect(await d.detect(ctx({ ip: "203.0.113.7" }))).toBeNull();
  });

  it("does NOT block a datacenter IP on its own (below blockScore)", async () => {
    const d = suspiciousIpDetector({
      reputation: rep({ "203.0.113.7": { datacenter: true, asn: 16509 } }),
    });
    // datacenterScore 40 < blockScore 60 → fail-open.
    expect(await d.detect(ctx({ ip: "203.0.113.7" }))).toBeNull();
  });

  it("blocks a Tor exit node on its own", async () => {
    const d = suspiciousIpDetector({
      reputation: rep({ "203.0.113.7": { tor: true } }),
    });
    const result = await d.detect(ctx({ ip: "203.0.113.7" }));
    expect(result?.action).toBe("block");
    expect(result?.metadata?.signals).toContain("tor");
  });

  it("blocks a datacenter IP once it is corroborated by a prior risk flag", async () => {
    const store = memoryStore();
    await flagRisk(
      store,
      "ip",
      "203.0.113.7",
      { reason: "stuffing burst", detector: "credential-stuffing", at: 0 },
      3600,
      SECRET,
    );
    const d = suspiciousIpDetector({
      reputation: rep({ "203.0.113.7": { datacenter: true } }),
    });
    const result = await d.detect(ctx({ ip: "203.0.113.7", store }));
    // 40 (datacenter) + 50 (corroboration) = 90 >= 60.
    expect(result?.action).toBe("block");
    expect(result?.score).toBe(90);
    expect(result?.metadata?.signals).toEqual(["datacenter", "corroborated"]);
    expect(result?.metadata?.corroboratedBy).toBe("credential-stuffing");
  });

  it("raises an IP risk flag when it fires (for cross-detector corroboration)", async () => {
    const store = memoryStore();
    const d = suspiciousIpDetector({
      reputation: rep({ "203.0.113.7": { tor: true } }),
    });
    await d.detect(ctx({ ip: "203.0.113.7", store }));
    // The flag is now readable by another detector via readRiskFlag.
    const { readRiskFlag } = await import("../src/store/risk");
    const flag = await readRiskFlag(store, "ip", "203.0.113.7", SECRET);
    expect(flag?.detector).toBe("suspicious-ip");
  });

  it("can challenge instead of block", async () => {
    const d = suspiciousIpDetector({
      reputation: rep({ "203.0.113.7": { tor: true } }),
      action: "challenge",
    });
    const result = await d.detect(ctx({ ip: "203.0.113.7" }));
    expect(result?.action).toBe("challenge");
    expect(result?.code).toBe("CHALLENGE_REQUIRED");
  });

  it("honours a custom blockScore", async () => {
    const d = suspiciousIpDetector({
      reputation: rep({ "203.0.113.7": { datacenter: true } }),
      blockScore: 40, // now a datacenter alone trips
    });
    const result = await d.detect(ctx({ ip: "203.0.113.7" }));
    expect(result?.action).toBe("block");
  });
});

describe("staleAccountDetector", () => {
  const DAY = 24 * 60 * 60 * 1000;

  it("matches the sign-in paths and nothing else", () => {
    const d = staleAccountDetector();
    expect(d.matches("/sign-in/email")).toBe(true);
    expect(d.matches("/sign-in/social")).toBe(true);
    expect(d.matches("/sign-up/email")).toBe(false);
  });

  it("records a first observation without flagging", async () => {
    const store = memoryStore();
    const d = staleAccountDetector();
    await d.observe!(ctx({ userId: "u1", store }), { status: "success" });
    expect(await d.detect(ctx({ userId: "u1", store }))).toBeNull();
  });

  it("does NOT flag a recently-active account", async () => {
    const store = memoryStore();
    let t = Date.UTC(2026, 0, 1);
    const now = () => new Date(t);
    const d = staleAccountDetector();
    await d.observe!(ctx({ userId: "u1", store, now }), { status: "success" });
    t += 10 * DAY; // back in 10 days — not dormant
    await d.observe!(ctx({ userId: "u1", store, now }), { status: "success" });
    expect(await d.detect(ctx({ userId: "u1", store, now }))).toBeNull();
  });

  it("does NOT flag a dormant account without a second signal", async () => {
    const store = memoryStore();
    let t = Date.UTC(2026, 0, 1);
    const now = () => new Date(t);
    const d = staleAccountDetector();
    await d.observe!(ctx({ userId: "u1", store, now }), { status: "success" });
    t += 200 * DAY; // dormant, but no corroborating risk flag
    await d.observe!(ctx({ userId: "u1", store, now }), { status: "success" });
    expect(await d.detect(ctx({ userId: "u1", store, now }))).toBeNull();
  });

  it("flags a dormant re-activation when the IP is risk-flagged", async () => {
    const store = memoryStore();
    let t = Date.UTC(2026, 0, 1);
    const now = () => new Date(t);
    const d = staleAccountDetector();
    await d.observe!(ctx({ userId: "u1", ip: "203.0.113.7", store, now }), {
      status: "success",
    });
    t += 200 * DAY;
    // A second signal: the IP was flagged by suspicious-ip / stuffing.
    await flagRisk(
      store,
      "ip",
      "203.0.113.7",
      { reason: "tor", detector: "suspicious-ip", at: t },
      3600,
      SECRET,
    );
    await d.observe!(ctx({ userId: "u1", ip: "203.0.113.7", store, now }), {
      status: "success",
    });
    const result = await d.detect(
      ctx({ userId: "u1", ip: "203.0.113.7", store, now }),
    );
    expect(result?.action).toBe("challenge");
    expect(result?.event).toBe("security_stale_account");
    expect(result?.code).toBe("CHALLENGE_REQUIRED");
    expect(result?.metadata?.idleDays).toBe(200);
    expect(result?.metadata?.secondSignal).toBe("ip:suspicious-ip");
  });

  it("flags every dormant re-activation when requireSecondSignal is off", async () => {
    const store = memoryStore();
    let t = Date.UTC(2026, 0, 1);
    const now = () => new Date(t);
    const d = staleAccountDetector({ requireSecondSignal: false });
    await d.observe!(ctx({ userId: "u1", store, now }), { status: "success" });
    t += 200 * DAY;
    await d.observe!(ctx({ userId: "u1", store, now }), { status: "success" });
    const result = await d.detect(ctx({ userId: "u1", store, now }));
    expect(result?.action).toBe("challenge");
    expect(result?.metadata?.secondSignal).toBeNull();
  });

  it("does not observe a failed sign-in", async () => {
    const store = memoryStore();
    const d = staleAccountDetector({ requireSecondSignal: false });
    await d.observe!(ctx({ userId: "u1", store }), { status: "failure" });
    // No last-seen written → the next dormant check has nothing to compare.
    expect(await d.detect(ctx({ userId: "u1", store }))).toBeNull();
  });

  it("can hard-block instead of challenge", async () => {
    const store = memoryStore();
    let t = Date.UTC(2026, 0, 1);
    const now = () => new Date(t);
    const d = staleAccountDetector({
      requireSecondSignal: false,
      action: "block",
    });
    await d.observe!(ctx({ userId: "u1", store, now }), { status: "success" });
    t += 200 * DAY;
    await d.observe!(ctx({ userId: "u1", store, now }), { status: "success" });
    const result = await d.detect(ctx({ userId: "u1", store, now }));
    expect(result?.action).toBe("block");
    expect(result?.code).toBe("STALE_ACCOUNT");
  });

  it("isolates flags per user", async () => {
    const store = memoryStore();
    let t = Date.UTC(2026, 0, 1);
    const now = () => new Date(t);
    const d = staleAccountDetector({ requireSecondSignal: false });
    await d.observe!(ctx({ userId: "u1", store, now }), { status: "success" });
    t += 200 * DAY;
    await d.observe!(ctx({ userId: "u1", store, now }), { status: "success" });
    expect(await d.detect(ctx({ userId: "u1", store, now }))).not.toBeNull();
    expect(await d.detect(ctx({ userId: "u2", store, now }))).toBeNull();
  });
});
