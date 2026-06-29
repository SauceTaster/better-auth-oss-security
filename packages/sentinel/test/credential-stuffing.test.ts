import type { GenericEndpointContext } from "better-auth";
import { describe, expect, it } from "vitest";
import { credentialStuffingDetector } from "../src/detectors/credential-stuffing";
import { memoryStore } from "../src/store/memory";
import { readRiskFlag } from "../src/store/risk";
import type { DetectorContext, SentinelStore } from "../src/types";

const SECRET = "test-secret-test-secret-test-secret";

/**
 * Build a minimal {@link DetectorContext} whose request carries an email body
 * and the server secret, with an injectable store + clock — exactly what the
 * detector reads. Pure-function testable, no betterAuth instance required.
 */
function ctx(opts: {
  ip?: string | null;
  email?: string | null;
  store: SentinelStore;
  now: () => Date;
  path?: string;
}): DetectorContext {
  const request = {
    context: { secret: SECRET },
    ...(opts.email !== null
      ? { body: { email: opts.email ?? "a@example.com" } }
      : {}),
  } as unknown as GenericEndpointContext;
  return {
    request,
    ipAddress: opts.ip === undefined ? "203.0.113.7" : opts.ip,
    userAgent: "vitest",
    visitorId: null,
    path: opts.path ?? "/sign-in/email",
    store: opts.store,
    now: opts.now,
  };
}

describe("credentialStuffingDetector", () => {
  it("matches the default sign-in paths and nothing else", () => {
    const d = credentialStuffingDetector();
    expect(d.matches("/sign-in/email")).toBe(true);
    expect(d.matches("/sign-in/username")).toBe(true);
    expect(d.matches("/sign-up/email")).toBe(false);
    expect(d.matches("/sign-in/social")).toBe(false);
  });

  it("abstains while failure counts are below both thresholds", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = credentialStuffingDetector({ ipThreshold: 5, emailThreshold: 3 });
    const c = ctx({ store, now, email: "victim@example.com" });

    await d.observe!(c, { status: "failure" });
    await d.observe!(c, { status: "failure" });
    // 2 failures < emailThreshold(3) and < ipThreshold(5).
    expect(await d.detect(c)).toBeNull();
  });

  it("trips on the email axis once the account failure threshold is reached", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = credentialStuffingDetector({
      ipThreshold: 100,
      emailThreshold: 3,
      action: "challenge",
    });
    const c = ctx({ store, now, email: "victim@example.com" });

    for (let i = 0; i < 3; i++) await d.observe!(c, { status: "failure" });

    const result = await d.detect(c);
    expect(result?.action).toBe("challenge");
    expect(result?.event).toBe("security_credential_stuffing");
    expect(result?.code).toBe("CHALLENGE_REQUIRED");
    expect(result?.metadata?.axis).toBe("email");
    expect(result?.metadata?.emailFailures).toBe(3);
  });

  it("trips on the IP axis for distributed stuffing across many accounts", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = credentialStuffingDetector({
      ipThreshold: 4,
      emailThreshold: 100,
    });

    // Same IP, a different account each time — no single email trips, the IP does.
    for (let i = 0; i < 4; i++) {
      await d.observe!(ctx({ store, now, email: `acct${i}@example.com` }), {
        status: "failure",
      });
    }

    const probe = ctx({ store, now, email: "fresh@example.com" });
    const result = await d.detect(probe);
    expect(result?.metadata?.axis).toBe("ip");
    expect(result?.metadata?.ipFailures).toBe(4);
  });

  it("can block instead of challenge when configured", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = credentialStuffingDetector({
      emailThreshold: 2,
      action: "block",
    });
    const c = ctx({ store, now, email: "victim@example.com" });

    await d.observe!(c, { status: "failure" });
    await d.observe!(c, { status: "failure" });

    const result = await d.detect(c);
    expect(result?.action).toBe("block");
    expect(result?.code).toBe("BLOCKED_BY_RULE");
  });

  it("resets the account counter on a successful login (honest user)", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = credentialStuffingDetector({
      ipThreshold: 100,
      emailThreshold: 3,
    });
    const c = ctx({ store, now, email: "honest@example.com" });

    await d.observe!(c, { status: "failure" });
    await d.observe!(c, { status: "failure" });
    await d.observe!(c, { status: "success" }); // mistyped twice, then succeeded

    // Counter cleared — the next failure starts a fresh streak, no trip.
    await d.observe!(c, { status: "failure" });
    expect(await d.detect(c)).toBeNull();
  });

  it("does NOT reset the IP counter on a successful login", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = credentialStuffingDetector({
      ipThreshold: 3,
      emailThreshold: 100,
    });

    // Two failures from this IP against two accounts.
    await d.observe!(ctx({ store, now, email: "a@example.com" }), {
      status: "failure",
    });
    await d.observe!(ctx({ store, now, email: "b@example.com" }), {
      status: "failure",
    });
    // A success from the same IP on a third account.
    await d.observe!(ctx({ store, now, email: "c@example.com" }), {
      status: "success",
    });
    // One more failure tips the IP axis to its threshold of 3.
    await d.observe!(ctx({ store, now, email: "d@example.com" }), {
      status: "failure",
    });

    const probe = ctx({ store, now, email: "e@example.com" });
    const result = await d.detect(probe);
    expect(result?.metadata?.axis).toBe("ip");
    expect(result?.metadata?.ipFailures).toBe(3);
  });

  it("expires the fixed window: counts reset after windowSeconds", async () => {
    let nowMs = Date.parse("2026-01-01T00:00:00Z");
    const now = () => new Date(nowMs);
    const store = memoryStore({ now: () => nowMs });
    const d = credentialStuffingDetector({
      emailThreshold: 2,
      windowSeconds: 60,
    });
    const c = ctx({ store, now, email: "victim@example.com" });

    await d.observe!(c, { status: "failure" });
    await d.observe!(c, { status: "failure" });
    expect((await d.detect(c))?.action).toBe("challenge");

    // Advance past the window; the fixed-window counter has expired.
    nowMs += 61_000;
    expect(await d.detect(c)).toBeNull();
  });

  it("skips the email axis when no identifier is present in the body", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = credentialStuffingDetector({
      ipThreshold: 100,
      emailThreshold: 1,
    });
    const c = ctx({ store, now, email: null });

    await d.observe!(c, { status: "failure" });
    // No email → email axis never accrues, IP axis far from its threshold.
    expect(await d.detect(c)).toBeNull();
  });

  it("normalizes the identifier (case/whitespace) so the same account collapses", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = credentialStuffingDetector({
      ipThreshold: 100,
      emailThreshold: 2,
    });

    await d.observe!(ctx({ store, now, email: "Victim@Example.com" }), {
      status: "failure",
    });
    await d.observe!(ctx({ store, now, email: "  victim@example.com " }), {
      status: "failure",
    });

    // Both failures collapse onto one account key → threshold(2) reached.
    const probe = ctx({ store, now, email: "victim@example.com" });
    expect((await d.detect(probe))?.metadata?.axis).toBe("email");
  });

  it("collapses Gmail dot/+tag spellings of one account onto a single counter", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = credentialStuffingDetector({
      ipThreshold: 100,
      emailThreshold: 2,
    });

    // Two textual spellings of the SAME Gmail mailbox: dotted local-part with a
    // `+tag` vs. the bare canonical form. Each is one failure; if they keyed
    // distinct counters neither would reach the threshold of 2.
    await d.observe!(ctx({ store, now, email: "John.Doe+a@gmail.com" }), {
      status: "failure",
    });
    await d.observe!(ctx({ store, now, email: "johndoe@gmail.com" }), {
      status: "failure",
    });

    // Both collapse onto one normalized account key → email axis trips at 2.
    const probe = ctx({ store, now, email: "johndoe@gmail.com" });
    const result = await d.detect(probe);
    expect(result?.metadata?.axis).toBe("email");
    expect(result?.metadata?.emailFailures).toBe(2);
  });

  it("score scales with how far past threshold the worse axis is", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = credentialStuffingDetector({
      ipThreshold: 100,
      emailThreshold: 2,
    });
    const c = ctx({ store, now, email: "victim@example.com" });

    await d.observe!(c, { status: "failure" });
    await d.observe!(c, { status: "failure" });
    const atThreshold = await d.detect(c);
    expect(atThreshold?.score).toBe(50);

    await d.observe!(c, { status: "failure" });
    await d.observe!(c, { status: "failure" });
    const wellOver = await d.detect(c); // 4 failures vs threshold 2 → 100% over
    expect(wellOver?.score).toBeGreaterThan(atThreshold!.score!);
  });

  it("raises a cross-detector ip risk flag once the IP axis trips", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const ip = "198.51.100.9";
    const d = credentialStuffingDetector({
      ipThreshold: 3,
      emailThreshold: 99,
    });

    // Below the IP threshold: no flag yet (each failure is a distinct account so
    // the email axis never trips, isolating the IP axis).
    await d.observe!(ctx({ store, now, ip, email: "a@x.com" }), {
      status: "failure",
    });
    await d.observe!(ctx({ store, now, ip, email: "b@x.com" }), {
      status: "failure",
    });
    expect(await readRiskFlag(store, "ip", ip, SECRET)).toBeNull();

    // Third failure crosses ipThreshold(3) → flag raised.
    await d.observe!(ctx({ store, now, ip, email: "c@x.com" }), {
      status: "failure",
    });
    const flag = await readRiskFlag(store, "ip", ip, SECRET);
    expect(flag).not.toBeNull();
    expect(flag?.detector).toBe("credential-stuffing");
    expect(flag?.reason).toContain("ip failure threshold exceeded");
  });

  it("does not raise a risk flag when raiseRiskFlag:false", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const ip = "198.51.100.10";
    const d = credentialStuffingDetector({
      ipThreshold: 2,
      emailThreshold: 99,
      raiseRiskFlag: false,
    });

    await d.observe!(ctx({ store, now, ip, email: "a@x.com" }), {
      status: "failure",
    });
    await d.observe!(ctx({ store, now, ip, email: "b@x.com" }), {
      status: "failure",
    });
    // IP axis is over threshold, but flagging is disabled.
    expect(await readRiskFlag(store, "ip", ip, SECRET)).toBeNull();
  });

  it("does not raise a risk flag when no IP is present", async () => {
    const now = () => new Date("2026-01-01T00:00:00Z");
    const store = memoryStore({ now: () => now().getTime() });
    const d = credentialStuffingDetector({
      ipThreshold: 1,
      emailThreshold: 99,
    });

    await d.observe!(ctx({ store, now, ip: null, email: "a@x.com" }), {
      status: "failure",
    });
    // No IP digest → IP counter never increments, so no flag (and the email
    // axis is far below its threshold). Nothing to corroborate.
    expect(await readRiskFlag(store, "ip", "any", SECRET)).toBeNull();
  });
});
