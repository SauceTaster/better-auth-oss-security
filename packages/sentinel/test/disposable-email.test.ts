import type { GenericEndpointContext } from "better-auth";
import { describe, expect, it } from "vitest";
import { disposableEmailDetector } from "../src/detectors/disposable-email";
import { memoryStore } from "../src/store/memory";
import type { DetectorContext } from "../src/types";

/** Build a minimal {@link DetectorContext} carrying an email body. */
function ctx(opts: {
  email?: string | null;
  newEmail?: string | null;
  path?: string;
}): DetectorContext {
  const body: Record<string, unknown> = {};
  if (opts.email !== undefined && opts.email !== null) body.email = opts.email;
  if (opts.newEmail !== undefined && opts.newEmail !== null)
    body.newEmail = opts.newEmail;
  const request = { body } as unknown as GenericEndpointContext;
  return {
    request,
    ipAddress: "203.0.113.7",
    userAgent: "vitest",
    visitorId: null,
    path: opts.path ?? "/sign-up/email",
    store: memoryStore(),
    now: () => new Date("2026-01-01T00:00:00Z"),
  };
}

describe("disposableEmailDetector", () => {
  it("matches sign-up and change-email by default, nothing else", () => {
    const d = disposableEmailDetector();
    expect(d.matches("/sign-up/email")).toBe(true);
    expect(d.matches("/change-email")).toBe(true);
    expect(d.matches("/sign-in/email")).toBe(false);
  });

  it("blocks a known disposable domain with security_free_trial_abuse", async () => {
    const d = disposableEmailDetector();
    const result = await d.detect(ctx({ email: "burner@mailinator.com" }));
    expect(result?.action).toBe("block");
    expect(result?.event).toBe("security_free_trial_abuse");
    expect(result?.code).toBe("BLOCKED_BY_RULE");
    expect(result?.metadata?.domain).toBe("mailinator.com");
  });

  it("abstains for an ordinary domain", async () => {
    const d = disposableEmailDetector();
    expect(
      await d.detect(ctx({ email: "real.person@company.com" })),
    ).toBeNull();
  });

  it("collapses the googlemail alias before checking (not disposable)", async () => {
    const d = disposableEmailDetector();
    expect(await d.detect(ctx({ email: "user@googlemail.com" }))).toBeNull();
  });

  it("matches a wildcard parent domain via parent-walk", async () => {
    const d = disposableEmailDetector();
    // `*.mailinator.com` should catch an arbitrary subdomain.
    const result = await d.detect(
      ctx({ email: "x@reallyrandom.mailinator.com" }),
    );
    expect(result?.metadata?.domain).toBe("reallyrandom.mailinator.com");
    expect(result?.event).toBe("security_free_trial_abuse");
  });

  it("is case-insensitive on the domain", async () => {
    const d = disposableEmailDetector();
    expect((await d.detect(ctx({ email: "B@MailInator.COM" })))?.action).toBe(
      "block",
    );
  });

  it("reads body.newEmail on the change-email path", async () => {
    const d = disposableEmailDetector();
    const result = await d.detect(
      ctx({ newEmail: "burner@yopmail.com", path: "/change-email" }),
    );
    expect(result?.metadata?.domain).toBe("yopmail.com");
  });

  it("honours an allow-list override (allow wins over deny)", async () => {
    const d = disposableEmailDetector({ allow: ["mailinator.com"] });
    expect(await d.detect(ctx({ email: "ok@mailinator.com" }))).toBeNull();
  });

  it("an allow wildcard exempts a whole disposable family", async () => {
    const d = disposableEmailDetector({ allow: ["*.mailinator.com"] });
    expect(await d.detect(ctx({ email: "x@sub.mailinator.com" }))).toBeNull();
    expect(await d.detect(ctx({ email: "x@mailinator.com" }))).toBeNull();
  });

  it("extends the bundled set with extra deny entries", async () => {
    const d = disposableEmailDetector({ deny: ["evil-corp.test"] });
    // The custom deny domain trips...
    expect((await d.detect(ctx({ email: "a@evil-corp.test" })))?.action).toBe(
      "block",
    );
    // ...and the bundled defaults still apply.
    expect((await d.detect(ctx({ email: "a@mailinator.com" })))?.action).toBe(
      "block",
    );
  });

  it("replaces the deny-set entirely with a custom domains list", async () => {
    const d = disposableEmailDetector({ domains: ["only-this.test"] });
    // mailinator is no longer denied because we replaced the base set.
    expect(await d.detect(ctx({ email: "a@mailinator.com" }))).toBeNull();
    expect((await d.detect(ctx({ email: "a@only-this.test" })))?.action).toBe(
      "block",
    );
  });

  it("can challenge instead of block", async () => {
    const d = disposableEmailDetector({ action: "challenge" });
    const result = await d.detect(ctx({ email: "a@mailinator.com" }));
    expect(result?.action).toBe("challenge");
    expect(result?.code).toBe("CHALLENGE_REQUIRED");
  });

  it("abstains when no email is present in the body", async () => {
    const d = disposableEmailDetector();
    expect(await d.detect(ctx({}))).toBeNull();
  });

  it("abstains for an unparseable email value", async () => {
    const d = disposableEmailDetector();
    expect(await d.detect(ctx({ email: "not-an-email" }))).toBeNull();
  });
});
