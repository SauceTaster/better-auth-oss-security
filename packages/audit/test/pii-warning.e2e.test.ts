import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import { audit } from "../src/plugin";
import type { AuditOptions } from "../src/types";

/** Memory adapter throws on reads of unseeded models, so seed the standard tables. */
function freshDb(): Record<string, unknown[]> {
  return {
    user: [],
    session: [],
    account: [],
    verification: [],
    auditLog: [],
  };
}

/**
 * Build an auth instance whose Better Auth logger forwards every emitted line
 * (level + message) into `lines`, so a test can assert the one-time PII posture
 * warning fires (or not) on plugin `init()`.
 */
async function initWithLogger(auditOptions: AuditOptions) {
  const lines: Array<{ level: string; message: string }> = [];
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: "test-secret-test-secret-test-secret",
    database: memoryAdapter(freshDb()),
    emailAndPassword: { enabled: true },
    logger: {
      // Capture at the lowest level so warnings are never filtered out.
      level: "debug",
      log: (level, message) => {
        lines.push({ level, message });
      },
    },
    plugins: [audit(auditOptions)],
  });
  // `init()` runs lazily when the auth context is first resolved.
  await auth.$context;
  return lines;
}

const piiWarnings = (lines: Array<{ level: string; message: string }>) =>
  lines.filter((l) => l.message.includes("PII stored in cleartext"));

describe("cleartext-PII startup warning (end-to-end)", () => {
  it("warns once, naming all three fields, when no redaction is configured", async () => {
    const lines = await initWithLogger({});
    const warnings = piiWarnings(lines);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]?.level).toBe("warn");
    expect(warnings[0]?.message).toContain("ipAddress");
    expect(warnings[0]?.message).toContain("userAgent");
    expect(warnings[0]?.message).toContain("identifier");
  });

  it("names only the still-cleartext fields when redaction is partial", async () => {
    const lines = await initWithLogger({
      redact: { ipAddress: true, identifier: "hash" },
    });
    const warnings = piiWarnings(lines);
    expect(warnings).toHaveLength(1);
    // Assert against the field list ("cleartext: <fields>."), not the example
    // remediation text in the message (which mentions ipAddress/identifier).
    const fieldList = warnings[0]?.message.match(/cleartext: ([^.]+)\./)?.[1];
    expect(fieldList).toBe("userAgent");
  });

  it("does not warn when all PII fields are redacted", async () => {
    const lines = await initWithLogger({
      redact: { ipAddress: true, userAgent: true, identifier: "drop" },
    });
    expect(piiWarnings(lines)).toHaveLength(0);
  });

  it("is silenced by warnOnCleartextPII:false even with no redaction", async () => {
    const lines = await initWithLogger({ warnOnCleartextPII: false });
    expect(piiWarnings(lines)).toHaveLength(0);
  });
});
