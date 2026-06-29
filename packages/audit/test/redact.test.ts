import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { applyRedaction, cleartextPiiFields } from "../src/redact";
import type { AuditEvent } from "../src/types";

function baseEvent(): AuditEvent {
  return {
    id: "evt_1",
    eventType: "user_signed_in",
    userId: "user_1",
    organizationId: null,
    identifier: "jane.doe@example.com",
    sessionId: "sess_1",
    actorId: "user_1",
    ipAddress: "203.0.113.7",
    userAgent: "Mozilla/5.0",
    method: "email",
    path: "/sign-in/email",
    status: "success",
    metadata: null,
    createdAt: new Date("2026-01-01T00:00:00Z"),
  };
}

describe("applyRedaction", () => {
  it("returns the event unchanged when no options", () => {
    const e = baseEvent();
    expect(applyRedaction(e, undefined)).toEqual(e);
  });

  it("drops ip and user-agent", () => {
    const out = applyRedaction(baseEvent(), {
      ipAddress: true,
      userAgent: true,
    });
    expect(out.ipAddress).toBeNull();
    expect(out.userAgent).toBeNull();
  });

  it("masks the identifier email", () => {
    const out = applyRedaction(baseEvent(), { identifier: "mask" });
    expect(out.identifier).toBe("j*******@example.com");
  });

  it("hashes the identifier", () => {
    const out = applyRedaction(baseEvent(), { identifier: "hash" });
    expect(out.identifier).toBe(
      createHash("sha256").update("jane.doe@example.com").digest("hex"),
    );
  });

  it("drops the identifier", () => {
    const out = applyRedaction(baseEvent(), { identifier: "drop" });
    expect(out.identifier).toBeNull();
  });

  it("does not mutate the input", () => {
    const e = baseEvent();
    applyRedaction(e, { ipAddress: true, identifier: "drop" });
    expect(e.ipAddress).toBe("203.0.113.7");
    expect(e.identifier).toBe("jane.doe@example.com");
  });

  it("applies a custom redactor last", () => {
    const out = applyRedaction(baseEvent(), {
      custom: (ev) => ({ ...ev, metadata: { redacted: true } }),
    });
    expect(out.metadata).toEqual({ redacted: true });
  });
});

describe("cleartextPiiFields", () => {
  it("reports all three fields cleartext when no redaction is configured", () => {
    expect(cleartextPiiFields(undefined)).toEqual([
      "ipAddress",
      "userAgent",
      "identifier",
    ]);
  });

  it("treats an explicit identifier:keep as cleartext", () => {
    expect(cleartextPiiFields({ identifier: "keep" })).toContain("identifier");
  });

  it("does not report ip/user-agent once dropped", () => {
    expect(cleartextPiiFields({ ipAddress: true, userAgent: true })).toEqual([
      "identifier",
    ]);
  });

  it("does not report the identifier when masked, hashed or dropped", () => {
    for (const mode of ["mask", "hash", "drop"] as const) {
      expect(cleartextPiiFields({ identifier: mode })).not.toContain(
        "identifier",
      );
    }
  });

  it("returns empty when every PII field is redacted", () => {
    expect(
      cleartextPiiFields({
        ipAddress: true,
        userAgent: true,
        identifier: "hash",
      }),
    ).toEqual([]);
  });
});
