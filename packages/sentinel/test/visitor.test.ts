import { describe, expect, it } from "vitest";
import {
  generateVisitorId,
  resolveOrIssueVisitorId,
  signVisitorId,
  VISITOR_ID_COOKIE,
  VISITOR_ID_HEADER,
  verifyVisitorId,
} from "../src/visitor";

const SECRET = "test-secret-test-secret-test-secret";

describe("visitor fingerprint (unit)", () => {
  describe("generateVisitorId", () => {
    it("issues a 128-bit (32 hex char) opaque id", () => {
      const id = generateVisitorId();
      expect(id).toMatch(/^[0-9a-f]{32}$/);
    });

    it("is unique across calls (no collisions in a small sample)", () => {
      const ids = new Set(
        Array.from({ length: 1000 }, () => generateVisitorId()),
      );
      expect(ids.size).toBe(1000);
    });
  });

  describe("signVisitorId / verifyVisitorId", () => {
    it("round-trips a signed id back to its bare value", async () => {
      const id = generateVisitorId();
      const signed = await signVisitorId(id, SECRET);
      expect(signed).toBe(
        `${id}.${(await signVisitorId(id, SECRET)).split(".")[1]}`,
      );
      const result = await verifyVisitorId(signed, SECRET);
      expect(result).toEqual({ ok: true, id });
    });

    it("is deterministic for a given (id, secret)", async () => {
      const id = "deadbeef";
      const a = await signVisitorId(id, SECRET);
      const b = await signVisitorId(id, SECRET);
      expect(a).toBe(b);
    });

    it("rejects a forged id whose signature does not match", async () => {
      const id = generateVisitorId();
      const signed = await signVisitorId(id, SECRET);
      // Tamper with the id while keeping the (now wrong) signature.
      const tampered = `ffffffffffffffffffffffffffffffff.${signed.split(".")[1]}`;
      const result = await verifyVisitorId(tampered, SECRET);
      expect(result).toEqual({ ok: false, reason: "bad_signature" });
    });

    it("rejects a value signed under a different secret", async () => {
      const id = generateVisitorId();
      const signed = await signVisitorId(
        id,
        "another-secret-another-secret-xx",
      );
      const result = await verifyVisitorId(signed, SECRET);
      expect(result).toEqual({ ok: false, reason: "bad_signature" });
    });

    it("rejects malformed values (missing parts / empty / non-string)", async () => {
      expect(await verifyVisitorId("", SECRET)).toEqual({
        ok: false,
        reason: "malformed",
      });
      expect(await verifyVisitorId("noseparator", SECRET)).toEqual({
        ok: false,
        reason: "malformed",
      });
      expect(await verifyVisitorId("a.b.c", SECRET)).toEqual({
        ok: false,
        reason: "malformed",
      });
      expect(await verifyVisitorId(".sig", SECRET)).toEqual({
        ok: false,
        reason: "malformed",
      });
      expect(await verifyVisitorId(null, SECRET)).toEqual({
        ok: false,
        reason: "malformed",
      });
      expect(await verifyVisitorId(undefined, SECRET)).toEqual({
        ok: false,
        reason: "malformed",
      });
    });
  });

  describe("resolveOrIssueVisitorId", () => {
    it("mints a fresh signed id when nothing is presented", async () => {
      const out = await resolveOrIssueVisitorId({
        cookieValue: null,
        headerValue: null,
        secret: SECRET,
      });
      expect(out.issued).toBe(true);
      expect(out.id).toMatch(/^[0-9a-f]{32}$/);
      expect(out.signedValue).toBeDefined();
      // The minted signed value verifies back to the bare id.
      const verified = await verifyVisitorId(out.signedValue!, SECRET);
      expect(verified).toEqual({ ok: true, id: out.id });
    });

    it("trusts a valid cookie value without re-issuing", async () => {
      const id = generateVisitorId();
      const signed = await signVisitorId(id, SECRET);
      const out = await resolveOrIssueVisitorId({
        cookieValue: signed,
        headerValue: null,
        secret: SECRET,
      });
      expect(out).toEqual({ id, issued: false });
      expect(out.signedValue).toBeUndefined();
    });

    it("falls back to the header when no cookie is present", async () => {
      const id = generateVisitorId();
      const signed = await signVisitorId(id, SECRET);
      const out = await resolveOrIssueVisitorId({
        cookieValue: null,
        headerValue: signed,
        secret: SECRET,
      });
      expect(out).toEqual({ id, issued: false });
    });

    it("prefers the cookie over the header", async () => {
      const cookieId = generateVisitorId();
      const headerId = generateVisitorId();
      const out = await resolveOrIssueVisitorId({
        cookieValue: await signVisitorId(cookieId, SECRET),
        headerValue: await signVisitorId(headerId, SECRET),
        secret: SECRET,
      });
      expect(out.id).toBe(cookieId);
      expect(out.issued).toBe(false);
    });

    it("re-issues a fresh id when the presented value is forged", async () => {
      const out = await resolveOrIssueVisitorId({
        cookieValue: "ffffffffffffffffffffffffffffffff.deadbeef",
        headerValue: null,
        secret: SECRET,
      });
      expect(out.issued).toBe(true);
      expect(out.id).not.toBe("ffffffffffffffffffffffffffffffff");
      expect(out.signedValue).toBeDefined();
    });
  });

  it("exposes stable cookie/header names", () => {
    expect(VISITOR_ID_COOKIE).toBe("sentinel.visitor_id");
    expect(VISITOR_ID_HEADER).toBe("x-visitor-id");
  });
});
