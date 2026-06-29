import { describe, expect, it } from "vitest";
import { issueToken, verifyToken } from "../src/challenge/token";

const SECRET = "test-secret-test-secret-test-secret";

describe("pow-ok token", () => {
  it("issues a token that verifies for the same subject within its TTL", async () => {
    const now = 1_000_000;
    const token = await issueToken({
      secret: SECRET,
      subject: "visitor-abc",
      ttlMs: 60_000,
      now,
    });
    expect(token.split(".")).toHaveLength(3);
    const result = await verifyToken(token, {
      secret: SECRET,
      subject: "visitor-abc",
      now: now + 1_000,
    });
    expect(result).toEqual({ ok: true });
  });

  it("rejects a token presented by a different subject", async () => {
    const now = 1_000_000;
    const token = await issueToken({
      secret: SECRET,
      subject: "visitor-abc",
      ttlMs: 60_000,
      now,
    });
    const result = await verifyToken(token, {
      secret: SECRET,
      subject: "visitor-xyz",
      now,
    });
    expect(result).toEqual({ ok: false, reason: "wrong_subject" });
  });

  it("rejects an expired token", async () => {
    const now = 1_000_000;
    const token = await issueToken({
      secret: SECRET,
      subject: "visitor-abc",
      ttlMs: 1_000,
      now,
    });
    const result = await verifyToken(token, {
      secret: SECRET,
      subject: "visitor-abc",
      now: now + 1_001,
    });
    expect(result).toEqual({ ok: false, reason: "expired" });
  });

  it("rejects a token signed under a different secret", async () => {
    const now = 1_000_000;
    const token = await issueToken({
      secret: SECRET,
      subject: "visitor-abc",
      ttlMs: 60_000,
      now,
    });
    const result = await verifyToken(token, {
      secret: "other-secret",
      subject: "visitor-abc",
      now,
    });
    expect(result).toEqual({ ok: false, reason: "bad_signature" });
  });

  it("rejects a tampered subject (signature no longer matches)", async () => {
    const now = 1_000_000;
    const token = await issueToken({
      secret: SECRET,
      subject: "visitor-abc",
      ttlMs: 60_000,
      now,
    });
    const [, expires, signature] = token.split(".");
    const forged = `visitor-evil.${expires}.${signature}`;
    const result = await verifyToken(forged, {
      secret: SECRET,
      subject: "visitor-evil",
      now,
    });
    expect(result).toEqual({ ok: false, reason: "bad_signature" });
  });

  it("rejects a malformed token", async () => {
    const result = await verifyToken("not-a-token", {
      secret: SECRET,
      subject: "x",
      now: 0,
    });
    expect(result).toEqual({ ok: false, reason: "malformed" });
  });
});
