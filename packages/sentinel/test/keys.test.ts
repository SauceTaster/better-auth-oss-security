import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { hashSubject, KEY_PREFIX, key } from "../src/store/keys";

describe("key", () => {
  it("namespaces segments under the sentinel prefix", () => {
    expect(key("stuffing", "ip", "abc")).toBe(`${KEY_PREFIX}:stuffing:ip:abc`);
  });

  it("coerces numeric segments", () => {
    expect(key("velocity", 60)).toBe(`${KEY_PREFIX}:velocity:60`);
  });
});

describe("hashSubject", () => {
  it("produces a stable 128-bit hex digest", () => {
    const a = hashSubject("203.0.113.7");
    const b = hashSubject("203.0.113.7");
    expect(a).toBe(b);
    expect(a).toMatch(/^[0-9a-f]{32}$/);
    expect(a).toBe(
      createHash("sha256").update("203.0.113.7").digest("hex").slice(0, 32),
    );
  });

  it("never holds the raw subject", () => {
    expect(hashSubject("jane.doe@example.com")).not.toContain("jane");
  });

  it("buckets anonymous traffic under `unknown`", () => {
    expect(hashSubject(null)).toBe("unknown");
    expect(hashSubject(undefined)).toBe("unknown");
    expect(hashSubject("")).toBe("unknown");
  });

  it("changes the digest when a pepper is mixed in", () => {
    expect(hashSubject("203.0.113.7", "pepper")).not.toBe(
      hashSubject("203.0.113.7"),
    );
    expect(hashSubject("203.0.113.7", "pepper")).toBe(
      hashSubject("203.0.113.7", "pepper"),
    );
  });
});
