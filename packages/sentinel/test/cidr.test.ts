import { describe, expect, it } from "vitest";
import { ipInAnyCidr, ipInCidr } from "../src/util/cidr";

describe("ipInCidr (IPv4)", () => {
  it("matches a host inside a /8", () => {
    expect(ipInCidr("10.0.0.5", "10.0.0.0/8")).toBe(true);
    expect(ipInCidr("10.255.255.255", "10.0.0.0/8")).toBe(true);
  });

  it("rejects a host outside the block", () => {
    expect(ipInCidr("203.0.113.1", "10.0.0.0/8")).toBe(false);
    expect(ipInCidr("11.0.0.1", "10.0.0.0/8")).toBe(false);
  });

  it("treats a bare address as a /32 host route", () => {
    expect(ipInCidr("192.168.1.1", "192.168.1.1")).toBe(true);
    expect(ipInCidr("192.168.1.2", "192.168.1.1")).toBe(false);
  });

  it("honours a tight prefix boundary (/24)", () => {
    expect(ipInCidr("192.168.1.42", "192.168.1.0/24")).toBe(true);
    expect(ipInCidr("192.168.2.42", "192.168.1.0/24")).toBe(false);
  });

  it("a /0 matches everything", () => {
    expect(ipInCidr("8.8.8.8", "0.0.0.0/0")).toBe(true);
  });

  it("returns false (never throws) on malformed input", () => {
    expect(ipInCidr("not-an-ip", "10.0.0.0/8")).toBe(false);
    expect(ipInCidr("10.0.0.1", "garbage")).toBe(false);
    expect(ipInCidr("10.0.0.999", "10.0.0.0/8")).toBe(false);
    expect(ipInCidr("10.0.0.1", "10.0.0.0/33")).toBe(false);
  });
});

describe("ipInCidr (IPv6)", () => {
  it("matches a host inside a /32", () => {
    expect(ipInCidr("2001:db8::1", "2001:db8::/32")).toBe(true);
    expect(ipInCidr("2001:db8:ffff::1", "2001:db8::/32")).toBe(true);
  });

  it("rejects a host outside the block", () => {
    expect(ipInCidr("2001:db9::1", "2001:db8::/32")).toBe(false);
  });

  it("handles `::` compression and a full address", () => {
    expect(ipInCidr("::1", "::1/128")).toBe(true);
    expect(ipInCidr("fe80:0:0:0:0:0:0:1", "fe80::/16")).toBe(true);
  });

  it("does not cross-match families", () => {
    expect(ipInCidr("10.0.0.1", "2001:db8::/32")).toBe(false);
    expect(ipInCidr("2001:db8::1", "10.0.0.0/8")).toBe(false);
  });

  it("strips a zone id before matching", () => {
    expect(ipInCidr("fe80::1%eth0", "fe80::/16")).toBe(true);
  });
});

describe("ipInAnyCidr", () => {
  it("matches when any block contains the IP", () => {
    expect(ipInAnyCidr("10.1.2.3", ["192.168.0.0/16", "10.0.0.0/8"])).toBe(
      true,
    );
  });

  it("is false for an empty list or no match", () => {
    expect(ipInAnyCidr("8.8.8.8", [])).toBe(false);
    expect(ipInAnyCidr("8.8.8.8", ["10.0.0.0/8"])).toBe(false);
  });

  it("skips malformed entries without throwing", () => {
    expect(ipInAnyCidr("10.0.0.1", ["bad", "10.0.0.0/8"])).toBe(true);
  });
});
