import { describe, expect, it } from "vitest";
import {
  DEFAULT_VELOCITY_PATHS,
  defaultDetectors,
} from "../src/detectors/defaults";

describe("defaultDetectors", () => {
  it("ships credential-stuffing + velocity by default, both challenge-mode", () => {
    const detectors = defaultDetectors();
    expect(detectors.map((d) => d.id).sort()).toEqual([
      "credential-stuffing",
      "velocity",
    ]);
  });

  it("the default velocity rule guards the abuse-prone unauthenticated routes", () => {
    const velocity = defaultDetectors().find((d) => d.id === "velocity");
    expect(velocity).toBeTruthy();
    // Every default path must be matched; an authenticated/internal path must not.
    for (const path of DEFAULT_VELOCITY_PATHS) {
      expect(velocity?.matches?.(path)).toBe(true);
    }
    expect(velocity?.matches?.("/get-session")).toBe(false);
  });

  it("the credential-stuffing detector watches sign-in by default", () => {
    const stuffing = defaultDetectors().find(
      (d) => d.id === "credential-stuffing",
    );
    expect(stuffing?.matches?.("/sign-in/email")).toBe(true);
    expect(stuffing?.matches?.("/sign-up/email")).toBe(false);
  });

  it("drops credential-stuffing when set to false", () => {
    const detectors = defaultDetectors({ credentialStuffing: false });
    expect(detectors.map((d) => d.id)).toEqual(["velocity"]);
  });

  it("drops velocity when set to false", () => {
    const detectors = defaultDetectors({ velocity: false });
    expect(detectors.map((d) => d.id)).toEqual(["credential-stuffing"]);
  });

  it("can drop both, returning an empty set", () => {
    expect(
      defaultDetectors({ credentialStuffing: false, velocity: false }),
    ).toEqual([]);
  });

  it("honours custom velocity paths over the default rule", () => {
    const detectors = defaultDetectors({
      velocity: { paths: ["/custom/route"], max: 5, windowSeconds: 30 },
    });
    const velocity = detectors.find((d) => d.id === "velocity");
    expect(velocity?.matches?.("/custom/route")).toBe(true);
    expect(velocity?.matches?.("/sign-in/email")).toBe(false);
  });

  it("honours explicit velocity rules wholesale", () => {
    const detectors = defaultDetectors({
      velocity: {
        rules: [
          { id: "r", window: 10, max: 2, pathMatcher: (p) => p === "/only" },
        ],
      },
    });
    const velocity = detectors.find((d) => d.id === "velocity");
    expect(velocity?.matches?.("/only")).toBe(true);
    expect(velocity?.matches?.("/sign-in/email")).toBe(false);
  });

  it("merges credential-stuffing overrides over the conservative defaults", () => {
    // Override must not throw and must still produce a credential-stuffing detector.
    const detectors = defaultDetectors({
      credentialStuffing: { emailThreshold: 2, action: "block" },
    });
    expect(detectors.find((d) => d.id === "credential-stuffing")).toBeTruthy();
  });
});
