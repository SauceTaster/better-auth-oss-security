import type { GenericEndpointContext } from "better-auth";
import { describe, expect, it, vi } from "vitest";
import {
  aggregate,
  downgradeForLogMode,
  observeDetectors,
  runDetectors,
  selectDetectors,
} from "../src/runner";
import { memoryStore } from "../src/store/memory";
import type { Detector, DetectorContext, DetectorResult } from "../src/types";

/** A minimal detector context for pure-function tests. */
function ctx(path: string): DetectorContext {
  return {
    request: {} as unknown as GenericEndpointContext,
    ipAddress: "203.0.113.7",
    userAgent: "vitest",
    visitorId: null,
    path,
    store: memoryStore(),
    now: () => new Date("2026-01-01T00:00:00Z"),
  };
}

/** Build a detector that always returns `result` for paths it matches. */
function fixedDetector(
  id: string,
  matchPath: string,
  result: DetectorResult | null,
): Detector {
  return {
    id,
    matches: (p) => p === matchPath,
    detect: () => result,
  };
}

const block: DetectorResult = {
  action: "block",
  event: "security_blocked",
  reason: "blocked",
};
const challenge: DetectorResult = {
  action: "challenge",
  event: "security_velocity_exceeded",
  reason: "challenge",
};
const log: DetectorResult = {
  action: "log",
  event: "security_suspicious_ip",
  reason: "log",
};

describe("aggregate", () => {
  it("returns null when there are no results", () => {
    expect(aggregate([])).toBeNull();
  });

  it("picks block over challenge over log regardless of order", () => {
    expect(aggregate([log, challenge, block])?.action).toBe("block");
    expect(aggregate([block, challenge, log])?.action).toBe("block");
    expect(aggregate([log, challenge])?.action).toBe("challenge");
    expect(aggregate([log])?.action).toBe("log");
  });

  it("breaks action ties by higher score", () => {
    const low: DetectorResult = { ...challenge, score: 10, reason: "low" };
    const high: DetectorResult = { ...challenge, score: 90, reason: "high" };
    const decision = aggregate([low, high]);
    expect(decision?.winner.reason).toBe("high");
  });

  it("resolves the default error code from the winning action", () => {
    expect(aggregate([block])?.code).toBe("BLOCKED_BY_RULE");
    expect(aggregate([challenge])?.code).toBe("CHALLENGE_REQUIRED");
  });

  it("honours an explicit code on the winning verdict", () => {
    const geo: DetectorResult = { ...block, code: "GEO_BLOCKED" };
    expect(aggregate([geo])?.code).toBe("GEO_BLOCKED");
  });
});

describe("downgradeForLogMode", () => {
  it("downgrades block/challenge to log but keeps the verdict + event", () => {
    const decision = aggregate([block])!;
    const downgraded = downgradeForLogMode(decision);
    expect(downgraded.action).toBe("log");
    expect(downgraded.event).toBe("security_blocked");
    expect(downgraded.winner).toBe(decision.winner);
  });

  it("is a no-op on an already-log decision", () => {
    const decision = aggregate([log])!;
    expect(downgradeForLogMode(decision)).toBe(decision);
  });
});

describe("selectDetectors", () => {
  it("filters by the matches predicate and preserves order", () => {
    const a = fixedDetector("a", "/sign-in/email", block);
    const b = fixedDetector("b", "/sign-up/email", block);
    const c = fixedDetector("c", "/sign-in/email", log);
    expect(
      selectDetectors([a, b, c], "/sign-in/email").map((d) => d.id),
    ).toEqual(["a", "c"]);
  });

  it("treats a throwing predicate as non-matching", () => {
    const boom: Detector = {
      id: "boom",
      matches: () => {
        throw new Error("predicate failed");
      },
      detect: () => block,
    };
    expect(selectDetectors([boom], "/x")).toHaveLength(0);
  });
});

describe("runDetectors", () => {
  it("runs only matching detectors and aggregates", async () => {
    const a = fixedDetector("a", "/sign-in/email", log);
    const b = fixedDetector("b", "/sign-in/email", block);
    const c = fixedDetector("c", "/other", block);
    const decision = await runDetectors([a, b, c], ctx("/sign-in/email"));
    expect(decision?.action).toBe("block");
    expect(decision?.results).toHaveLength(2);
  });

  it("returns null when every matching detector abstains", async () => {
    const a = fixedDetector("a", "/sign-in/email", null);
    expect(await runDetectors([a], ctx("/sign-in/email"))).toBeNull();
  });

  it("fail-open (default): a throwing detector abstains", async () => {
    const onError = vi.fn();
    const boom: Detector = {
      id: "boom",
      matches: () => true,
      detect: () => {
        throw new Error("dependency down");
      },
    };
    const decision = await runDetectors([boom], ctx("/sign-in/email"), {
      onError,
    });
    expect(decision).toBeNull();
    expect(onError).toHaveBeenCalledWith("boom", expect.any(Error));
  });

  it("fail-closed: a throwing detector yields a synthetic block", async () => {
    const boom: Detector = {
      id: "boom",
      matches: () => true,
      detect: () => {
        throw new Error("dependency down");
      },
    };
    const decision = await runDetectors([boom], ctx("/sign-in/email"), {
      failOpen: false,
    });
    expect(decision?.action).toBe("block");
    expect(decision?.winner.metadata?.detector).toBe("boom");
  });

  it("awaits async detectors", async () => {
    const slow: Detector = {
      id: "slow",
      matches: () => true,
      detect: async () => {
        await Promise.resolve();
        return block;
      },
    };
    expect((await runDetectors([slow], ctx("/x")))?.action).toBe("block");
  });
});

describe("observeDetectors", () => {
  it("invokes observe on matching detectors with the outcome", async () => {
    const seen: Array<{ status: string }> = [];
    const d: Detector = {
      id: "obs",
      matches: () => true,
      detect: () => null,
      observe: (_c, outcome) => {
        seen.push(outcome);
      },
    };
    await observeDetectors([d], ctx("/sign-in/email"), { status: "failure" });
    expect(seen).toEqual([{ status: "failure" }]);
  });

  it("isolates a throwing observe via onError and continues", async () => {
    const onError = vi.fn();
    let secondRan = false;
    const boom: Detector = {
      id: "boom",
      matches: () => true,
      detect: () => null,
      observe: () => {
        throw new Error("observe failed");
      },
    };
    const ok: Detector = {
      id: "ok",
      matches: () => true,
      detect: () => null,
      observe: () => {
        secondRan = true;
      },
    };
    await observeDetectors(
      [boom, ok],
      ctx("/x"),
      { status: "success" },
      onError,
    );
    expect(onError).toHaveBeenCalledWith("boom", expect.any(Error));
    expect(secondRan).toBe(true);
  });
});
