import { SENTINEL_ERROR_CODES, type SentinelErrorCode } from "./error-codes";
import type {
  Decision,
  Detector,
  DetectorContext,
  DetectorResult,
  SecurityAction,
} from "./types";

/**
 * Aggregation precedence for actions: a single `block` beats any number of
 * `challenge`s, which beat any number of `log`s. Higher number wins.
 */
const ACTION_RANK: Record<SecurityAction, number> = {
  log: 0,
  challenge: 1,
  block: 2,
};

/** The default error code for a winning verdict that did not specify one. */
function defaultCodeFor(action: SecurityAction): SentinelErrorCode {
  return action === "challenge" ? "CHALLENGE_REQUIRED" : "BLOCKED_BY_RULE";
}

/**
 * Select the detectors whose `matches(path)` predicate accepts `path`, in their
 * configured order. Exposed for testing and for the plugin's `matcher`.
 */
export function selectDetectors(
  detectors: readonly Detector[],
  path: string,
): Detector[] {
  return detectors.filter((d) => {
    try {
      return d.matches(path);
    } catch {
      // A misbehaving predicate must never break request handling.
      return false;
    }
  });
}

/**
 * Reduce a set of detector results into a single {@link Decision}.
 *
 * The winner is the result with the highest action rank; ties are broken by the
 * higher `score` (then first-wins, preserving detector order). Returns `null`
 * when there are no results (allow, emit nothing).
 *
 * Pure and synchronous — unit-testable without a store or request context.
 */
export function aggregate(results: readonly DetectorResult[]): Decision | null {
  let winner: DetectorResult | undefined;
  for (const result of results) {
    if (!winner) {
      winner = result;
      continue;
    }
    const rank = ACTION_RANK[result.action];
    const winRank = ACTION_RANK[winner.action];
    if (rank > winRank) {
      winner = result;
    } else if (rank === winRank && (result.score ?? 0) > (winner.score ?? 0)) {
      winner = result;
    }
  }
  if (!winner) return null;
  return {
    action: winner.action,
    winner,
    event: winner.event,
    code: winner.code ?? defaultCodeFor(winner.action),
    results: [...results],
  };
}

/**
 * In `"log"` enforcement mode, downgrade a `block`/`challenge` decision to an
 * observe-only `log` while preserving the winning verdict and its event. Used to
 * run sentinel in dry-run / shadow mode without breaking auth.
 */
export function downgradeForLogMode(decision: Decision): Decision {
  if (decision.action === "log") return decision;
  return { ...decision, action: "log" };
}

/**
 * Run every matching detector's `detect()` phase against `ctx`, collect the
 * non-abstaining verdicts, and aggregate them into a single {@link Decision}.
 *
 * Detectors run sequentially (they share a store and order is meaningful). A
 * detector that throws is treated per `failOpen`: when `true` (default) the
 * error is swallowed and the detector abstains; when `false` it surfaces a
 * synthetic `block` verdict so a failing dependency fails closed.
 *
 * @returns the aggregated decision, or `null` when nothing fired (allow).
 */
export async function runDetectors(
  detectors: readonly Detector[],
  ctx: DetectorContext,
  options: {
    failOpen?: boolean;
    onError?: (detectorId: string, error: unknown) => void;
  } = {},
): Promise<Decision | null> {
  const failOpen = options.failOpen ?? true;
  const matching = selectDetectors(detectors, ctx.path);
  const results: DetectorResult[] = [];
  for (const detector of matching) {
    try {
      const result = await detector.detect(ctx);
      if (result) results.push(result);
    } catch (error) {
      options.onError?.(detector.id, error);
      if (!failOpen) {
        results.push({
          action: "block",
          event: "security_blocked",
          reason: `detector "${detector.id}" failed (fail-closed)`,
          code: "BLOCKED_BY_RULE",
          metadata: {
            detector: detector.id,
            error: error instanceof Error ? error.message : String(error),
          },
        });
      }
    }
  }
  return aggregate(results);
}

/**
 * Run the `observe()` phase of every matching detector after the handler has
 * produced an `outcome`. Observe never blocks; each detector's error is isolated
 * and reported via `onError`.
 */
export async function observeDetectors(
  detectors: readonly Detector[],
  ctx: DetectorContext,
  outcome: { status: "success" | "failure" },
  onError?: (detectorId: string, error: unknown) => void,
): Promise<void> {
  const matching = selectDetectors(detectors, ctx.path);
  for (const detector of matching) {
    if (!detector.observe) continue;
    try {
      await detector.observe(ctx, outcome);
    } catch (error) {
      onError?.(detector.id, error);
    }
  }
}

/** The default human-readable message for a resolved error code. */
export function messageForCode(code: SentinelErrorCode): string {
  return SENTINEL_ERROR_CODES[code];
}
