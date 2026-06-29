import { hashSubject, key } from "../store/keys";
import { flagRisk } from "../store/risk";
import type { Detector, DetectorContext, DetectorResult } from "../types";

/** The detector id, used for keys, logging, and the emitted event metadata. */
const DETECTOR_ID = "velocity";

/**
 * A single velocity rule: a fixed-window rate limit applied to every request
 * whose path the {@link VelocityRule.pathMatcher} accepts.
 *
 * The shape mirrors Better Auth's own plugin `rateLimit` field
 * (`{ pathMatcher, window, max }`) 1:1, so the same rule objects can be exposed
 * on the plugin's `rateLimit` field (see {@link velocityRateLimitRules}) and the
 * two rate limiters agree on semantics. `window` is in **seconds**.
 */
export interface VelocityRule {
  /** Predicate selecting which request paths this rule applies to. */
  pathMatcher: (path: string) => boolean;
  /** Fixed-window length in **seconds**. The window does not slide. */
  window: number;
  /** Max requests permitted per visitor within {@link VelocityRule.window}. */
  max: number;
  /**
   * Optional id used in the counter key and emitted metadata so two rules that
   * match the same path keep independent counters. Defaults to the rule's index.
   */
  id?: string;
}

/**
 * Options for {@link velocityDetector}.
 *
 * The detector counts requests per visitor per rule in a fixed window via the
 * store's atomic {@link SentinelStore.increment}, and blocks (HTTP 429,
 * `RATE_LIMIT_EXCEEDED`) once a rule's `max` is exceeded. The visitor key is the
 * hashed IP, optionally salted with the rotating opaque visitor id so two
 * visitors behind one NAT don't share a bucket.
 */
export interface VelocityOptions {
  /**
   * The rate-limit rules, evaluated in order. The first rule whose
   * `pathMatcher` accepts the path AND whose counter is exceeded wins. Required;
   * an empty array makes the detector a no-op.
   */
  rules: VelocityRule[];
  /**
   * The action to take when a rule trips. `block` (default) returns a 429; use
   * `challenge` to require a proof-of-work round-trip instead.
   */
  action?: "block" | "challenge";
  /**
   * Mix the `x-visitor-id` request header into the per-visitor key (in addition
   * to the server-resolved IP) so distinct visitors behind a shared IP get
   * independent buckets.
   *
   * ⚠️ **Default: `false` (security).** The `x-visitor-id` header is supplied by
   * the client and is trivially rotatable, so including it in a *rate-limit* key
   * lets an attacker mint a fresh bucket on every request and bypass the limit
   * entirely. Only enable this if you issue `x-visitor-id` as a server-signed
   * (HMAC) token that a client cannot forge or rotate at will. When in doubt,
   * leave it off and rate-limit on IP alone.
   */
  useVisitorId?: boolean;
  /**
   * When a rule trips, also raise a cross-detector `ip` risk flag in the shared
   * {@link flagRisk} store (TTL = the tripped rule's `window`). This lets
   * corroboration-gated detectors (suspicious-IP's `corroborationScore` band,
   * stale-account's `requireSecondSignal`) react to a velocity burst end-to-end,
   * so an IP hammering the auth routes can be blocked by suspicious-IP and a
   * dormant account reactivating from that same IP gets stepped-up. Default:
   * `true`. Set `false` to keep the detector's counters private to itself. The
   * flag is only raised when a real IP is present.
   */
  raiseRiskFlag?: boolean;
}

/** Build the fixed-window counter key for one rule + hashed visitor. */
function counterKey(ruleId: string, visitorDigest: string): string {
  return key(DETECTOR_ID, ruleId, visitorDigest);
}

/** Build the companion key holding a window's absolute reset time (epoch ms). */
function resetKey(ruleId: string, visitorDigest: string): string {
  return key(DETECTOR_ID, ruleId, visitorDigest, "reset");
}

/** Read the Better Auth server secret off the context to pepper hashed subjects. */
function resolveSecret(ctx: DetectorContext): string | undefined {
  return (ctx.request as unknown as { context?: { secret?: string } }).context
    ?.secret;
}

/**
 * Increment a fixed-window counter, using the store's atomic `increment` when
 * available and falling back to a (racy, single-instance-correct) get→set
 * otherwise. Returns the new count.
 */
async function bumpCount(
  ctx: DetectorContext,
  ckey: string,
  windowSeconds: number,
): Promise<number> {
  if (ctx.store.increment) {
    return ctx.store.increment(ckey, windowSeconds);
  }
  const raw = await ctx.store.get(ckey);
  const current = raw === null ? 0 : Number.parseInt(raw, 10) || 0;
  const next = current + 1;
  await ctx.store.set(ckey, String(next), windowSeconds);
  return next;
}

/**
 * A 0..100 risk score that rises as `count` climbs past `max`. At the limit the
 * score is 50; it saturates at 100 once the visitor is at twice the cap.
 */
function scoreFor(count: number, max: number): number {
  if (count <= max) return 50;
  const over = (count - max) / max;
  return Math.min(100, Math.round(50 + over * 50));
}

/**
 * A velocity / rate-limit detector.
 *
 * For each request it finds the first matching {@link VelocityRule}, increments
 * that rule's fixed-window per-visitor counter in the {@link SentinelStore}, and
 * blocks (or challenges) once the count exceeds `max`. The response carries an
 * `X-Retry-After` header (seconds until the window resets), surfaced by the
 * plugin from the verdict's `metadata.retryAfter`.
 *
 * Counting happens in `detect()` (the BEFORE phase) — unlike credential-stuffing
 * this is a request-rate limit, so every request to a matched path counts,
 * regardless of outcome. The first request that pushes the counter past `max`
 * is the one that's blocked; earlier requests pass through.
 *
 * The visitor key is the hashed IP (peppered with the server secret), optionally
 * salted with the rotating opaque visitor id, so the store holds no raw PII.
 * Pure function of `(ctx)` with an injectable clock, so it is deterministically
 * unit-testable against the in-memory store.
 *
 * Emits `security_velocity_exceeded` for every trip.
 */
export function velocityDetector(options: VelocityOptions): Detector {
  const action = options.action ?? "block";
  // Default OFF: x-visitor-id is client-controlled and rotatable, so keying a
  // rate limit on it is a bypass. Opt in only with a server-signed visitor id.
  const useVisitorId = options.useVisitorId ?? false;
  const raiseRiskFlag = options.raiseRiskFlag ?? true;
  // Freeze rule ids up front so they are stable across requests.
  const rules: Array<VelocityRule & { id: string }> = options.rules.map(
    (rule, index) => ({ ...rule, id: rule.id ?? String(index) }),
  );

  /** The hashed per-visitor digest for keying (IP + optional visitor id). */
  function visitorDigest(ctx: DetectorContext): string {
    const secret = resolveSecret(ctx);
    const ip = ctx.ipAddress ?? "unknown";
    const parts = useVisitorId && ctx.visitorId ? `${ip}|${ctx.visitorId}` : ip;
    return hashSubject(parts, secret);
  }

  return {
    id: DETECTOR_ID,
    matches: (path) => rules.some((rule) => rule.pathMatcher(path)),

    async detect(ctx): Promise<DetectorResult | null> {
      const rule = rules.find((r) => r.pathMatcher(ctx.path));
      if (!rule) return null;

      const digest = visitorDigest(ctx);
      const ckey = counterKey(rule.id, digest);
      const rkey = resetKey(rule.id, digest);

      const count = await bumpCount(ctx, ckey, rule.window);
      // On the first touch of the window, record its absolute reset time so a
      // later block can report an accurate X-Retry-After (the store's increment
      // does not expose the deadline). Fixed-window: written once per window.
      if (count === 1) {
        const resetAt = ctx.now().getTime() + rule.window * 1000;
        await ctx.store.set(rkey, String(resetAt), rule.window);
      }

      if (count <= rule.max) return null;

      // Compute seconds until the window resets for the Retry-After header.
      const rawReset = await ctx.store.get(rkey);
      const resetAt = rawReset === null ? null : Number.parseInt(rawReset, 10);
      const retryAfter =
        resetAt && Number.isFinite(resetAt)
          ? Math.max(1, Math.ceil((resetAt - ctx.now().getTime()) / 1000))
          : rule.window;

      // Raise a cross-detector IP risk flag so corroboration-gated detectors
      // (suspicious-IP, stale-account) can react to this velocity burst. Keyed
      // on the raw IP — flagRisk hashes+peppers it itself. TTL matches the rule
      // window so the flag and the burst age out together. Only when a real IP
      // is present (a missing IP keys "unknown" for the counter, which we must
      // not corroborate).
      if (raiseRiskFlag && ctx.ipAddress) {
        await flagRisk(
          ctx.store,
          "ip",
          ctx.ipAddress,
          {
            reason: `velocity: rate limit exceeded (${count}/${rule.max} in ${rule.window}s)`,
            detector: DETECTOR_ID,
            at: ctx.now().getTime(),
          },
          rule.window,
          resolveSecret(ctx),
        );
      }

      return {
        action,
        event: "security_velocity_exceeded",
        reason: `velocity: rate limit exceeded (${count}/${rule.max} in ${rule.window}s)`,
        score: scoreFor(count, rule.max),
        ttl: rule.window,
        code:
          action === "challenge" ? "CHALLENGE_REQUIRED" : "RATE_LIMIT_EXCEEDED",
        metadata: {
          detector: DETECTOR_ID,
          rule: rule.id,
          count,
          max: rule.max,
          window: rule.window,
          retryAfter,
        },
      };
    },
  };
}

/**
 * Project a set of {@link VelocityRule}s onto Better Auth's plugin `rateLimit`
 * field shape (`{ pathMatcher, window, max }[]`), so the same rules that drive
 * the velocity detector can also be registered with Better Auth's built-in
 * rate limiter. Use this when you want defence-in-depth: Better Auth's limiter
 * runs at the framework edge, the detector adds per-visitor keying + a
 * `security_velocity_exceeded` audit event.
 */
export function velocityRateLimitRules(rules: readonly VelocityRule[]): Array<{
  pathMatcher: (path: string) => boolean;
  window: number;
  max: number;
}> {
  return rules.map((rule) => ({
    pathMatcher: rule.pathMatcher,
    window: rule.window,
    max: rule.max,
  }));
}
