import type { GenericEndpointContext } from "better-auth";
import { hashSubject, key } from "../store/keys";
import { flagRisk } from "../store/risk";
import type { Detector, DetectorContext, DetectorResult } from "../types";
import { normalizeEmail } from "../util/email";

/**
 * The default paths the credential-stuffing detector watches. These are the
 * password/credential sign-in routes where a stuffing attack replays leaked
 * credential pairs. Social/OAuth callbacks are excluded (no password to stuff).
 */
const DEFAULT_PATHS = ["/sign-in/email", "/sign-in/username"];

/** The detector id, used for keys, logging, and the emitted event metadata. */
const DETECTOR_ID = "credential-stuffing";

/**
 * Options for {@link credentialStuffingDetector}.
 *
 * The detector keeps two independent fixed-window counters of FAILED logins —
 * one keyed on the hashed IP, one on the hashed (normalized) email — and trips
 * when *either* crosses its threshold. The IP axis catches one source spraying
 * many accounts; the email axis catches many sources hammering one account
 * (distributed stuffing). A successful login resets that account's email
 * counter so a legitimate user who fat-fingers their password a few times then
 * succeeds is not penalised on the next attempt.
 */
export interface CredentialStuffingOptions {
  /**
   * Failed logins from one IP within {@link windowSeconds} before the IP axis
   * trips. Default: 20.
   */
  ipThreshold?: number;
  /**
   * Failed logins against one account within {@link windowSeconds} before the
   * email axis trips. Default: 10.
   */
  emailThreshold?: number;
  /**
   * Fixed-window length in seconds for both counters. The window does not slide;
   * the counter is created with this TTL on first failure and expires whole.
   * Default: 900 (15 minutes).
   */
  windowSeconds?: number;
  /**
   * The action to take when a threshold trips. `challenge` (default) prompts a
   * proof-of-work round-trip — far less disruptive to legitimate users caught in
   * a shared-NAT false positive than an outright `block`.
   */
  action?: "challenge" | "block";
  /**
   * The request paths this detector applies to. Default:
   * `["/sign-in/email", "/sign-in/username"]`.
   */
  paths?: string[];
  /**
   * Override how the candidate email/identifier is extracted from the request.
   * Defaults to reading `body.email`, then `body.username`, then
   * `body.identifier`. Return `null` to skip the email axis for a request.
   */
  getIdentifier?: (ctx: GenericEndpointContext) => string | null;
  /**
   * When the IP axis trips on a failed login, also raise a cross-detector `ip`
   * risk flag in the shared {@link flagRisk} store (TTL = {@link windowSeconds}).
   * This lets corroboration-gated detectors (suspicious-IP's `corroborationScore`
   * band, stale-account's `requireSecondSignal`) react to a stuffing source
   * end-to-end, so a datacenter IP that has been spraying credentials can be
   * blocked by suspicious-IP and a long-dormant account reactivating from that
   * same IP gets stepped-up. Default: `true`. Set `false` to keep the detector's
   * counters private to itself.
   */
  raiseRiskFlag?: boolean;
}

/** Default identifier extraction: email → username → identifier off the body. */
function defaultGetIdentifier(ctx: GenericEndpointContext): string | null {
  const body = (
    ctx as unknown as {
      body?: { email?: unknown; username?: unknown; identifier?: unknown };
    }
  ).body;
  const candidate = body?.email ?? body?.username ?? body?.identifier;
  if (typeof candidate !== "string" || candidate.length === 0) return null;
  // Fold the candidate through the shared email normalizer so
  // delivery-equivalent Gmail spellings (dots and `+tags`, `googlemail.com`)
  // collapse onto one per-account counter — otherwise an attacker could split
  // the failure count across `user+1@`, `user+2@`, … and never trip the email
  // axis. Non-email identifiers (usernames) are returned trimmed/lowercased
  // unchanged, so the username axis is unaffected.
  return normalizeEmail(candidate);
}

/** Read the Better Auth server secret off the context to pepper hashed subjects. */
function resolveSecret(ctx: GenericEndpointContext): string | undefined {
  return (ctx as unknown as { context?: { secret?: string } }).context?.secret;
}

/** Build the fixed-window counter key for the IP axis. */
function ipKey(ipDigest: string): string {
  return key(DETECTOR_ID, "ip", ipDigest);
}

/** Build the fixed-window counter key for the email/account axis. */
function emailKey(idDigest: string): string {
  return key(DETECTOR_ID, "id", idDigest);
}

/**
 * Read a fixed-window counter without incrementing it. Counters are written by
 * {@link SentinelStore.increment} as a bare integer string in the memory/redis
 * drivers; the secondary-storage driver encodes them as `count|deadlineMs`, so
 * we parse only the leading integer to stay driver-agnostic.
 */
async function peekCount(
  ctx: DetectorContext,
  counterKey: string,
): Promise<number> {
  const raw = await ctx.store.get(counterKey);
  if (raw === null) return 0;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) ? n : 0;
}

/**
 * Increment a fixed-window counter, using the store's atomic `increment` when
 * available and falling back to a (racy, single-instance-correct) get→set
 * otherwise. Returns the new count.
 */
async function bumpCount(
  ctx: DetectorContext,
  counterKey: string,
  windowSeconds: number,
): Promise<number> {
  if (ctx.store.increment) {
    return ctx.store.increment(counterKey, windowSeconds);
  }
  const current = await peekCount(ctx, counterKey);
  const next = current + 1;
  await ctx.store.set(counterKey, String(next), windowSeconds);
  return next;
}

/**
 * A credential-stuffing detector.
 *
 * Wiring:
 * - `observe()` (after the handler) counts *failed* logins on both the hashed IP
 *   and the hashed account identifier, and resets the account counter on a
 *   *successful* login.
 * - `detect()` (before the handler) blocks/challenges when *either* counter is
 *   already at or above its threshold — so an attacker who has tripped a counter
 *   is stopped before the credential check on subsequent attempts.
 *
 * Both axes use fixed-window counters in the {@link SentinelStore}; the subject
 * (IP / email) is hashed with the server secret as a pepper so the store holds
 * no raw PII. The detector is a pure function of `(ctx)` with an injectable
 * clock, so it is deterministically unit-testable against the in-memory store.
 *
 * Emits `security_credential_stuffing` for every trip; the winning verdict's
 * `score` scales with how far past the threshold the worse axis is, so a PoW
 * challenge's difficulty rises with attack intensity.
 */
export function credentialStuffingDetector(
  options: CredentialStuffingOptions = {},
): Detector {
  const ipThreshold = options.ipThreshold ?? 20;
  const emailThreshold = options.emailThreshold ?? 10;
  const windowSeconds = options.windowSeconds ?? 900;
  const action = options.action ?? "challenge";
  const paths = options.paths ?? DEFAULT_PATHS;
  const getIdentifier = options.getIdentifier ?? defaultGetIdentifier;
  const raiseRiskFlag = options.raiseRiskFlag ?? true;

  /** Resolve the raw IP + hashed IP / id digests for this request (peppered). */
  function subjects(ctx: DetectorContext): {
    ip: string | null;
    ipDigest: string | null;
    idDigest: string | null;
    secret: string | undefined;
  } {
    const secret = resolveSecret(ctx.request);
    const ip = ctx.ipAddress ?? null;
    const id = getIdentifier(ctx.request);
    return {
      ip,
      ipDigest: ip ? hashSubject(ip, secret) : null,
      idDigest: id ? hashSubject(id, secret) : null,
      secret,
    };
  }

  /** A `score` in 0..100 that rises as `count` exceeds `threshold`. */
  function scoreFor(count: number, threshold: number): number {
    if (count <= threshold) return 50;
    const over = (count - threshold) / threshold;
    return Math.min(100, Math.round(50 + over * 50));
  }

  return {
    id: DETECTOR_ID,
    matches: (path) => paths.includes(path),

    async detect(ctx): Promise<DetectorResult | null> {
      const { ipDigest, idDigest } = subjects(ctx);
      const ipCount = ipDigest ? await peekCount(ctx, ipKey(ipDigest)) : 0;
      const idCount = idDigest ? await peekCount(ctx, emailKey(idDigest)) : 0;

      const ipTripped = ipDigest !== null && ipCount >= ipThreshold;
      const idTripped = idDigest !== null && idCount >= emailThreshold;
      if (!ipTripped && !idTripped) return null;

      // Pick the worse axis (higher relative overage) for the reason + score.
      const ipRatio = ipTripped ? ipCount / ipThreshold : 0;
      const idRatio = idTripped ? idCount / emailThreshold : 0;
      const axis = ipRatio >= idRatio ? "ip" : "email";
      const score =
        axis === "ip"
          ? scoreFor(ipCount, ipThreshold)
          : scoreFor(idCount, emailThreshold);

      return {
        action,
        event: "security_credential_stuffing",
        reason: `credential stuffing: ${axis} failure threshold exceeded`,
        score,
        ttl: windowSeconds,
        code: action === "challenge" ? "CHALLENGE_REQUIRED" : "BLOCKED_BY_RULE",
        metadata: {
          detector: DETECTOR_ID,
          axis,
          ipFailures: ipCount,
          emailFailures: idCount,
          ipThreshold,
          emailThreshold,
        },
      };
    },

    async observe(ctx, outcome): Promise<void> {
      const { ip, ipDigest, idDigest, secret } = subjects(ctx);
      if (outcome.status === "failure") {
        // Count this failed attempt on both axes (fixed window).
        if (ipDigest) {
          const ipCount = await bumpCount(ctx, ipKey(ipDigest), windowSeconds);
          // When the IP axis crosses its threshold, raise a cross-detector IP
          // risk flag so corroboration-gated detectors (suspicious-IP,
          // stale-account) can react to this stuffing source. Keyed on the raw
          // IP — flagRisk hashes+peppers it itself. TTL matches the counter
          // window so the flag and the trip age out together.
          if (raiseRiskFlag && ip && ipCount >= ipThreshold) {
            await flagRisk(
              ctx.store,
              "ip",
              ip,
              {
                reason: `credential stuffing: ip failure threshold exceeded (${ipCount}/${ipThreshold})`,
                detector: DETECTOR_ID,
                at: ctx.now().getTime(),
              },
              windowSeconds,
              secret,
            );
          }
        }
        if (idDigest) await bumpCount(ctx, emailKey(idDigest), windowSeconds);
        return;
      }
      // Success: clear the account's failure streak so an honest user who
      // mistyped then logged in is not challenged on their next visit. The IP
      // counter is intentionally NOT reset — a successful login from an IP that
      // is also stuffing many other accounts should still count against it.
      if (idDigest) await ctx.store.delete(emailKey(idDigest));
    },
  };
}
