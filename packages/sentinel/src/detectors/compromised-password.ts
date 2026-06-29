import { createHash } from "node:crypto";
import type { GenericEndpointContext } from "better-auth";
import { key } from "../store/keys";
import type { Detector, DetectorContext, DetectorResult } from "../types";

/**
 * The default paths the compromised-password detector watches: the routes that
 * accept a *new* password the user controls. Sign-in is excluded — by then the
 * password is already set, and rejecting an existing (possibly-breached)
 * password at the door would lock the user out rather than prompt a rotation.
 *
 * The set mirrors Better Auth's own `have-i-been-pwned` plugin so the two are
 * drop-in comparable.
 */
const DEFAULT_PATHS = [
  "/sign-up/email",
  "/change-password",
  "/reset-password",
  "/email-otp/reset-password",
  "/phone-number/reset-password",
  "/admin/create-user",
  "/admin/set-user-password",
];

/**
 * Paths on which a *lookup failure* (HIBP unreachable / errored) should fail
 * **closed** — i.e. reject the password change rather than let an unchecked
 * password through. The default is `/set-password`-style explicit rotations
 * where the user is deliberately strengthening their credential and a transient
 * outage shouldn't silently weaken the guarantee. Sign-up stays fail-open so a
 * HIBP outage never blocks new-account creation.
 */
const DEFAULT_FAIL_CLOSED_PATHS = ["/admin/set-user-password"];

/** The detector id, used for keys, logging, and the emitted event metadata. */
const DETECTOR_ID = "compromised-password";

/** The HIBP range endpoint (k-anonymity: only the 5-char SHA-1 prefix is sent). */
const HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/";

/**
 * Options for {@link compromisedPasswordDetector}.
 *
 * The detector is a thin wrapper over the Have I Been Pwned
 * [range API](https://haveibeenpwned.com/API/v3#PwnedPasswords) using the same
 * k-anonymity model as Better Auth's first-party `have-i-been-pwned` plugin: the
 * password is SHA-1 hashed (uppercase hex), only the **first five** characters
 * of the digest are sent to HIBP, and the response (a list of `SUFFIX:count`
 * lines for that prefix) is scanned locally for the remaining 35 characters.
 * The cleartext password never leaves the process.
 *
 * Unlike the first-party plugin (which throws synchronously inside the password
 * hasher), this runs as a sentinel detector so a breached password emits a
 * `security_compromised_password` event into the audit/OTel pipeline and is
 * subject to sentinel's `mode`/`emit`/aggregation machinery. The successful
 * range lookups are cached per-prefix in the {@link SentinelStore} (short TTL)
 * so a burst of sign-ups sharing a prefix makes at most one upstream call.
 */
export interface CompromisedPasswordOptions {
  /**
   * The action when a breached password is detected. `block` (default) rejects
   * the request with a 4xx; `challenge` requires a proof-of-work round-trip
   * (rarely what you want for a known-bad password); `log` observes only.
   */
  action?: "block" | "challenge" | "log";
  /**
   * The request paths this detector applies to. Defaults to the new-password
   * routes (sign-up, change/reset password, admin create/set password).
   */
  paths?: string[];
  /**
   * Paths on which a HIBP **lookup failure** rejects the request (fail-closed)
   * instead of abstaining. Defaults to `["/admin/set-user-password"]`. Set to
   * `[]` to fail-open everywhere (a HIBP outage then never blocks a password
   * change). The detector still abstains on the *other* configured paths when
   * the lookup fails, so a HIBP outage never breaks sign-up.
   */
  failClosedPaths?: string[];
  /**
   * Cache TTL (seconds) for a successful HIBP range response, keyed by the
   * 5-char prefix. Default: 86_400 (24h). The breach corpus changes slowly, so a
   * day-long cache cuts upstream calls dramatically without meaningfully staling
   * results. Set to `0` to disable caching.
   */
  cacheTtlSeconds?: number;
  /**
   * Request timeout (ms) for the HIBP call. On timeout the lookup is treated as
   * a failure (fail-open / fail-closed per {@link failClosedPaths}). Default:
   * 4_000.
   */
  timeoutMs?: number;
  /**
   * Override how the candidate password is extracted from the request body.
   * Defaults to reading `body.password`, then `body.newPassword`. Return `null`
   * to skip the check for a request.
   */
  getPassword?: (ctx: GenericEndpointContext) => string | null;
}

/** Default password extraction: `body.password`, then `body.newPassword`. */
function defaultGetPassword(ctx: GenericEndpointContext): string | null {
  const body = (
    ctx as unknown as { body?: { password?: unknown; newPassword?: unknown } }
  ).body;
  const candidate = body?.password ?? body?.newPassword;
  return typeof candidate === "string" && candidate.length > 0
    ? candidate
    : null;
}

/** Build the per-prefix HIBP range cache key. The prefix is not PII. */
function prefixKey(prefix: string): string {
  return key(DETECTOR_ID, "hibp", prefix);
}

/** SHA-1 the password into an uppercase hex digest, split into HIBP prefix/suffix. */
function hashPassword(password: string): { prefix: string; suffix: string } {
  const digest = createHash("sha1")
    .update(password)
    .digest("hex")
    .toUpperCase();
  return { prefix: digest.slice(0, 5), suffix: digest.slice(5) };
}

/**
 * Scan a HIBP range response body for `suffix`. The body is newline-separated
 * `SUFFIX:count` lines; with `Add-Padding:true` it also contains padding lines
 * with a `count` of `0`, which we treat as not-a-match (a real breach has a
 * positive count). Returns the breach count when found, else `0`.
 */
function breachCountFor(body: string, suffix: string): number {
  const target = suffix.toUpperCase();
  for (const line of body.split("\n")) {
    const sep = line.indexOf(":");
    if (sep === -1) continue;
    const lineSuffix = line.slice(0, sep).trim().toUpperCase();
    if (lineSuffix !== target) continue;
    const count = Number.parseInt(line.slice(sep + 1).trim(), 10);
    return Number.isFinite(count) ? count : 0;
  }
  return 0;
}

/** Perform the actual HIBP range HTTP call (no cache, no coalescing). */
async function hibpRequest(prefix: string, timeoutMs: number): Promise<string> {
  // Use the platform `fetch` (Node 20+, this package's floor) rather than
  // taking a direct `@better-fetch/fetch` dependency — the client plugin
  // deliberately avoids that coupling too. An `AbortController` enforces the
  // timeout so a hung HIBP endpoint can't stall the auth request.
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response: Response;
  try {
    response = await fetch(`${HIBP_RANGE_URL}${prefix}`, {
      method: "GET",
      // k-anonymity + padding so the response size never leaks the count of
      // matching suffixes for the prefix (mirrors the first-party plugin).
      headers: {
        "Add-Padding": "true",
        "User-Agent": "better-auth-sentinel compromised-password",
      },
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }

  if (!response.ok) {
    throw new Error(`HIBP range lookup failed (status: ${response.status})`);
  }
  return response.text();
}

/**
 * Fetch (and cache) the HIBP range body for `prefix`. Throws on any network /
 * non-2xx error so the caller can apply its fail-open / fail-closed policy. A
 * cached body is returned verbatim without an upstream call.
 *
 * Concurrent cold-cache lookups for the *same* prefix are coalesced through the
 * per-detector-instance `inFlight` single-flight map: the first caller issues
 * the upstream `fetch` and stores its pending promise; subsequent callers that
 * arrive before it settles await that same promise instead of issuing their own
 * request. Under a burst of N simultaneous sign-ups sharing a 5-char prefix on a
 * cold cache this collapses N upstream calls to one. The map entry is cleared in
 * a `finally` so a later (post-settlement) lookup re-checks the now-populated
 * cache and a transient failure doesn't pin a rejected promise forever.
 */
async function fetchRange(
  ctx: DetectorContext,
  prefix: string,
  cacheTtlSeconds: number,
  timeoutMs: number,
  inFlight: Map<string, Promise<string>>,
): Promise<string> {
  const ckey = prefixKey(prefix);
  if (cacheTtlSeconds > 0) {
    const cached = await ctx.store.get(ckey);
    if (cached !== null) return cached;
  }

  // Single-flight: a concurrent caller for this prefix shares the pending call.
  const pending = inFlight.get(prefix);
  if (pending) return pending;

  const promise = (async () => {
    const data = await hibpRequest(prefix, timeoutMs);
    if (cacheTtlSeconds > 0) {
      await ctx.store.set(ckey, data, cacheTtlSeconds);
    }
    return data;
  })();
  inFlight.set(prefix, promise);
  try {
    return await promise;
  } finally {
    inFlight.delete(prefix);
  }
}

/**
 * A compromised-password detector.
 *
 * Wraps the Have I Been Pwned range API (k-anonymity SHA-1 prefix lookup) and
 * emits `security_compromised_password` when a candidate password appears in a
 * known breach corpus. Runs entirely in `detect()` (the BEFORE phase) on the
 * new-password routes, so a breached credential is rejected before the account
 * is created or the password is rotated in.
 *
 * Failure policy:
 * - On the default paths a lookup failure (HIBP down/errored/timed-out) makes
 *   the detector **abstain** (fail-open) — a third-party outage never breaks
 *   sign-up.
 * - On {@link CompromisedPasswordOptions.failClosedPaths} (default
 *   `/admin/set-user-password`) a lookup failure instead **blocks**, so an
 *   explicit password rotation can be made to fail-closed.
 *
 * Successful range responses are cached per 5-char prefix in the
 * {@link SentinelStore} (24h default) so repeated sign-ups make at most one
 * upstream call per prefix.
 */
export function compromisedPasswordDetector(
  options: CompromisedPasswordOptions = {},
): Detector {
  const action = options.action ?? "block";
  const paths = options.paths ?? DEFAULT_PATHS;
  const failClosedPaths = options.failClosedPaths ?? DEFAULT_FAIL_CLOSED_PATHS;
  const cacheTtlSeconds = options.cacheTtlSeconds ?? 86_400;
  const timeoutMs = options.timeoutMs ?? 4_000;
  const getPassword = options.getPassword ?? defaultGetPassword;

  /**
   * Per-detector-instance single-flight map (prefix → pending range lookup) so
   * concurrent cold-cache lookups for the same 5-char prefix collapse to one
   * upstream HIBP call. Scoped to the closure so independent detector instances
   * (and tests) don't share in-flight state.
   */
  const inFlight = new Map<string, Promise<string>>();

  /** The block/challenge verdict for a confirmed breach (or a fail-closed miss). */
  function breachResult(count: number | null, reason: string): DetectorResult {
    return {
      action,
      event: "security_compromised_password",
      reason,
      score: 90,
      ttl: cacheTtlSeconds > 0 ? cacheTtlSeconds : undefined,
      code: action === "challenge" ? "CHALLENGE_REQUIRED" : "BLOCKED_BY_RULE",
      metadata: {
        detector: DETECTOR_ID,
        ...(count !== null ? { breachCount: count } : { lookupFailed: true }),
      },
    };
  }

  return {
    id: DETECTOR_ID,
    matches: (path) => paths.includes(path),

    async detect(ctx: DetectorContext): Promise<DetectorResult | null> {
      const password = getPassword(ctx.request);
      if (!password) return null;

      const { prefix, suffix } = hashPassword(password);

      let body: string;
      try {
        body = await fetchRange(
          ctx,
          prefix,
          cacheTtlSeconds,
          timeoutMs,
          inFlight,
        );
      } catch (error) {
        // Lookup failed. Fail-closed on the configured rotation paths; otherwise
        // re-throw so the runner's `failOpen` policy abstains for this request.
        if (failClosedPaths.includes(ctx.path)) {
          return breachResult(
            null,
            `compromised-password check unavailable (fail-closed): ${
              error instanceof Error ? error.message : String(error)
            }`,
          );
        }
        throw error;
      }

      const count = breachCountFor(body, suffix);
      if (count <= 0) return null;

      return breachResult(
        count,
        `password found in ${count} known breach${count === 1 ? "" : "es"}`,
      );
    },
  };
}
