import type { BetterAuthPlugin, GenericEndpointContext } from "better-auth";
import { APIError, createAuthMiddleware, getIp } from "better-auth/api";
import {
  challengeEndpoints,
  challengeSubject,
  POW_TOKEN_HEADER,
} from "./challenge/endpoints";
import { verifyToken } from "./challenge/token";
import { defaultDetectors } from "./detectors/defaults";
import { SENTINEL_ERROR_CODES } from "./error-codes";
import {
  downgradeForLogMode,
  messageForCode,
  observeDetectors,
  runDetectors,
  selectDetectors,
} from "./runner";
import { isAtomicConsume } from "./store/keys";
import { memoryStore } from "./store/memory";
import type {
  Decision,
  Detector,
  DetectorContext,
  SecurityEvent,
  SecurityEventEmitter,
  SentinelLogger,
  SentinelOptions,
  SentinelStore,
} from "./types";
import {
  resolveOrIssueVisitorId,
  VISITOR_ID_COOKIE,
  VISITOR_ID_HEADER,
} from "./visitor";

/**
 * The Better Auth plugin id. Stable so configuration and the typed client can
 * reference it.
 */
const PLUGIN_ID = "sentinel";

/**
 * Symbol under which the before-hook stashes the resolved visitor id on the
 * shared request context, so the after-hook reuses the same id instead of
 * minting a second one (which would clobber the before-hook's `Set-Cookie`).
 */
const VISITOR_STASH = Symbol.for("better-auth-sentinel.visitorId");

/** The per-request visitor-id stash entry shared between the before/after hooks. */
interface VisitorStashEntry {
  /** The bare trusted visitor id threaded into the detector context. */
  id: string;
  /** The signed wire value to emit as a cookie; present only when freshly minted. */
  signedValue?: string;
}

/** Read the per-request visitor stash off the shared request context. */
function visitorStash(
  ctx: GenericEndpointContext,
): Record<symbol, VisitorStashEntry | undefined> | undefined {
  return (
    ctx as unknown as {
      context?: Record<symbol, VisitorStashEntry | undefined>;
    }
  ).context;
}

/**
 * The package version, surfaced as the plugin's `version`. Bumped on release;
 * read at build time would require import assertions, so it is inlined.
 */
const VERSION = "0.1.0";

/** Resolve the request IP using Better Auth's own collapsing logic. */
function resolveIp(ctx: GenericEndpointContext): string | null {
  const anyCtx = ctx as unknown as {
    request?: Request;
    headers?: Headers;
    context?: { options?: unknown };
  };
  try {
    if (!anyCtx.context?.options) return null;
    // `getIp` accepts a `Request` or a bare `Headers`. A direct `auth.api.*`
    // call (server-to-server, and how the e2e suite drives endpoints) carries no
    // `ctx.request` but does expose the merged `ctx.headers` — fall back to that
    // so IP-keyed detectors work for programmatic calls too, not only inbound
    // HTTP where `ctx.request` is present.
    const source = anyCtx.request ?? anyCtx.headers ?? null;
    if (!source) return null;
    return getIp(source, anyCtx.context.options as never) ?? null;
  } catch {
    return null;
  }
}

/** Pull the user-agent header off whatever shape the context exposes. */
function resolveUserAgent(ctx: GenericEndpointContext): string | null {
  const anyCtx = ctx as unknown as { headers?: Headers; request?: Request };
  return (
    anyCtx.headers?.get("user-agent") ??
    anyCtx.request?.headers?.get("user-agent") ??
    null
  );
}

/**
 * Read the raw, client-supplied `X-Visitor-Id` request header. This value is
 * UNTRUSTED (any client can set it); it is only used as the detector visitor id
 * when the server-issued signed fingerprint is disabled.
 */
function rawVisitorIdHeader(ctx: GenericEndpointContext): string | null {
  const anyCtx = ctx as unknown as { headers?: Headers; request?: Request };
  return (
    anyCtx.headers?.get(VISITOR_ID_HEADER) ??
    anyCtx.request?.headers?.get(VISITOR_ID_HEADER) ??
    null
  );
}

/** Build the per-request {@link DetectorContext} once, shared by detectors. */
function buildDetectorContext(
  ctx: GenericEndpointContext,
  store: SentinelStore,
  now: () => Date,
  visitorId: string | null,
): DetectorContext {
  return {
    request: ctx,
    ipAddress: resolveIp(ctx),
    userAgent: resolveUserAgent(ctx),
    visitorId,
    path: ctx.path ?? "",
    store,
    now,
  };
}

/** Translate a winning {@link Decision} into a {@link SecurityEvent}. */
function toSecurityEvent(
  decision: Decision,
  dctx: DetectorContext,
  now: () => Date,
): SecurityEvent {
  return {
    eventName: decision.event,
    action: decision.action,
    detector:
      (decision.winner.metadata?.detector as string | undefined) ?? PLUGIN_ID,
    reason: decision.winner.reason,
    code: decision.code,
    path: dctx.path,
    ipAddress: dctx.ipAddress ?? null,
    userAgent: dctx.userAgent ?? null,
    ...(decision.winner.score !== undefined
      ? { score: decision.winner.score }
      : {}),
    ...(decision.winner.metadata ? { metadata: decision.winner.metadata } : {}),
    createdAt: now(),
  };
}

/** The default emitter: log the security event at `warn`. */
function defaultEmitter(logger: SentinelLogger): SecurityEventEmitter {
  return (event) => {
    logger.warn(
      `[sentinel] ${event.action} ${event.eventName} on ${event.path}: ${event.reason}`,
      {
        detector: event.detector,
        code: event.code,
        ip: event.ipAddress,
        score: event.score,
      },
    );
  };
}

/**
 * The `sentinel()` plugin — a local, store-backed abuse and threat protection
 * layer for Better Auth.
 *
 * Wiring:
 * - `hooks.before` runs every matching detector's `detect()` phase. A `block`
 *   verdict throws an `APIError` (4xx) before the credential check; a
 *   `challenge` verdict throws `403 CHALLENGE_REQUIRED` (a later PoW task swaps
 *   this for a real challenge round-trip). In `mode:"log"` both are downgraded
 *   to observe-only.
 * - `hooks.after` runs every matching detector's `observe()` phase with the
 *   request outcome (success unless the handler returned/threw an `APIError`),
 *   letting failure-counting detectors update their state without blocking the
 *   already-decided response. Because Better Auth skips the `after` hooks when
 *   the `before` hook throws, a *blocked* pre-auth request is also observed
 *   (with a `"failure"` outcome) on the block path itself — see
 *   {@link SentinelOptions.observeOnBlock} — so a stuffing burst keeps counting
 *   its own blocked attempts instead of aging out of the window.
 *
 * Every non-allow decision is forwarded to `options.emit` (default: log at
 * `warn`) as a {@link SecurityEvent}, so verdicts compose with
 * `better-auth-audit`'s pipeline.
 *
 * Fail-open by default: a detector (or its dependency) that throws abstains
 * rather than breaking auth. Set `failOpen:false` to fail closed.
 *
 * When `options.detectors` is omitted, a conservative {@link defaultDetectors}
 * set (credential-stuffing + velocity, both `challenge`-by-default, no outbound
 * calls) is used so a bare `sentinel()` is protective out of the box. Pass an
 * explicit `detectors: []` to run sentinel as fingerprint/challenge plumbing
 * only, or supply your own array (you can spread `defaultDetectors()` into it).
 */
// No explicit `: BetterAuthPlugin` return annotation — that would erase the
// concrete `endpoints` shape from `ReturnType<typeof sentinel>`, which the client
// plugin uses via `$InferServerPlugin` for end-to-end endpoint type inference.
// Conformance is still enforced by the `satisfies BetterAuthPlugin` on the return.
export function sentinel(options: SentinelOptions = {}) {
  // When no detectors are configured the plugin would otherwise be inert, so
  // fall back to a conservative, outbound-free default set (credential-stuffing
  // + velocity, both `challenge`-by-default). Pass `detectors: []` to opt out
  // entirely and run sentinel as fingerprint/challenge plumbing only.
  const detectors: Detector[] = options.detectors ?? defaultDetectors();
  const store = options.store ?? memoryStore();
  const now = options.now ?? (() => new Date());
  const mode = options.mode ?? "enforce";
  const failOpen = options.failOpen ?? true;
  const observeOnBlock = options.observeOnBlock ?? true;
  const disabled = options.disabled ?? false;
  const challengeDifficulty = options.challengeDifficulty ?? 18;
  const challengeTtlMs = options.challengeTtlMs ?? 120_000;
  const challengeTokenTtlMs = options.challengeTokenTtlMs ?? 300_000;

  // Visitor fingerprint config. `fingerprint:false` disables issuance entirely
  // (detectors then see `visitorId: null`); a bare `true`/omitted enables the
  // defaults; an object tunes lifetime / which paths get an id.
  const fingerprintOption = options.fingerprint ?? true;
  const fingerprintEnabled = fingerprintOption !== false;
  const fingerprintConfig =
    typeof fingerprintOption === "object" ? fingerprintOption : {};
  const fingerprintMaxAge = fingerprintConfig.maxAgeSeconds ?? 31_536_000;
  /** Which paths get a visitor id; defaults to any sentinel-watched path. */
  const fingerprintMatches =
    fingerprintConfig.matches ?? ((path: string) => anyMatch(path));

  const endpoints = challengeEndpoints({
    store,
    difficulty: challengeDifficulty,
    ttlMs: challengeTtlMs,
    tokenTtlMs: challengeTokenTtlMs,
    now: () => now().getTime(),
  });

  /**
   * Has the request already cleared a proof-of-work challenge? Reads the
   * `X-Sentinel-Pow` token off the request, verifies its HMAC signature, subject
   * binding (to this visitor) and expiry. A valid token lets a `challenge`
   * verdict pass without re-prompting.
   */
  async function hasValidPowToken(
    ctx: GenericEndpointContext,
  ): Promise<boolean> {
    const anyCtx = ctx as unknown as { headers?: Headers; request?: Request };
    const token =
      anyCtx.headers?.get(POW_TOKEN_HEADER) ??
      anyCtx.request?.headers?.get(POW_TOKEN_HEADER) ??
      null;
    if (!token) return false;
    const secret = (ctx as unknown as { context?: { secret?: string } }).context
      ?.secret;
    if (!secret) return false;
    const subject = challengeSubject(ctx, secret);
    const result = await verifyToken(token, {
      secret,
      subject,
      now: now().getTime(),
    });
    return result.ok;
  }

  /** Resolve a logger, preferring the explicit one, then Better Auth's. */
  function resolveLogger(ctx: GenericEndpointContext): SentinelLogger {
    if (options.logger) return options.logger;
    const ctxLogger = (
      ctx as unknown as { context?: { logger?: SentinelLogger } }
    ).context?.logger;
    return (
      ctxLogger ?? {
        error: () => {},
        warn: () => {},
        info: () => {},
        debug: () => {},
      }
    );
  }

  /** Does any configured detector apply to this path? */
  function anyMatch(path: string): boolean {
    return selectDetectors(detectors, path).length > 0;
  }

  /** Should the `before`/`after` hooks engage for this path? */
  function hookMatch(path: string): boolean {
    if (anyMatch(path)) return true;
    return fingerprintEnabled && fingerprintMatches(path);
  }

  /**
   * Resolve a trusted, server-issued visitor id for this request, minting and
   * persisting a fresh signed one when none is present or the presented value
   * fails signature verification.
   *
   * Reads the candidate from the signed `sentinel.visitor_id` cookie, falling
   * back to the `X-Visitor-Id` request header (so non-browser clients that echo
   * the header round-trip too). When a fresh id is issued it is set as an
   * `httpOnly`+`SameSite=Lax` cookie and echoed in the `X-Visitor-Id` response
   * header. Returns the *bare* trusted id (never the signed wire value) for the
   * detector context, or `null` when fingerprinting is disabled / no secret is
   * available.
   */
  async function resolveAndStashVisitorId(
    ctx: GenericEndpointContext,
    logger: SentinelLogger,
  ): Promise<string | null> {
    // When the server fingerprint is disabled, fall back to the legacy
    // passthrough of the raw, client-supplied `X-Visitor-Id` header. This is
    // *untrusted* (forgeable) — detectors that key counters on it must opt in
    // (velocity's `useVisitorId` defaults off for exactly this reason); it
    // exists so a deployment can supply its own client fingerprint instead of
    // the server-issued one.
    if (!fingerprintEnabled) return rawVisitorIdHeader(ctx);
    if (!fingerprintMatches(ctx.path ?? "")) return rawVisitorIdHeader(ctx);
    const secret = (ctx as unknown as { context?: { secret?: string } }).context
      ?.secret;
    if (!secret) return rawVisitorIdHeader(ctx);

    const stash = visitorStash(ctx);
    const stashed = stash?.[VISITOR_STASH];
    if (stashed) return stashed.id;

    const anyCtx = ctx as unknown as {
      getCookie?: (name: string) => string | null;
      headers?: Headers;
      request?: Request;
    };

    try {
      const cookieValue = anyCtx.getCookie?.(VISITOR_ID_COOKIE) ?? null;
      const headerValue =
        anyCtx.headers?.get(VISITOR_ID_HEADER) ??
        anyCtx.request?.headers?.get(VISITOR_ID_HEADER) ??
        null;

      const resolved = await resolveOrIssueVisitorId({
        cookieValue,
        headerValue,
        secret,
      });

      // Stash the result on the shared request context so the after-hook can
      // emit the Set-Cookie there. Issuing the cookie in the *before* hook is
      // unreliable: when the endpoint then throws (e.g. a failed sign-in 401),
      // Better Auth replaces the accumulated response headers with the
      // APIError's own, dropping a before-hook cookie. The after-hook runs for
      // both success and error responses, so the cookie always lands.
      if (stash) {
        stash[VISITOR_STASH] = resolved.issued
          ? { id: resolved.id, signedValue: resolved.signedValue }
          : { id: resolved.id };
      }
      return resolved.id;
    } catch (error) {
      // Fail-open: a fingerprint hiccup must never break auth.
      logger.error("[sentinel] visitor-id resolution threw", error);
      return null;
    }
  }

  /**
   * After-hook companion: emit the `Set-Cookie` + `X-Visitor-Id` response header
   * for a freshly minted visitor id stashed by {@link resolveAndStashVisitorId}.
   * No-op when no new id was issued (the request already carried a valid one).
   */
  function issueVisitorCookie(
    ctx: GenericEndpointContext,
    logger: SentinelLogger,
  ): void {
    const stash = visitorStash(ctx);
    const pending = stash?.[VISITOR_STASH];
    if (!pending?.signedValue) return;
    try {
      const anyCtx = ctx as unknown as {
        setCookie?: (
          name: string,
          value: string,
          options?: Record<string, unknown>,
        ) => unknown;
        setHeader?: (key: string, value: string) => void;
      };
      // httpOnly so client JS can't read/forge it; SameSite=Lax so it rides
      // top-level navigations but not cross-site sub-requests. path:/ so the
      // single id covers every auth route. Echoed in a response header for
      // non-cookie clients to persist and replay.
      anyCtx.setCookie?.(VISITOR_ID_COOKIE, pending.signedValue, {
        httpOnly: true,
        sameSite: "lax",
        path: "/",
        maxAge: fingerprintMaxAge,
      });
      anyCtx.setHeader?.(VISITOR_ID_HEADER, pending.signedValue);
      // Mark as emitted so a re-run can't double-set.
      if (stash) stash[VISITOR_STASH] = { id: pending.id };
    } catch (error) {
      logger.error("[sentinel] visitor-id cookie issue threw", error);
    }
  }

  async function emit(
    ctx: GenericEndpointContext,
    event: SecurityEvent,
    logger: SentinelLogger,
  ): Promise<void> {
    const emitter = options.emit ?? defaultEmitter(logger);
    try {
      await emitter(event, ctx);
    } catch (error) {
      logger.error("[sentinel] event emitter threw", error);
    }
  }

  /**
   * One-time init warning when the configured store cannot guarantee a strictly
   * atomic single-use consume (so a solved proof-of-work challenge could be
   * replayed once under contention). Reads the logger from the Better Auth init
   * context, mirroring the audit package's cleartext-PII warning.
   */
  function maybeWarnRacyConsume(ctx: unknown): void {
    if (options.warnOnRacyChallengeConsume === false) return;
    if (isAtomicConsume(store)) return;
    const logger = (
      ctx as { logger?: { warn?: (...a: unknown[]) => void } } | undefined
    )?.logger;
    logger?.warn?.(
      "[sentinel] the configured store emulates getAndDelete (non-atomic): a " +
        "solved proof-of-work challenge can be replayed once under a tight race. " +
        "For strict single-use, back sentinel with a store exposing native " +
        "GETDEL (redisStore() on Redis >= 6.2 or any Valkey, or a " +
        "secondaryStorage with a native getAndDelete). Set " +
        "'warnOnRacyChallengeConsume: false' to silence.",
    );
  }

  return {
    id: PLUGIN_ID,
    version: VERSION,
    // `$ERROR_CODES` is typed as `Record<string, RawError>`, a branded type from
    // `@better-auth/core/utils/error-codes` whose subpath is not resolvable in
    // this published layout. The runtime shape (a string-keyed message map) is
    // exactly what Better Auth consumes, so we widen the literal record here.
    $ERROR_CODES:
      SENTINEL_ERROR_CODES as unknown as BetterAuthPlugin["$ERROR_CODES"],
    init(ctx) {
      // Surface the racy-single-use posture of the configured store exactly once.
      maybeWarnRacyConsume(ctx);
    },
    endpoints,
    hooks: {
      before: [
        {
          matcher: (context) => !disabled && hookMatch(context.path ?? ""),
          handler: createAuthMiddleware(async (ctx) => {
            const logger = resolveLogger(ctx);
            // Resolve/verify the server-signed visitor id first so its trusted
            // value feeds the detectors as a second counter axis. The Set-Cookie
            // is emitted in the after-hook (survives error responses too).
            const visitorId = await resolveAndStashVisitorId(ctx, logger);
            const dctx = buildDetectorContext(ctx, store, now, visitorId);
            const decision = await runDetectors(detectors, dctx, {
              failOpen,
              onError: (id, error) =>
                logger.error(
                  `[sentinel] detector "${id}" detect() threw`,
                  error,
                ),
            });
            if (!decision) return;

            // In shadow/dry-run mode the emitted event must reflect what would
            // actually happen (observe-only), so downgrade the action before it
            // reaches the audit pipeline — otherwise dashboards would show
            // "block"/"challenge" for requests that were in fact allowed through.
            const effective =
              mode === "log" ? downgradeForLogMode(decision) : decision;
            await emit(ctx, toSecurityEvent(effective, dctx, now), logger);

            // Dry-run / shadow mode: observe but never block.
            if (mode === "log") return;
            if (decision.action === "log") return;

            // A challenge verdict is satisfied by a valid, unexpired pow-ok token
            // bound to this visitor (obtained via /sentinel/challenge + /verify).
            if (
              decision.action === "challenge" &&
              (await hasValidPowToken(ctx))
            ) {
              return;
            }

            // A velocity (or any) verdict may carry a `retryAfter` (seconds) in
            // its metadata; surface it on the 429 as `X-Retry-After`, matching
            // Better Auth's own rate limiter. (Note: this mirrors Better Auth's
            // vendor header; the IANA-standard spelling is `Retry-After`.)
            const retryAfter = decision.winner.metadata?.retryAfter;
            const headers =
              typeof retryAfter === "number" && Number.isFinite(retryAfter)
                ? { "X-Retry-After": String(retryAfter) }
                : undefined;

            // Better Auth skips the `after` hooks when a `before` hook throws,
            // so a blocked/challenged request never reaches the normal
            // `observe()` (after) phase. Run it here (as a `"failure"` outcome)
            // before throwing so failure-counting detectors (credential
            // stuffing) keep counting the blocked attempt — otherwise the very
            // attack that tripped the threshold would stop incrementing its own
            // counter and age out of the window. Fully isolated: observe errors
            // are logged, never thrown, so this can never turn a block into a
            // 500.
            if (observeOnBlock) {
              await observeDetectors(
                detectors,
                dctx,
                { status: "failure" },
                (id, error) =>
                  logger.error(
                    `[sentinel] detector "${id}" observe() (on-block) threw`,
                    error,
                  ),
              );
            }

            // Map the resolved code onto the closest HTTP status: a velocity /
            // rate-limit verdict is a 429; everything else (a challenge prompt,
            // a hard rule block such as a disposable-email rejection) is a 403.
            const httpStatus =
              decision.code === "RATE_LIMIT_EXCEEDED"
                ? "TOO_MANY_REQUESTS"
                : "FORBIDDEN";

            throw new APIError(
              httpStatus,
              {
                message: messageForCode(decision.code),
                code: decision.code,
              },
              headers,
            );
          }),
        },
      ],
      after: [
        {
          matcher: (context) => !disabled && hookMatch(context.path ?? ""),
          handler: createAuthMiddleware(async (ctx) => {
            const logger = resolveLogger(ctx);
            // Reuse the id the before-hook stashed so observe() counters key on
            // the same trusted id, then emit the Set-Cookie for a freshly minted
            // id (now that the response — success or error — is being built).
            const visitorId = await resolveAndStashVisitorId(ctx, logger);
            issueVisitorCookie(ctx, logger);
            const dctx = buildDetectorContext(ctx, store, now, visitorId);
            const returned = (
              ctx as unknown as { context?: { returned?: unknown } }
            ).context?.returned;
            const status: "success" | "failure" =
              returned instanceof APIError ? "failure" : "success";
            await observeDetectors(detectors, dctx, { status }, (id, error) =>
              logger.error(
                `[sentinel] detector "${id}" observe() threw`,
                error,
              ),
            );
          }),
        },
      ],
    },
  } satisfies BetterAuthPlugin;
}
