import type { GenericEndpointContext } from "better-auth";
import type { SentinelErrorCode } from "./error-codes";

/**
 * The set of `security_*` audit event names that sentinel emits for every
 * decision. These mirror the `security_*` names reserved in `better-auth-audit`'s
 * event taxonomy so that the two packages compose: every block/allow/challenge
 * verdict lands in the same audit log and OpenTelemetry → SIEM pipeline.
 *
 * Kept as a string union (not coupled to the audit package at the type level) so
 * sentinel has no hard dependency on `better-auth-audit`; a future `shared`
 * package can host the single source of truth for both.
 */
export type SecurityEventName =
  | "security_blocked"
  | "security_allowed"
  | "security_credential_stuffing"
  | "security_impossible_travel"
  | "security_geo_blocked"
  | "security_bot_blocked"
  | "security_suspicious_ip"
  | "security_velocity_exceeded"
  | "security_free_trial_abuse"
  | "security_compromised_password"
  | "security_stale_account";

/**
 * The action a detector (or the aggregated decision) calls for:
 * - `log`: observe only; allow the request through but emit a `security_*` event.
 * - `challenge`: require the visitor to solve a proof-of-work (or other) challenge
 *   before the request proceeds.
 * - `block`: deny the request outright (4xx / `APIError`).
 *
 * Aggregation precedence is `block` > `challenge` > `log`.
 */
export type SecurityAction = "log" | "challenge" | "block";

/**
 * The verdict a single detector returns. Detectors are pure functions of
 * `(context, store)` so they are deterministically unit-testable (inject `now()`
 * for time-dependent logic). Sentinel aggregates verdicts across detectors and
 * maps the winning action onto an HTTP response.
 */
export interface DetectorResult {
  /** What to do about this request. */
  action: SecurityAction;
  /** The `security_*` event to emit for this verdict. */
  event: SecurityEventName;
  /** Human-readable reason, surfaced in the audit metadata and error codes. */
  reason: string;
  /** Optional 0..100 risk score; higher = riskier. Used to scale PoW difficulty. */
  score?: number;
  /** Optional TTL (seconds) to cache/flag this subject as risky. */
  ttl?: number;
  /**
   * Optional sentinel error code returned to the client when this verdict
   * blocks the request. Defaults to `BLOCKED_BY_RULE` (block) /
   * `CHALLENGE_REQUIRED` (challenge) when omitted.
   */
  code?: SentinelErrorCode;
  /** Optional structured metadata attached to the emitted `security_*` event. */
  metadata?: Record<string, unknown>;
}

/**
 * The aggregated outcome of running every matching detector for one request.
 * Produced by the runner and consumed by the plugin's hooks to shape the HTTP
 * response. `null`/abstaining detectors are dropped before aggregation; if no
 * detector fires the runner returns `null` (allow, no event).
 */
export interface Decision {
  /** The winning action across all detectors (`block` > `challenge` > `log`). */
  action: SecurityAction;
  /** The detector result that won aggregation (highest action, then score). */
  winner: DetectorResult;
  /** The `security_*` event the plugin should emit for this decision. */
  event: SecurityEventName;
  /** The resolved sentinel error code for a block/challenge response. */
  code: SentinelErrorCode;
  /** Every non-abstaining result that contributed, in detector order. */
  results: DetectorResult[];
}

/**
 * A structured `security_*` event sentinel emits for every non-allow decision.
 * Kept deliberately close to `better-auth-audit`'s `AuditEvent` shape (without a
 * hard type dependency) so a configured {@link SecurityEventEmitter} can forward
 * it straight into the audit pipeline.
 */
export interface SecurityEvent {
  /** The `security_*` event name. */
  eventName: SecurityEventName;
  /** The action taken (`log` | `challenge` | `block`). */
  action: SecurityAction;
  /** The id of the detector that produced the winning verdict. */
  detector: string;
  /** Human-readable reason from the winning verdict. */
  reason: string;
  /** The sentinel error code associated with the decision. */
  code: SentinelErrorCode;
  /** The request path the decision was made for. */
  path: string;
  /** Best-effort visitor IP (already collapsed by Better Auth's getIp). */
  ipAddress: string | null;
  /** Client user-agent string, when present. */
  userAgent: string | null;
  /** Optional 0..100 risk score from the winning verdict. */
  score?: number;
  /** Structured metadata merged from the winning verdict. */
  metadata?: Record<string, unknown>;
  /** When the decision was made. */
  createdAt: Date;
}

/**
 * A sink for `security_*` events. The default implementation logs at `warn`;
 * wiring one that forwards into `better-auth-audit` composes the two packages.
 */
export type SecurityEventEmitter = (
  event: SecurityEvent,
  ctx: GenericEndpointContext,
) => void | Promise<void>;

/**
 * Context handed to every detector. Holds the originating request, a normalized
 * visitor identity (hashed IP / fingerprint), and an injectable clock.
 */
export interface DetectorContext {
  /** The request/endpoint context the detection is running for. */
  request: GenericEndpointContext;
  /** Best-effort visitor IP (already IPv6-subnet collapsed by Better Auth's getIp). */
  ipAddress?: string | null;
  /** Client user-agent string, when present. */
  userAgent?: string | null;
  /** Server-issued, rotating opaque visitor id (from the X-Visitor-Id cookie/header). */
  visitorId?: string | null;
  /** The request path, e.g. `/sign-in/email`. */
  path: string;
  /** The store used for counters, flags, and challenge anti-replay. */
  store: SentinelStore;
  /** Injectable clock for deterministic tests. */
  now: () => Date;
}

/**
 * A detector inspects a request and returns a verdict (or `null`/`undefined` to
 * abstain). Detectors run in `hooks.before` (to block before the credential
 * check) and may also be invoked in `hooks.after` for failure-counting.
 */
export interface Detector {
  /** Unique id for logging, configuration, and per-detector toggles. */
  id: string;
  /** Predicate selecting which request paths this detector applies to. */
  matches: (path: string) => boolean;
  /** Run before the handler — may block or challenge. */
  detect: (
    ctx: DetectorContext,
  ) =>
    | DetectorResult
    | null
    | undefined
    | Promise<DetectorResult | null | undefined>;
  /**
   * Optional post-handler phase, used by detectors that need the response
   * outcome (e.g. credential-stuffing counts FAILED logins). Never blocks the
   * already-sent response; used to update counters/flags.
   */
  observe?: (
    ctx: DetectorContext,
    outcome: { status: "success" | "failure" },
  ) => void | Promise<void>;
}

/**
 * The pluggable key/value store sentinel uses for counters, risk flags, and
 * proof-of-work anti-replay. Mirrors Better Auth's `SecondaryStorage` contract
 * 1:1 so any backend already configured for sessions (Redis, Valkey, Upstash,
 * KV, DynamoDB) works for free. **All TTLs are in SECONDS.**
 *
 * Keys are namespaced `sentinel:<detector>:<window>:<subject>` and the subject
 * is hashed, so the store never holds raw PII.
 */
export interface SentinelStore {
  /** Get a value, or `null` if absent/expired. */
  get: (key: string) => Promise<string | null>;
  /** Set a value with an optional TTL in seconds. */
  set: (key: string, value: string, ttlSeconds?: number) => Promise<void>;
  /** Delete a key. */
  delete: (key: string) => Promise<void>;
  /**
   * Atomic fixed-window counter. Creates the key at `1` with `ttlSeconds` on
   * first touch; the TTL is NOT extended on later increments (fixed window).
   * Returns the new value. Optional: when absent, sentinel emulates via get→set.
   */
  increment?: (key: string, ttlSeconds: number) => Promise<number>;
  /**
   * Atomic single-use consume: return the current value and delete it in one
   * step. Used for proof-of-work anti-replay. Optional: when absent, sentinel
   * falls back to DB-backed nonce storage.
   */
  getAndDelete?: (key: string) => Promise<string | null>;
  /**
   * Whether {@link getAndDelete} is a **genuinely atomic** read-and-delete
   * (e.g. a single-threaded in-process map, or Redis `GETDEL`).
   *
   * - `true` / absent → atomic. The driver guarantees that, for a given key,
   *   exactly one concurrent caller receives the stored value; every other
   *   caller gets `null`. Proof-of-work salt single-use is strictly enforced.
   * - `false` → the driver **emulates** `getAndDelete` with a separate read
   *   then delete (e.g. a TTL-only KV behind Better Auth's `secondaryStorage`
   *   that exposes no native `GETDEL`). Two isolates racing on the same key can
   *   both observe a non-null value before either deletes it, so a solved
   *   proof-of-work challenge could be **replayed once** under contention.
   *
   * Treated as atomic when absent so existing/custom stores keep their prior
   * behaviour; a driver that cannot guarantee atomicity should set it `false`
   * so {@link isAtomicConsume} reports the weaker guarantee and the plugin can
   * warn operators relying on strict PoW single-use.
   */
  atomicConsume?: boolean;
}

/**
 * Sentinel logger, matching the audit package's logger shape.
 */
export interface SentinelLogger {
  error: (message: string, ...args: unknown[]) => void;
  warn: (message: string, ...args: unknown[]) => void;
  info: (message: string, ...args: unknown[]) => void;
  debug: (message: string, ...args: unknown[]) => void;
}

/**
 * Tuning for the privacy-respecting visitor fingerprint (see
 * {@link SentinelOptions.fingerprint}).
 */
export interface VisitorFingerprintOptions {
  /**
   * Cookie lifetime in seconds. The id rotates naturally when the cookie
   * expires (the next request mints a fresh signed id). Default: 31_536_000 (1
   * year) — long enough to be a stable correlation axis, short enough to age out.
   */
  maxAgeSeconds?: number;
  /**
   * Predicate selecting which request paths get a visitor id issued/verified.
   * Defaults to issuing on every sentinel-watched path (any path a configured
   * detector matches). Widen it to fingerprint additional routes.
   */
  matches?: (path: string) => boolean;
}

/**
 * Top-level options for the `sentinel()` plugin.
 */
export interface SentinelOptions {
  /**
   * The detectors to run, in order. Defaults to a conservative built-in set
   * once detectors are implemented.
   */
  detectors?: Detector[];
  /**
   * The store backing counters, flags, and challenge anti-replay. Defaults to an
   * in-memory store (correct for single-instance; use a Redis/Valkey or
   * secondary-storage driver for multi-instance deployments).
   */
  store?: SentinelStore;
  /**
   * Global enforcement mode. `block` and `challenge` actions can be downgraded
   * to `log`-only with `"log"` (dry-run / observe mode). Defaults to `"enforce"`.
   */
  mode?: "enforce" | "log";
  /**
   * Fail-open (default) vs fail-closed when a detector or its dependency
   * (geoip db, external list) is unavailable. Fail-open never breaks auth
   * because a list/db is down.
   */
  failOpen?: boolean;
  /**
   * Proof-of-work challenge difficulty as leading-zero **bits** the client must
   * find. Higher = more work. Scaled up dynamically as a visitor's risk rises.
   * Default: 18.
   */
  challengeDifficulty?: number;
  /**
   * Lifetime of an issued proof-of-work challenge before it expires, in
   * milliseconds. A solved challenge must be submitted within this window.
   * Default: 120_000 (2 minutes).
   */
  challengeTtlMs?: number;
  /**
   * Lifetime of the short-lived `pow-ok` token minted after a solved challenge,
   * in milliseconds. The token gates the protected endpoint for this long.
   * Default: 300_000 (5 minutes).
   */
  challengeTokenTtlMs?: number;
  /**
   * Emit a one-time `warn` at init when the configured {@link SentinelOptions.store}
   * cannot perform a **strictly atomic** single-use consume (its
   * {@link SentinelStore.atomicConsume} is `false`) — e.g. a `secondaryStorage`
   * KV with no native `GETDEL`, where a solved proof-of-work challenge could be
   * replayed once under a tight race. The warning names the remediation (a
   * backend with native `GETDEL`, such as `redisStore()` on Redis ≥ 6.2 or any
   * Valkey).
   *
   * Default `true`. Set `false` to silence (e.g. when challenges are unused or
   * the racy single-use window is an accepted tradeoff).
   */
  warnOnRacyChallengeConsume?: boolean;
  /**
   * Run the matching detectors' `observe()` phase (with a `"failure"` outcome)
   * when the `before` hook is about to **enforce** a `block`/`challenge` verdict
   * — i.e. just before it throws the `APIError`.
   *
   * Better Auth skips the `after` hooks entirely when a `before` hook throws, so
   * a request sentinel blocks pre-auth never reaches the normal `observe()`
   * (after) phase. That silently undercounts: a credential-stuffing burst that
   * trips the threshold and starts getting blocked would stop incrementing its
   * own failure counter (each blocked attempt is conceptually a failed sign-in),
   * letting the counter age out of its fixed window even while the attack
   * continues. Running `observe({status:"failure"})` on the block path keeps
   * failure-counting detectors (credential-stuffing) accurate and lets a wired
   * `emit` see the blocked attempt as a sign-in failure.
   *
   * The observe pass runs *after* the `security_*` event is emitted and is fully
   * isolated (its errors are logged, never thrown), so it can never turn a block
   * into a 500. It is skipped in `mode:"log"` (nothing is enforced, so the
   * normal `after` hook still runs and observes) and when a valid proof-of-work
   * token satisfies a `challenge` (the request proceeds, so the `after` hook
   * observes the real outcome).
   *
   * Default `true`. Set `false` to restore the prior behaviour (a blocked
   * pre-auth request is never observed).
   */
  observeOnBlock?: boolean;
  /** Disable all detection (kill-switch / tests). */
  disabled?: boolean;
  /**
   * Privacy-respecting visitor fingerprint. When enabled (default), sentinel
   * issues a server-signed, rotating opaque visitor id on the first matching
   * request, sets it as an `httpOnly`+`SameSite=Lax` cookie (echoed in the
   * `X-Visitor-Id` response header), verifies it on later requests, and threads
   * the *trusted* id into {@link DetectorContext.visitorId} so detectors can use
   * it as a second counter axis (hashed). A presented id that fails signature
   * verification is discarded and a fresh one minted, so a forged header cannot
   * pollute or evade counters.
   *
   * Pass an object to tune issuance, `false` to disable entirely (detectors then
   * see `visitorId: null`).
   */
  fingerprint?: boolean | VisitorFingerprintOptions;
  /**
   * Sink for the `security_*` events sentinel emits on every non-allow decision.
   * Defaults to logging at `warn`. Forward into `better-auth-audit` to land
   * verdicts in the same trail / OpenTelemetry pipeline.
   */
  emit?: SecurityEventEmitter;
  /** Logger; defaults to Better Auth's context logger. */
  logger?: SentinelLogger;
  /** Clock injection for deterministic tests. */
  now?: () => Date;
}
