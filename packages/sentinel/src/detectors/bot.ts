import type { GenericEndpointContext } from "better-auth";
import { hashSubject, key } from "../store/keys";
import type { Detector, DetectorContext, DetectorResult } from "../types";

/** The detector id, used for keys, logging, and the emitted event metadata. */
const DETECTOR_ID = "bot";

/**
 * The default paths the bot detector watches: the auth entry points where
 * automated abuse concentrates (sign-up, both credential sign-in flows, and the
 * password-reset request). Widen via {@link BotOptions.paths}.
 */
const DEFAULT_PATHS = [
  "/sign-up/email",
  "/sign-in/email",
  "/sign-in/username",
  "/forget-password",
];

/**
 * A conservative, vendored regex matching the user-agent strings of common
 * crawlers, HTTP libraries, and headless automation tools. Deliberately small
 * and high-precision (matches tokens that legitimate *interactive* browsers
 * never send) so it is unlikely to false-positive on a real user; deployments
 * that want the full `isbot` corpus can pass {@link BotOptions.isBotUserAgent}.
 *
 * The list leans on stable, self-identifying tokens: search/SEO crawlers, the
 * ubiquitous scripting clients (`curl`, `wget`, `python-requests`, …), and the
 * headless-automation signatures (`HeadlessChrome`, `puppeteer`, `playwright`,
 * `phantomjs`). Case-insensitive.
 */
const BOT_UA_REGEX =
  /(bot\b|crawl|spider|slurp|mediapartners|adsbot|bingpreview|facebookexternalhit|whatsapp|telegrambot|headlesschrome|phantomjs|puppeteer|playwright|selenium|webdriver|curl\/|wget\/|python-requests|python-urllib|go-http-client|java\/|okhttp|libwww-perl|httpclient|axios\/|node-fetch|got\s|scrapy|httrack|apache-httpclient)/i;

/**
 * Options for {@link botDetector}.
 *
 * The detector computes a single 0..100 risk score from three independent,
 * purely-local signals and maps the score onto an action via configurable
 * thresholds:
 *
 *  1. **User-agent** — a known-bot UA (or a missing/blank UA) is the strongest
 *     signal.
 *  2. **Header anomalies** — a real browser sends an `Accept` header and the
 *     `Sec-Fetch-*` family; their absence on a same-site form POST is suspicious
 *     (scripted clients routinely omit them). Each missing header adds points.
 *  3. **Behavioral burst-rate** — a fixed-window per-visitor request counter in
 *     the {@link SentinelStore}; an abnormally fast burst from one visitor adds
 *     points on top of the static signals.
 *
 * No network calls and (apart from the optional burst counter) no I/O, so the
 * static portion is a deterministic pure function of the request — trivially
 * unit-testable against the in-memory store.
 */
export interface BotOptions {
  /**
   * The request paths this detector applies to. Default: sign-up, both
   * credential sign-in flows, and forget-password.
   */
  paths?: string[];
  /**
   * Score (and above) at which the detector `block`s. Default: 80. A request
   * that scores at or above this is denied outright.
   */
  blockScore?: number;
  /**
   * Score (and above, but below {@link blockScore}) at which the detector
   * `challenge`s with a proof-of-work round-trip. Default: 50.
   */
  challengeScore?: number;
  /**
   * Override the user-agent classifier. Return `true` to treat the UA as a bot
   * (e.g. plug in the `isbot` package). Defaults to the bundled
   * {@link BOT_UA_REGEX}. A `null`/empty UA is always treated as suspicious
   * regardless of this hook.
   */
  isBotUserAgent?: (userAgent: string) => boolean;
  /**
   * Points added to the score for a known-bot user-agent. Default: 80 (enough to
   * block on its own at the default threshold).
   */
  uaScore?: number;
  /**
   * Points added when the UA is missing/blank entirely. Default: 60 (challenge
   * on its own; a missing UA is suspicious but slightly weaker than a positively
   * self-identifying bot token, which can be a benign crawler).
   */
  missingUaScore?: number;
  /**
   * Points added per missing browser-fidelity header (`Accept`, `Sec-Fetch-Mode`,
   * `Sec-Fetch-Site`). Default: 15 each. Three missing headers ⇒ 45, which alone
   * stays just under the default challenge threshold; combined with any other
   * signal it tips over.
   */
  headerAnomalyScore?: number;
  /**
   * Enable the behavioral burst-rate signal. When set, the detector keeps a
   * fixed-window per-visitor request counter and adds {@link burstScore} once the
   * count exceeds {@link burst.max} within {@link burst.window} seconds.
   * Disabled by default (static signals only).
   */
  burst?: {
    /** Fixed-window length in **seconds**. */
    window: number;
    /** Requests within the window above which the burst signal fires. */
    max: number;
  };
  /**
   * Points added when the burst-rate signal fires. Default: 40. Combined with
   * the (default 45) header anomalies of a scripted client this tips a fast
   * burst into the block band.
   */
  burstScore?: number;
  /**
   * The action when the score lands in the block band. Defaults to `block`; set
   * to `challenge` to never hard-deny (e.g. while tuning thresholds).
   */
  action?: "block" | "challenge" | "log";
  /**
   * Mix the `x-visitor-id` request header into the burst-counter key (in
   * addition to the server-resolved IP) so distinct visitors behind one IP get
   * independent burst windows.
   *
   * ⚠️ **Default: `false` (security).** Mirrors {@link VelocityOptions.useVisitorId}:
   * `x-visitor-id` is client-supplied and rotatable, so folding it into a
   * counter key lets an attacker mint a fresh burst window every request and
   * evade the burst signal. Only enable it when you issue `x-visitor-id` as a
   * server-signed token a client cannot forge (e.g. via `sentinelClient`'s
   * server-issued fingerprint). When in doubt, leave it off (IP-only burst key).
   */
  useVisitorId?: boolean;
}

/** Read a header off whatever shape the endpoint context exposes. */
function header(ctx: GenericEndpointContext, name: string): string | null {
  const anyCtx = ctx as unknown as { headers?: Headers; request?: Request };
  return (
    anyCtx.headers?.get(name) ?? anyCtx.request?.headers?.get(name) ?? null
  );
}

/** Read the Better Auth server secret off the context to pepper hashed subjects. */
function resolveSecret(ctx: GenericEndpointContext): string | undefined {
  return (ctx as unknown as { context?: { secret?: string } }).context?.secret;
}

/** Build the fixed-window burst-counter key for a hashed visitor. */
function burstKey(visitorDigest: string): string {
  return key(DETECTOR_ID, "burst", visitorDigest);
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
 * Map a 0..100 score onto the configured action band:
 *  - `>= blockScore` ⇒ block band (the configured {@link BotOptions.action})
 *  - `>= challengeScore` ⇒ challenge
 *  - below ⇒ allow (`null`)
 */
function actionForScore(
  score: number,
  blockScore: number,
  challengeScore: number,
  blockAction: "block" | "challenge" | "log",
): "block" | "challenge" | "log" | null {
  if (score >= blockScore) return blockAction;
  if (score >= challengeScore) return "challenge";
  return null;
}

/**
 * A layered bot-detection detector.
 *
 * Each request to a watched path accrues a 0..100 risk score from three
 * independent local signals — user-agent classification, missing
 * browser-fidelity headers, and (optionally) a behavioral burst-rate from the
 * store — and the score is mapped onto allow / challenge / block bands via
 * configurable thresholds. The default configuration is conservative: a single
 * static signal challenges, a positively-identified bot UA blocks, and a benign
 * browser (real UA + `Accept` + `Sec-Fetch-*`) scores 0 and passes untouched.
 *
 * The static portion runs entirely in `detect()` (the BEFORE phase) and is a
 * pure function of the request headers; the optional burst counter is the only
 * store touch. Emits `security_bot_blocked` whenever the score crosses a band.
 */
export function botDetector(options: BotOptions = {}): Detector {
  const paths = options.paths ?? DEFAULT_PATHS;
  const blockScore = options.blockScore ?? 80;
  const challengeScore = options.challengeScore ?? 50;
  const isBotUa =
    options.isBotUserAgent ?? ((ua: string) => BOT_UA_REGEX.test(ua));
  const uaScore = options.uaScore ?? 80;
  const missingUaScore = options.missingUaScore ?? 60;
  const headerAnomalyScore = options.headerAnomalyScore ?? 15;
  const burstScore = options.burstScore ?? 40;
  const burst = options.burst;
  const blockAction = options.action ?? "block";
  // Default OFF: x-visitor-id is client-controlled and rotatable, so keying the
  // burst counter on it is a bypass. Opt in only with a server-signed visitor id.
  const useVisitorId = options.useVisitorId ?? false;

  /** The hashed per-visitor digest for the burst counter (IP + optional visitor id). */
  function visitorDigest(ctx: DetectorContext): string {
    const secret = resolveSecret(ctx.request);
    const ip = ctx.ipAddress ?? "unknown";
    const parts = useVisitorId && ctx.visitorId ? `${ip}|${ctx.visitorId}` : ip;
    return hashSubject(parts, secret);
  }

  return {
    id: DETECTOR_ID,
    matches: (path) => paths.includes(path),

    async detect(ctx: DetectorContext): Promise<DetectorResult | null> {
      let score = 0;
      const signals: string[] = [];

      // --- Signal 1: user-agent ------------------------------------------
      const ua = ctx.userAgent?.trim() ?? "";
      if (ua.length === 0) {
        score += missingUaScore;
        signals.push("missing-ua");
      } else if (isBotUa(ua)) {
        score += uaScore;
        signals.push("bot-ua");
      }

      // --- Signal 2: header anomalies ------------------------------------
      // A real interactive browser sends an Accept header and the Sec-Fetch-*
      // family on a navigation/form POST. Scripted HTTP clients routinely omit
      // them. Each absence is a (weak) anomaly; several together are telling.
      const anomalies: string[] = [];
      if (!header(ctx.request, "accept")) anomalies.push("accept");
      if (!header(ctx.request, "sec-fetch-mode"))
        anomalies.push("sec-fetch-mode");
      if (!header(ctx.request, "sec-fetch-site"))
        anomalies.push("sec-fetch-site");
      if (anomalies.length > 0) {
        score += anomalies.length * headerAnomalyScore;
        signals.push(`missing-headers:${anomalies.join(",")}`);
      }

      // --- Signal 3: behavioral burst-rate (optional) --------------------
      if (burst) {
        const digest = visitorDigest(ctx);
        const count = await bumpCount(ctx, burstKey(digest), burst.window);
        if (count > burst.max) {
          score += burstScore;
          signals.push(`burst:${count}/${burst.max}`);
        }
      }

      score = Math.min(100, score);
      const action = actionForScore(
        score,
        blockScore,
        challengeScore,
        blockAction,
      );
      if (action === null) return null;

      return {
        action,
        event: "security_bot_blocked",
        reason: `bot score ${score} (${signals.join(" ")})`,
        score,
        code: action === "block" ? "BOT_DETECTED" : "CHALLENGE_REQUIRED",
        metadata: {
          detector: DETECTOR_ID,
          score,
          signals,
        },
      };
    },
  };
}
