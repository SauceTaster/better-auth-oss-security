import type { Detector } from "../types";
import {
  type CredentialStuffingOptions,
  credentialStuffingDetector,
} from "./credential-stuffing";
import { type VelocityRule, velocityDetector } from "./velocity";

/**
 * The auth routes the conservative default velocity rule guards. These are the
 * unauthenticated, abuse-prone entry points where an out-of-the-box rate cap is
 * almost always wanted: the credential and registration endpoints plus the
 * password-recovery / email-OTP request routes that an attacker can hammer to
 * enumerate accounts or burn a victim's inbox.
 */
const DEFAULT_VELOCITY_PATHS = [
  "/sign-in/email",
  "/sign-in/username",
  "/sign-up/email",
  "/forget-password",
  "/request-password-reset",
  "/email-otp/send-verification-otp",
  "/two-factor/send-otp",
  "/phone-number/send-otp",
] as const;

/** Options for {@link defaultDetectors}. */
export interface DefaultDetectorsOptions {
  /**
   * Tune the bundled {@link credentialStuffingDetector}. Merged over the
   * conservative defaults (the default `action` stays `challenge`). Pass `false`
   * to drop credential-stuffing from the default set entirely.
   */
  credentialStuffing?: CredentialStuffingOptions | false;
  /**
   * Tune the bundled {@link velocityDetector}. By default a single fixed-window
   * rule caps each of {@link DEFAULT_VELOCITY_PATHS} at `max` requests per
   * `windowSeconds` (per IP — `useVisitorId` stays off so the client header
   * can't be rotated to mint fresh buckets) and answers with a `challenge`
   * rather than a hard 429. Pass `false` to drop velocity, or supply explicit
   * `rules` to replace the default rule wholesale.
   */
  velocity?: DefaultVelocityOptions | false;
}

/** Tuning for the default velocity rule (a convenience over hand-writing rules). */
export interface DefaultVelocityOptions {
  /** Fixed-window length in seconds. Default: 60. */
  windowSeconds?: number;
  /** Max requests per visitor within the window before tripping. Default: 30. */
  max?: number;
  /** The action on a trip. Default: `challenge` (less disruptive than a 429). */
  action?: "block" | "challenge";
  /**
   * Replace the default single-rule set entirely. When provided, `windowSeconds`
   * /`max` are ignored and these rules are used as-is.
   */
  rules?: VelocityRule[];
  /**
   * The paths the default rule guards. Ignored when `rules` is supplied.
   * Defaults to {@link DEFAULT_VELOCITY_PATHS}.
   */
  paths?: readonly string[];
}

/**
 * Build the conservative, out-of-the-box detector set used by `sentinel()` when
 * no explicit `detectors` array is configured.
 *
 * The defaults are deliberately the *cheap, local, low-false-positive* detectors
 * — they make no outbound network calls and need no external data wiring, so
 * enabling them by default can never add latency to or break the auth path
 * because of a third-party outage:
 *
 * - {@link credentialStuffingDetector} — counts failed logins per IP and per
 *   account and `challenge`s (proof-of-work) once a threshold trips. Resets on a
 *   successful login.
 * - {@link velocityDetector} — a single fixed-window per-IP rate cap across the
 *   abuse-prone unauthenticated routes, also defaulting to `challenge`.
 *
 * Both default to `challenge` rather than `block`, so a legitimate user caught
 * in a shared-NAT false positive solves a quick PoW instead of being locked out.
 *
 * Heavier or wiring-dependent detectors (bot, compromised-password, geo /
 * impossible-travel, suspicious-IP, stale-account, disposable-email) are
 * intentionally **not** in this set — they either make an outbound call
 * (compromised-password), need a pluggable lookup to be useful (geo, reputation)
 * or carry a higher false-positive risk on server-to-server calls (bot), so a
 * deployment opts into them explicitly. Compose them by passing your own
 * `detectors` array (you can spread `defaultDetectors()` into it).
 *
 * @example
 * ```ts
 * // Inert no more: a bare sentinel() now challenges stuffing + velocity bursts.
 * sentinel();
 *
 * // Explicitly, plus an opt-in heavier detector:
 * sentinel({
 *   detectors: [...defaultDetectors(), botDetector()],
 * });
 *
 * // Tune the defaults:
 * sentinel({
 *   detectors: defaultDetectors({
 *     velocity: { max: 10, windowSeconds: 60, action: "block" },
 *   }),
 * });
 * ```
 */
export function defaultDetectors(
  options: DefaultDetectorsOptions = {},
): Detector[] {
  const detectors: Detector[] = [];

  if (options.credentialStuffing !== false) {
    detectors.push(
      credentialStuffingDetector({
        action: "challenge",
        ...options.credentialStuffing,
      }),
    );
  }

  if (options.velocity !== false) {
    const velocity = options.velocity ?? {};
    const action = velocity.action ?? "challenge";
    const rules: VelocityRule[] =
      velocity.rules ?? buildDefaultVelocityRules(velocity);
    detectors.push(velocityDetector({ rules, action }));
  }

  return detectors;
}

/** Construct the single default velocity rule from the convenience knobs. */
function buildDefaultVelocityRules(
  velocity: DefaultVelocityOptions,
): VelocityRule[] {
  const window = velocity.windowSeconds ?? 60;
  const max = velocity.max ?? 30;
  const paths = velocity.paths ?? DEFAULT_VELOCITY_PATHS;
  const pathSet = new Set<string>(paths);
  return [
    {
      id: "default",
      window,
      max,
      pathMatcher: (path) => pathSet.has(path),
    },
  ];
}

export { DEFAULT_VELOCITY_PATHS };
