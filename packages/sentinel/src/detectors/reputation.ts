import type { GenericEndpointContext } from "better-auth";
import { hashSubject, key } from "../store/keys";
import { flagRisk, readRiskFlag } from "../store/risk";
import type { Detector, DetectorContext, DetectorResult } from "../types";
import { ipInAnyCidr } from "../util/cidr";

/** The detector id for the suspicious-IP detector. */
const SUSPICIOUS_IP_DETECTOR_ID = "suspicious-ip";

/** The detector id for the stale-account detector. */
const STALE_ACCOUNT_DETECTOR_ID = "stale-account";

/**
 * The default paths the suspicious-IP detector watches: the sign-in and sign-up
 * entry points. Network reputation is evaluated from the request IP alone,
 * before the credential check, so it runs in the BEFORE phase.
 */
const DEFAULT_SUSPICIOUS_IP_PATHS = [
  "/sign-in/email",
  "/sign-in/username",
  "/sign-in/social",
  "/sign-up/email",
];

/**
 * The default paths the stale-account detector watches: the credential and
 * social sign-in routes, where a successful authentication re-activates a
 * possibly-dormant account.
 */
const DEFAULT_STALE_ACCOUNT_PATHS = [
  "/sign-in/email",
  "/sign-in/username",
  "/sign-in/social",
];

/**
 * A network-reputation verdict for an IP address. Every field is optional so a
 * deployment can wire only the signals it has data for (e.g. a Tor exit list
 * but no ASN database). A `null`/empty return abstains entirely.
 */
export interface IpReputation {
  /** The IP belongs to a hosting/datacenter/cloud ASN (not a residential ISP). */
  datacenter?: boolean;
  /** The IP is a known Tor exit node. */
  tor?: boolean;
  /** The IP is a known public VPN/proxy egress. */
  proxy?: boolean;
  /** The autonomous-system number the IP belongs to, when known (for metadata). */
  asn?: number | null;
  /** A human-readable organization/ASN name, when known (for metadata). */
  org?: string | null;
}

/**
 * Resolves an IP address to an {@link IpReputation}. Pluggable so the detector
 * never bundles a multi-megabyte GeoLite2-ASN database or a Tor exit list — a
 * deployment wires a lazy `maxmind` ASN reader and/or a cached Tor exit feed and
 * passes it in. Return `null`/`{}` to abstain (reputation unknown), which the
 * detector treats per the fail-open policy.
 */
export type IpReputationLookup = (
  ip: string,
) => IpReputation | null | Promise<IpReputation | null>;

/** Read the Better Auth server secret off the context to pepper hashed subjects. */
function resolveSecret(ctx: GenericEndpointContext): string | undefined {
  return (ctx as unknown as { context?: { secret?: string } }).context?.secret;
}

/** Pull a non-empty string off an unknown value, or `null`. */
function readString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

/**
 * Resolve a STABLE user subject for the request (identical across BEFORE and
 * AFTER phases): the body identifier (`email`/`username`/`identifier`), falling
 * back to the freshly minted session user's email/id for flows where the body
 * carries no identifier (e.g. a social callback).
 */
function resolveUserSubject(ctx: GenericEndpointContext): string | null {
  const anyCtx = ctx as unknown as {
    body?: { email?: unknown; username?: unknown; identifier?: unknown };
    context?: {
      newSession?: { user?: { id?: unknown; email?: unknown } } | null;
      session?: { user?: { id?: unknown; email?: unknown } } | null;
    };
  };
  const active = anyCtx.context?.newSession ?? anyCtx.context?.session ?? null;
  return (
    readString(anyCtx.body?.email) ??
    readString(anyCtx.body?.username) ??
    readString(anyCtx.body?.identifier) ??
    readString(active?.user?.email) ??
    readString(active?.user?.id)
  );
}

/**
 * Options for {@link suspiciousIpDetector}.
 *
 * The detector scores a request's *network origin* (not the credential) from up
 * to three independent signals and acts when the combined score crosses a band:
 *
 * 1. **CIDR allow/deny** — a hard, deployment-controlled override. A `deny`
 *    match blocks outright (score 100); an `allow` list, when set, abstains for
 *    listed ranges (a trusted office/VPN range is never flagged) and otherwise
 *    leaves the other signals to decide.
 * 2. **Reputation** — datacenter/cloud ASN, Tor exit, or public proxy via the
 *    pluggable {@link IpReputationLookup}. Each contributes a configurable score.
 * 3. **Corroboration** — a cross-detector risk flag previously raised on this IP
 *    by credential-stuffing or velocity (see {@link flagRisk}). On its own a
 *    datacenter IP is common (server-to-server, corporate egress); paired with a
 *    recent stuffing/velocity flag it is far more likely to be an attacker.
 */
export interface SuspiciousIpOptions {
  /**
   * Pluggable IP→reputation lookup (datacenter/Tor/proxy/ASN). Optional: without
   * it the detector relies on the CIDR lists + cross-detector flags alone.
   */
  reputation?: IpReputationLookup;
  /**
   * CIDR ranges (IPv4 or IPv6) that are always blocked, regardless of any other
   * signal. Evaluated first.
   */
  denyCidrs?: string[];
  /**
   * CIDR ranges that are always trusted: a match abstains (the IP is never
   * flagged by reputation/corroboration). Use for office/VPN egress that would
   * otherwise look like a datacenter.
   */
  allowCidrs?: string[];
  /**
   * Score added when the IP is a datacenter/cloud ASN. A datacenter IP alone is
   * common, so the default (40) sits *below* {@link blockScore} and only blocks
   * when corroborated. Default: 40.
   */
  datacenterScore?: number;
  /** Score added when the IP is a known Tor exit node. Default: 60. */
  torScore?: number;
  /** Score added when the IP is a known public VPN/proxy. Default: 50. */
  proxyScore?: number;
  /**
   * Score added when a cross-detector risk flag is already set on this IP
   * (credential-stuffing / velocity corroboration). Default: 50.
   */
  corroborationScore?: number;
  /**
   * Combined score (inclusive) at which the detector `block`s/`challenge`s. A
   * single weak signal (datacenter alone) stays below this; a strong signal
   * (Tor) or a corroborated weak one crosses it. Default: 60.
   */
  blockScore?: number;
  /**
   * The action when the score crosses {@link blockScore}. `block` (default)
   * hard-denies; `challenge` steps up with a proof-of-work round-trip.
   */
  action?: "block" | "challenge";
  /**
   * TTL (seconds) for the cross-detector IP risk flag this detector raises when
   * it fires, so a later run (or the stale-account detector) sees the
   * corroboration. Default: 3_600 (1 hour).
   */
  flagTtlSeconds?: number;
  /** The request paths this detector applies to. Default: sign-in + sign-up. */
  paths?: string[];
}

/**
 * A suspicious-IP detector.
 *
 * Runs in `detect()` (the BEFORE phase) and decides purely from the request IP's
 * network reputation + deployment CIDR policy + cross-detector corroboration —
 * before the credential check. Emits `security_suspicious_ip`.
 *
 * Fails open per the runner's policy: an absent IP, an unknown reputation, and a
 * sub-threshold score all abstain rather than block — network reputation never
 * denies a request it cannot place or that carries no strong signal. When it
 * *does* fire it also raises a cross-detector IP risk flag (see {@link flagRisk})
 * so the {@link staleAccountDetector} can use it as the required second signal.
 */
export function suspiciousIpDetector(
  options: SuspiciousIpOptions = {},
): Detector {
  const reputation = options.reputation;
  const denyCidrs = options.denyCidrs ?? [];
  const allowCidrs = options.allowCidrs ?? [];
  const datacenterScore = options.datacenterScore ?? 40;
  const torScore = options.torScore ?? 60;
  const proxyScore = options.proxyScore ?? 50;
  const corroborationScore = options.corroborationScore ?? 50;
  const blockScore = options.blockScore ?? 60;
  const action = options.action ?? "block";
  const flagTtlSeconds = options.flagTtlSeconds ?? 3_600;
  const paths = options.paths ?? DEFAULT_SUSPICIOUS_IP_PATHS;

  return {
    id: SUSPICIOUS_IP_DETECTOR_ID,
    matches: (path) => paths.includes(path),

    async detect(ctx): Promise<DetectorResult | null> {
      const ip = ctx.ipAddress ?? null;
      if (!ip) return null; // Cannot place an absent IP — abstain.
      const secret = resolveSecret(ctx.request);

      // 1. Hard CIDR deny — always blocks, highest precedence.
      if (denyCidrs.length > 0 && ipInAnyCidr(ip, denyCidrs)) {
        await flagRisk(
          ctx.store,
          "ip",
          ip,
          {
            reason: "cidr deny-list match",
            detector: SUSPICIOUS_IP_DETECTOR_ID,
            at: ctx.now().getTime(),
          },
          flagTtlSeconds,
          secret,
        );
        return {
          action,
          event: "security_suspicious_ip",
          reason: "suspicious ip: CIDR deny-list match",
          score: 100,
          ttl: flagTtlSeconds,
          code: action === "challenge" ? "CHALLENGE_REQUIRED" : "SUSPICIOUS_IP",
          metadata: {
            detector: SUSPICIOUS_IP_DETECTOR_ID,
            signals: ["deny_cidr"],
          },
        };
      }

      // 2. Hard CIDR allow — a trusted range short-circuits the soft signals.
      if (allowCidrs.length > 0 && ipInAnyCidr(ip, allowCidrs)) {
        return null;
      }

      // 3. Soft signals: reputation + cross-detector corroboration.
      const rep = reputation ? await reputation(ip) : null;
      const signals: string[] = [];
      let score = 0;

      if (rep?.datacenter) {
        score += datacenterScore;
        signals.push("datacenter");
      }
      if (rep?.tor) {
        score += torScore;
        signals.push("tor");
      }
      if (rep?.proxy) {
        score += proxyScore;
        signals.push("proxy");
      }

      const corroboration = await readRiskFlag(ctx.store, "ip", ip, secret);
      if (corroboration) {
        score += corroborationScore;
        signals.push("corroborated");
      }

      score = Math.min(100, score);
      if (score < blockScore) return null; // Fail-open: weak/absent signal.

      // Refresh the IP risk flag so the corroboration window slides forward and
      // the stale-account detector can read it as a second signal.
      await flagRisk(
        ctx.store,
        "ip",
        ip,
        {
          reason: `reputation signals: ${signals.join(",")}`,
          detector: SUSPICIOUS_IP_DETECTOR_ID,
          at: ctx.now().getTime(),
        },
        flagTtlSeconds,
        secret,
      );

      return {
        action,
        event: "security_suspicious_ip",
        reason: `suspicious ip: ${signals.join(", ")} (score ${score})`,
        score,
        ttl: flagTtlSeconds,
        code: action === "challenge" ? "CHALLENGE_REQUIRED" : "SUSPICIOUS_IP",
        metadata: {
          detector: SUSPICIOUS_IP_DETECTOR_ID,
          signals,
          score,
          asn: rep?.asn ?? null,
          org: rep?.org ?? null,
          corroboratedBy: corroboration?.detector ?? null,
        },
      };
    },
  };
}

/** The persisted last-seen timestamp for a user, JSON-encoded in the store. */
interface StaleLastSeen {
  /** Epoch-ms timestamp of the user's previous successful sign-in. */
  at: number;
}

/**
 * Options for {@link staleAccountDetector}.
 *
 * The detector flags a sign-in to a *dormant* account (one that has not signed
 * in for {@link dormantDays}) **only when a second, independent risk signal is
 * present** — a cross-detector risk flag on the request IP or on the user. A
 * dormant account re-activating is normal; a dormant account re-activating from
 * a flagged IP (or itself recently flagged) is the account-takeover pattern.
 * Because dormancy is only knowable once the user is identified, the flagging
 * sign-in itself succeeds (`observe`) and the *next* attempt is stepped up
 * (`detect`) — a step-up (default `challenge`), not a hard lockout.
 */
export interface StaleAccountOptions {
  /**
   * Days of inactivity after which an account is considered dormant. Default: 90.
   */
  dormantDays?: number;
  /**
   * How long (seconds) the last-seen timestamp and a raised flag persist.
   * Default: 31_536_000 (1 year) — last-seen must outlive {@link dormantDays} to
   * be useful, so it defaults well beyond the dormancy window.
   */
  ttlSeconds?: number;
  /**
   * How long (seconds) a flagged dormant re-activation stays challenge-gated.
   * Default: 86_400 (1 day).
   */
  flagTtlSeconds?: number;
  /**
   * The action when a flagged user next authenticates. `challenge` (default) is
   * a step-up, not a lockout; `block` hard-denies.
   */
  action?: "challenge" | "block";
  /**
   * Require a corroborating second signal before flagging a dormant
   * re-activation. Default `true` (the safe posture — dormancy alone is benign).
   * Set `false` to flag *every* dormant re-activation (e.g. a high-security
   * deployment that wants to step up any long-idle login).
   */
  requireSecondSignal?: boolean;
  /** The request paths this detector applies to. Default: the sign-in routes. */
  paths?: string[];
}

/** Build the per-user last-seen key (hashed subject). */
function staleLastSeenKey(userDigest: string): string {
  return key(STALE_ACCOUNT_DETECTOR_ID, "last", userDigest);
}

/** Build the per-user "flagged dormant re-activation" key. */
function staleFlagKey(userDigest: string): string {
  return key(STALE_ACCOUNT_DETECTOR_ID, "flag", userDigest);
}

/**
 * A stale-account (dormant re-activation) detector.
 *
 * Wiring:
 * - `observe()` (after a *successful* sign-in) reads the user's stored last-seen
 *   timestamp. If the gap exceeds {@link StaleAccountOptions.dormantDays} AND
 *   (when {@link StaleAccountOptions.requireSecondSignal}) a cross-detector risk
 *   flag is set on the request IP or the user, it flags the account and emits
 *   `security_stale_account`. The last-seen timestamp is then advanced.
 * - `detect()` (before the handler) steps up (challenge) / blocks a user flagged
 *   by a recent dormant re-activation, before their credentials are checked.
 *
 * The user subject is hashed with the server secret as a pepper, so the store
 * holds no raw PII. Pure function of `(ctx)` with an injectable clock.
 */
export function staleAccountDetector(
  options: StaleAccountOptions = {},
): Detector {
  const dormantDays = options.dormantDays ?? 90;
  const ttlSeconds = options.ttlSeconds ?? 31_536_000;
  const flagTtlSeconds = options.flagTtlSeconds ?? 86_400;
  const action = options.action ?? "challenge";
  const requireSecondSignal = options.requireSecondSignal ?? true;
  const paths = options.paths ?? DEFAULT_STALE_ACCOUNT_PATHS;
  const dormantMs = dormantDays * 24 * 60 * 60 * 1000;

  /** The hashed user subject for this request, or `null` when unresolvable. */
  function userDigest(ctx: DetectorContext): string | null {
    const secret = resolveSecret(ctx.request);
    const subject = resolveUserSubject(ctx.request);
    return subject ? hashSubject(subject, secret) : null;
  }

  return {
    id: STALE_ACCOUNT_DETECTOR_ID,
    matches: (path) => paths.includes(path),

    async detect(ctx): Promise<DetectorResult | null> {
      const digest = userDigest(ctx);
      if (!digest) return null;
      const flagged = await ctx.store.get(staleFlagKey(digest));
      if (!flagged) return null;

      let metadata: Record<string, unknown> = {
        detector: STALE_ACCOUNT_DETECTOR_ID,
      };
      try {
        const parsed = JSON.parse(flagged) as Record<string, unknown>;
        metadata = { ...metadata, ...parsed };
      } catch {
        /* flag carried no structured payload */
      }

      return {
        action,
        event: "security_stale_account",
        reason:
          "stale account: dormant re-activation flagged by a prior risk signal",
        score: 70,
        ttl: flagTtlSeconds,
        code: action === "challenge" ? "CHALLENGE_REQUIRED" : "STALE_ACCOUNT",
        metadata,
      };
    },

    async observe(ctx, outcome): Promise<void> {
      if (outcome.status !== "success") return;
      const digest = userDigest(ctx);
      if (!digest) return;
      const now = ctx.now().getTime();

      const prevRaw = await ctx.store.get(staleLastSeenKey(digest));
      let prev: StaleLastSeen | null = null;
      if (prevRaw) {
        try {
          prev = JSON.parse(prevRaw) as StaleLastSeen;
        } catch {
          prev = null;
        }
      }

      // Always advance last-seen so the next comparison is against this login.
      await ctx.store.set(
        staleLastSeenKey(digest),
        JSON.stringify({ at: now } satisfies StaleLastSeen),
        ttlSeconds,
      );

      if (!prev) return; // First observation: no dormancy gap to measure.
      const idleMs = now - prev.at;
      if (idleMs < dormantMs) return; // Account was active recently — benign.

      // Dormant. Require a corroborating second signal unless explicitly opted
      // out, so a routine long-idle login is not stepped up on its own.
      const secret = resolveSecret(ctx.request);
      let secondSignal: string | null = null;
      if (requireSecondSignal) {
        const ip = ctx.ipAddress ?? null;
        const ipFlag = ip
          ? await readRiskFlag(ctx.store, "ip", ip, secret)
          : null;
        if (ipFlag) {
          secondSignal = `ip:${ipFlag.detector}`;
        } else {
          const subject = resolveUserSubject(ctx.request);
          const userFlag = subject
            ? await readRiskFlag(ctx.store, "user", subject, secret)
            : null;
          if (userFlag) secondSignal = `user:${userFlag.detector}`;
        }
        if (!secondSignal) return; // Dormant but uncorroborated — abstain.
      }

      const idleDays = Math.round(idleMs / (24 * 60 * 60 * 1000));
      await ctx.store.set(
        staleFlagKey(digest),
        JSON.stringify({
          detector: STALE_ACCOUNT_DETECTOR_ID,
          idleDays,
          secondSignal,
        }),
        flagTtlSeconds,
      );
    },
  };
}
