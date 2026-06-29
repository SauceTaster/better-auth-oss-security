import type { SentinelStore } from "../types";
import { hashSubject, key } from "./keys";

/**
 * A cross-detector risk-flag store. Detectors that *observe* an abuse signal
 * (credential stuffing, velocity bursts, a far/fast jump) can durably flag a
 * subject (an IP or a user) as "recently risky", and other detectors that fire
 * on a *second* signal (suspicious-IP corroboration, stale-account step-up) can
 * cheaply read that flag to require corroboration before acting.
 *
 * Keeping the flag in the shared {@link SentinelStore} — rather than each
 * detector reaching into another detector's private counter key — keeps the
 * coupling explicit and driver-agnostic (memory / redis [Redis or Valkey] /
 * secondaryStorage all support get/set/delete). The flag value is a short JSON payload (the reason +
 * the emitting detector + the epoch-ms timestamp) so a reader can surface *why*
 * a subject was flagged in its own metadata.
 *
 * The subject (IP / user identifier) is hashed with the server secret as a
 * pepper before it becomes a key segment, so the store never holds raw PII.
 */

/** The namespace segment all cross-detector risk flags live under. */
const RISK_NS = "risk";

/**
 * The kind of subject a risk flag is keyed on. An `ip` flag corroborates
 * network-level reputation (suspicious-IP); a `user` flag corroborates an
 * account-level anomaly (stale-account step-up).
 */
export type RiskSubjectKind = "ip" | "user";

/** The structured payload stored under a risk flag. */
export interface RiskFlag {
  /** Human-readable reason the subject was flagged. */
  reason: string;
  /** The id of the detector that raised the flag. */
  detector: string;
  /** Epoch-ms timestamp the flag was raised. */
  at: number;
}

/** Build the namespaced key for a risk flag on a hashed subject. */
function riskKey(kind: RiskSubjectKind, subjectDigest: string): string {
  return key(RISK_NS, kind, subjectDigest);
}

/**
 * Raise a cross-detector risk flag on a subject for `ttlSeconds`.
 *
 * @param store - the sentinel store.
 * @param kind - whether the subject is an IP or a user.
 * @param subject - the raw subject (IP / user id); hashed with `secret` before keying.
 * @param flag - the structured reason/detector/timestamp payload.
 * @param ttlSeconds - how long the flag persists.
 * @param secret - optional server secret peppering the hashed subject.
 */
export async function flagRisk(
  store: SentinelStore,
  kind: RiskSubjectKind,
  subject: string,
  flag: RiskFlag,
  ttlSeconds: number,
  secret?: string,
): Promise<void> {
  const digest = hashSubject(subject, secret);
  await store.set(riskKey(kind, digest), JSON.stringify(flag), ttlSeconds);
}

/**
 * Read a cross-detector risk flag for a subject, or `null` when none is set
 * (or the stored value is unparseable). Pure read — never mutates the store.
 *
 * @param store - the sentinel store.
 * @param kind - whether the subject is an IP or a user.
 * @param subject - the raw subject (IP / user id); hashed with `secret` before keying.
 * @param secret - optional server secret peppering the hashed subject.
 */
export async function readRiskFlag(
  store: SentinelStore,
  kind: RiskSubjectKind,
  subject: string,
  secret?: string,
): Promise<RiskFlag | null> {
  const digest = hashSubject(subject, secret);
  const raw = await store.get(riskKey(kind, digest));
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as RiskFlag;
    if (parsed && typeof parsed.reason === "string") return parsed;
    return null;
  } catch {
    return null;
  }
}
