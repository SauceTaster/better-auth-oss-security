import { createHash } from "node:crypto";

import type { SentinelStore } from "../types";

/**
 * Report whether a store's {@link SentinelStore.getAndDelete} can be relied on
 * for strict single-use consume (proof-of-work salt anti-replay).
 *
 * A store is treated as atomic unless it explicitly declares
 * {@link SentinelStore.atomicConsume} `false` — the in-memory and native
 * Redis-`GETDEL` drivers are atomic, while the `secondaryStorage` driver's
 * emulated read-then-delete fallback sets the flag `false`. Callers that need
 * strict single-use (the PoW verify endpoint) can surface a warning when this
 * returns `false`.
 */
export function isAtomicConsume(
  store: Pick<SentinelStore, "atomicConsume">,
): boolean {
  return store.atomicConsume !== false;
}

/**
 * The fixed prefix every sentinel store key carries. Lets a shared backend
 * (the same Redis/Valkey / secondary-storage that already holds Better Auth sessions
 * and rate-limit state) be namespaced so sentinel keys never collide with
 * session tokens, the `active-sessions-*` lists, or the rate-limiter's keys.
 */
export const KEY_PREFIX = "sentinel";

/**
 * The delimiter joining key segments. Kept as `:` to match Better Auth's own
 * convention and Redis/Valkey tooling expectations (segment-aware key browsers).
 */
const SEP = ":";

/**
 * Build a namespaced store key from ordered segments.
 *
 * The result is `sentinel:<seg0>:<seg1>:…`. Subjects that carry PII (an IP,
 * an email) MUST be passed through {@link hashSubject} by the caller first, so
 * the store only ever holds opaque digests — never raw identifiers.
 *
 * @example
 * key("stuffing", "ip", hashSubject(ip)) // "sentinel:stuffing:ip:9f86d0…"
 */
export function key(...segments: Array<string | number>): string {
  return [KEY_PREFIX, ...segments].join(SEP);
}

/**
 * Hash a PII subject (IP address, email, fingerprint) into a stable, opaque
 * hex digest suitable for use as a key segment.
 *
 * A `pepper` may be supplied (e.g. the Better Auth server secret) so the
 * digests are not reversible by precomputed rainbow tables of common emails /
 * IPs. The pepper, when present, is prepended to the input before hashing.
 *
 * The digest is truncated to 32 hex chars (128 bits) — far beyond any
 * collision concern for counter keys, while keeping keys compact.
 *
 * @param subject - the raw PII value to hash; `null`/`undefined`/`""` yields the
 *   sentinel literal `"unknown"` so callers can still bucket anonymous traffic.
 * @param pepper - optional secret mixed into the digest.
 */
export function hashSubject(
  subject: string | null | undefined,
  pepper?: string,
): string {
  if (!subject) return "unknown";
  const h = createHash("sha256");
  if (pepper) h.update(pepper).update("\0");
  return h.update(subject).digest("hex").slice(0, 32);
}

/**
 * Build the anti-replay store key for a proof-of-work challenge salt. The salt is
 * already high-entropy random hex (not PII), so it is used verbatim as the final
 * segment — `sentinel:pow:<salt>`. Consuming this key via `getAndDelete` enforces
 * single-use, defeating solution replay.
 */
export function powSaltKey(salt: string): string {
  return key("pow", salt);
}
