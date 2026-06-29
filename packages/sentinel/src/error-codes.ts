/**
 * The error codes sentinel surfaces to clients when a detector blocks a request.
 *
 * These are returned as the `code`/`message` on the thrown `APIError` (and
 * re-exported on the plugin's `$ERROR_CODES` so they appear on the typed client),
 * mirroring Better Auth's own plugin convention. `code` is a stable
 * SCREAMING_SNAKE_CASE token suitable for programmatic handling; `message` is the
 * human-readable default.
 *
 * The map is intentionally aligned with the `security_*` audit event taxonomy so
 * a blocked verdict and its emitted event are trivially correlated downstream.
 */
export const SENTINEL_ERROR_CODES = {
  /** Generic block by a configured rule/detector with no more specific code. */
  BLOCKED_BY_RULE: "Request blocked by a security rule",
  /** Request originated from a disallowed geography (geo allow/deny list). */
  GEO_BLOCKED: "Request blocked by geographic restrictions",
  /** Request was identified as automated/bot traffic. */
  BOT_DETECTED: "Request blocked: automated traffic detected",
  /** Successful auth from a geographically impossible location vs. last-seen. */
  IMPOSSIBLE_TRAVEL: "Request blocked: impossible travel detected",
  /** A per-visitor velocity / rate-limit threshold was exceeded. */
  RATE_LIMIT_EXCEEDED: "Too many requests",
  /** Request originated from a network with poor reputation (datacenter / Tor / deny-list). */
  SUSPICIOUS_IP: "Request blocked: suspicious network origin",
  /** A dormant account re-activated alongside a second risk signal. */
  STALE_ACCOUNT: "Account flagged: dormant re-activation",
  /** A proof-of-work (or other) challenge must be solved before proceeding. */
  CHALLENGE_REQUIRED: "Security challenge required",
} as const;

/**
 * The union of stable sentinel error code keys. Use to type-narrow handling of
 * a thrown `APIError.body.code`.
 */
export type SentinelErrorCode = keyof typeof SENTINEL_ERROR_CODES;
