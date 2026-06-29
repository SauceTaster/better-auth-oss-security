import type { GenericEndpointContext } from "better-auth";

/**
 * The canonical set of audit event names. These mirror the event names tracked
 * by the paid `@better-auth/infra` `dash()` plugin so that downstream consumers
 * (dashboards, SIEM rules) can be reused. The type is intentionally open
 * (`| (string & {})`) so custom events can be emitted via `ctx.context` helpers.
 */
export type AuditEventName =
  // User
  | "user_signed_up"
  | "user_profile_updated"
  | "user_profile_image_updated"
  | "user_email_verified"
  | "user_banned"
  | "user_unbanned"
  | "user_deleted"
  // Session
  | "user_signed_in"
  | "user_sign_in_failed"
  | "user_signed_out"
  | "two_factor_failed"
  | "email_otp_verification_failed"
  | "password_reset_failed"
  | "password_change_failed"
  | "session_created"
  | "session_revoked"
  | "sessions_revoked_all"
  | "user_impersonated"
  | "user_impersonation_stopped"
  // Two-factor lifecycle
  | "two_factor_enabled"
  | "two_factor_disabled"
  | "two_factor_backup_codes_generated"
  // Admin actions (acting on another user)
  | "admin_user_created"
  | "admin_user_role_set"
  | "admin_user_password_set"
  | "admin_user_session_revoked"
  | "admin_user_sessions_revoked"
  // Account
  | "account_linked"
  | "account_unlinked"
  | "password_changed"
  | "user_email_change_requested"
  // Verification
  | "password_reset_requested"
  | "password_reset_completed"
  | "email_verification_sent"
  // Organization
  | "organization_created"
  | "organization_updated"
  | "member_added"
  | "member_removed"
  | "member_role_updated"
  | "member_invited"
  | "invite_accepted"
  | "invite_rejected"
  | "invite_cancelled"
  | "team_created"
  | "team_updated"
  | "team_deleted"
  | "team_member_added"
  | "team_member_removed"
  | "organization_deleted"
  | "member_left"
  | "organization_role_created"
  | "organization_role_updated"
  | "organization_role_deleted"
  // Security (emitted by the companion `sentinel` plugin)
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
  | "security_stale_account"
  // allow custom event names
  | (string & {});

export type AuditStatus = "success" | "failure";

/**
 * A single audit event. This is the shape passed to every sink and (for the
 * database sink) persisted to the `auditLog` table.
 */
export interface AuditEvent {
  /** Stable unique id (also used as an idempotency key for downstream dedup). */
  id: string;
  /** Event name, e.g. `user_signed_in`. */
  eventType: AuditEventName;
  /** The subject user the event is about. */
  userId?: string | null;
  /** Organization the event is scoped to, when applicable. */
  organizationId?: string | null;
  /**
   * A human-meaningful identifier for the actor/subject (email, username, ...).
   * Mirrors `eventData.identifier` in the paid plugin's query filters.
   */
  identifier?: string | null;
  /** Session id associated with the request, when available. */
  sessionId?: string | null;
  /**
   * The principal that performed the action. Differs from `userId` for
   * admin/impersonation actions. Defaults to `userId`.
   */
  actorId?: string | null;
  /** Best-effort client IP. */
  ipAddress?: string | null;
  /** Client user-agent string. */
  userAgent?: string | null;
  /** Auth method, e.g. `email`, `google`, `passkey`. */
  method?: string | null;
  /** Request path that produced the event, e.g. `/sign-in/email`. */
  path?: string | null;
  /** Whether the operation succeeded or failed. */
  status?: AuditStatus | null;
  /** Arbitrary structured metadata. */
  metadata?: Record<string, unknown> | null;
  /** When the event occurred. */
  createdAt: Date;
}

/**
 * The persisted row shape for the database sink. Identical to {@link AuditEvent}
 * except that `metadata` is serialized to a JSON string for broad adapter
 * compatibility.
 */
export interface AuditLogRecord
  extends Omit<AuditEvent, "metadata" | "eventType"> {
  eventType: string;
  metadata?: string | null;
}

export interface AuditSinkInitContext {
  /** The fully initialized Better Auth context. */
  authContext: GenericEndpointContext["context"];
  logger: AuditLogger;
}

export interface AuditSinkWriteContext {
  /** The request/endpoint context, when the event originated from a request. */
  request?: GenericEndpointContext | undefined;
  logger: AuditLogger;
}

export interface AuditLogger {
  error: (message: string, ...args: unknown[]) => void;
  warn: (message: string, ...args: unknown[]) => void;
  info: (message: string, ...args: unknown[]) => void;
  debug: (message: string, ...args: unknown[]) => void;
}

/**
 * A destination for audit events. The database sink is durable and powers the
 * query endpoints; other sinks (OpenTelemetry, webhook, console) are best-effort
 * fan-out for export to your observability/SIEM pipeline.
 */
export interface AuditSink {
  /** Unique id for logging and de-duplication. */
  id: string;
  /**
   * Whether a write failure should be surfaced. Durable sinks (the DB) default
   * to `true`; export sinks default to `false` so a flaky collector never breaks
   * authentication.
   */
  critical?: boolean;
  /** Called once when the auth instance initializes. */
  init?: (ctx: AuditSinkInitContext) => void | Promise<void>;
  /** Called for every captured (and non-filtered) audit event. */
  write: (
    event: AuditEvent,
    ctx: AuditSinkWriteContext,
  ) => void | Promise<void>;
  /** Optional flush hook for batched sinks. */
  flush?: () => void | Promise<void>;
}

export type AuditEventFilter =
  | AuditEventName[]
  | ((event: AuditEvent) => boolean);

/**
 * PII redaction policy applied to every event before it reaches any sink.
 *
 * ## Cleartext-by-default posture
 *
 * Audit records are forensic evidence: the IP address, user-agent and
 * `identifier` (typically the email/username an actor signed in with) are the
 * fields incident responders rely on, so — unlike a generic log pipeline — this
 * library **stores them verbatim unless you opt into redaction**. There is no
 * automatic hashing or masking.
 *
 * If your deployment is subject to GDPR/CCPA-style data-minimization or you do
 * not need raw PII for investigations, configure redaction explicitly, e.g.
 * `redact: { ipAddress: true, identifier: "hash" }`. When no redaction is
 * configured the plugin emits a single startup warning (silence it with
 * {@link AuditOptions.warnOnCleartextPII | `warnOnCleartextPII: false`}).
 */
export interface RedactOptions {
  /** Drop the client IP address from every event. Default `false` (stored cleartext). */
  ipAddress?: boolean;
  /** Drop the user-agent from every event. Default `false` (stored cleartext). */
  userAgent?: boolean;
  /**
   * How to handle the `identifier` field (often an email):
   * - `keep` (default): store as-is
   * - `mask`: keep first char + domain, e.g. `j***@example.com`
   * - `hash`: store a sha256 hex digest
   * - `drop`: remove entirely
   */
  identifier?: "keep" | "mask" | "hash" | "drop";
  /** Custom redactor applied last; receives a clone and returns the final event. */
  custom?: (event: AuditEvent) => AuditEvent;
}

export interface AuditOptions {
  /**
   * Sinks to fan out each event to. Defaults to `[databaseSink()]`.
   * The database sink is required for the `getAuditLogs`/`getAllAuditLogs`
   * query endpoints to return data.
   */
  sinks?: AuditSink[];
  /**
   * Restrict which events are captured. Either an allow-list of event names or
   * a predicate. By default all events are captured.
   */
  events?: AuditEventFilter;
  /**
   * PII redaction applied before events reach any sink. See {@link RedactOptions}
   * for the cleartext-by-default posture — when this is omitted, `ipAddress`,
   * `userAgent` and `identifier` are persisted verbatim.
   */
  redact?: RedactOptions;
  /**
   * Emit a one-time startup warning when PII (IP / user-agent / identifier) will
   * be stored in cleartext because no {@link RedactOptions | `redact`} policy
   * covers it. Set `false` to acknowledge the posture and silence the warning.
   * Default `true`.
   */
  warnOnCleartextPII?: boolean;
  /**
   * Dispatch mode:
   * - `background` (default): never block the auth response; sinks run via
   *   Better Auth's background runner.
   * - `await-critical`: await sinks marked `critical` (the DB), background the
   *   rest. Use for compliance where the durable write must land before the
   *   response.
   * - `await`: await all sinks (highest latency, strongest ordering).
   */
  mode?: "background" | "await-critical" | "await";
  /** Disable capture entirely (useful for tests / kill-switch). */
  disabled?: boolean;
  /** Override the model/table name for the database sink. Default: `auditLog`. */
  modelName?: string;
  /**
   * Enable tamper-evident hash chaining on the default database sink. Each row
   * persists a monotonic `sequence`, a `prevHash`, and a `rowHash`; use
   * `verifyChain()` to detect any later alteration, deletion or reordering.
   * Chaining serializes the durable write (lower throughput) and is ignored
   * when `sinks` is supplied explicitly. Default `false`.
   */
  chain?: boolean;
  /** Clock injection for deterministic tests. */
  now?: () => Date;
}
