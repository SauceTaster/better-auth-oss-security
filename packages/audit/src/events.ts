import type { GenericEndpointContext } from "better-auth";
import { APIError, getIp } from "better-auth/api";
import type { AuditEvent, AuditEventName } from "./types";

/**
 * Endpoint paths mapped to the audit event(s) they produce. These are captured
 * via `hooks.after`, i.e. only when the endpoint succeeds. Lifecycle events that
 * are awkward to derive from a path alone — sign-up, session creation, social
 * account linking — are captured via `databaseHooks` instead (see plugin.ts) so
 * they fire regardless of which endpoint triggered them. Keep the two sets
 * disjoint to avoid double counting.
 */
export const DEFAULT_PATH_EVENTS: Record<
  string,
  AuditEventName | AuditEventName[]
> = {
  "/sign-out": "user_signed_out",
  "/change-password": "password_changed",
  "/reset-password": "password_reset_completed",
  "/request-password-reset": "password_reset_requested",
  "/forget-password": "password_reset_requested",
  "/send-verification-email": "email_verification_sent",
  "/verify-email": "user_email_verified",
  "/update-user": "user_profile_updated",
  "/delete-user": "user_deleted",
  "/revoke-session": "session_revoked",
  "/revoke-sessions": "sessions_revoked_all",
  "/revoke-other-sessions": "sessions_revoked_all",
  "/unlink-account": "account_unlinked",
  // changing the primary email is a security-relevant account takeover vector;
  // the endpoint either applies the change or kicks off a verification flow.
  "/change-email": "user_email_change_requested",
  // two-factor plugin — enrolment lifecycle (verify-* are captured on *failure*
  // in DEFAULT_FAILURE_PATH_EVENTS; a *successful* verify mints a session and is
  // already covered by the `session.create` hook's `user_signed_in`).
  "/two-factor/enable": "two_factor_enabled",
  "/two-factor/disable": "two_factor_disabled",
  "/two-factor/generate-backup-codes": "two_factor_backup_codes_generated",
  // admin plugin — privileged actions taken against another user's account.
  "/admin/create-user": "admin_user_created",
  "/admin/set-role": "admin_user_role_set",
  "/admin/set-user-password": "admin_user_password_set",
  "/admin/revoke-user-session": "admin_user_session_revoked",
  "/admin/revoke-user-sessions": "admin_user_sessions_revoked",
  "/admin/ban-user": "user_banned",
  "/admin/unban-user": "user_unbanned",
  "/admin/impersonate-user": "user_impersonated",
  "/admin/stop-impersonating": "user_impersonation_stopped",
  "/admin/remove-user": "user_deleted",
  // organization plugin
  "/organization/create": "organization_created",
  "/organization/update": "organization_updated",
  "/organization/delete": "organization_deleted",
  "/organization/leave": "member_left",
  "/organization/invite-member": "member_invited",
  "/organization/accept-invitation": "invite_accepted",
  "/organization/reject-invitation": "invite_rejected",
  "/organization/cancel-invitation": "invite_cancelled",
  "/organization/add-member": "member_added",
  "/organization/remove-member": "member_removed",
  "/organization/update-member-role": "member_role_updated",
  // org-level access-control role CRUD (dynamic roles)
  "/organization/create-role": "organization_role_created",
  "/organization/update-role": "organization_role_updated",
  "/organization/delete-role": "organization_role_deleted",
  "/organization/create-team": "team_created",
  "/organization/update-team": "team_updated",
  "/organization/remove-team": "team_deleted",
  "/organization/add-team-member": "team_member_added",
  "/organization/remove-team-member": "team_member_removed",
};

/**
 * Endpoint paths whose *failure* produces an audit event. Successful sign-ins
 * are captured via the `session.create` database hook (which fires
 * `user_signed_in`), so these paths are intentionally absent from
 * {@link DEFAULT_PATH_EVENTS}: on success no session-bearing endpoint here would
 * double-count, and on failure no session is created at all. The `hooks.after`
 * handler inspects `ctx.context.returned` and, when it is an `APIError`, records
 * the mapped failure event with `status:"failure"` and `metadata.errorCode`.
 */
export const DEFAULT_FAILURE_PATH_EVENTS: Record<
  string,
  AuditEventName | AuditEventName[]
> = {
  "/sign-in/email": "user_sign_in_failed",
  "/sign-in/social": "user_sign_in_failed",
  // two-factor plugin — a rejected second factor (wrong/expired TOTP, OTP or
  // backup code) is a security-relevant failure a SIEM wants to alert on.
  "/two-factor/verify-totp": "two_factor_failed",
  "/two-factor/verify-otp": "two_factor_failed",
  "/two-factor/verify-backup-code": "two_factor_failed",
  // email-otp plugin — a rejected verification OTP (wrong/expired code).
  "/email-otp/verify-email": "email_otp_verification_failed",
  "/email-otp/check-verification-otp": "email_otp_verification_failed",
  // password lifecycle — these paths also map to *success* events in
  // DEFAULT_PATH_EVENTS; on an APIError the after-hook records the failure
  // event instead (a bad/expired reset token, or a wrong current password).
  "/reset-password": "password_reset_failed",
  "/change-password": "password_change_failed",
};

/** Resolve the configured failure event names produced by a given path. */
export function failureEventsForPath(
  path: string | undefined | null,
  failurePathEvents: Record<string, AuditEventName | AuditEventName[]>,
): AuditEventName[] {
  if (!path) return [];
  const match = failurePathEvents[path];
  if (!match) return [];
  return Array.isArray(match) ? match : [match];
}

/** The error detail pulled off an `APIError` returned by an endpoint. */
export interface ApiErrorDetail {
  /** Stable machine code, e.g. `INVALID_EMAIL_OR_PASSWORD`. */
  errorCode: string | null;
  /** HTTP status code, e.g. `401`. */
  statusCode: number | null;
  /** Human-readable message, when present. */
  message: string | null;
}

/**
 * Detect whether an endpoint's returned value is an `APIError` and, if so,
 * extract its machine code, status and message. Better Auth sets
 * `ctx.context.returned` to the thrown `APIError` instance before `hooks.after`
 * runs, so a failure can be observed without a `try/catch` around the endpoint.
 * Returns `null` for any non-error return value.
 */
export function extractApiError(returned: unknown): ApiErrorDetail | null {
  if (!(returned instanceof APIError)) return null;
  const body = (returned as { body?: Record<string, unknown> }).body;
  const code = body?.code;
  const status = (returned as { status?: unknown }).status;
  const errorCode =
    (typeof code === "string" && code.length > 0 ? code : null) ??
    (typeof status === "string" && status.length > 0 ? status : null);
  const statusCode = (returned as { statusCode?: unknown }).statusCode;
  const message = body?.message ?? (returned as { message?: unknown }).message;
  return {
    errorCode,
    statusCode: typeof statusCode === "number" ? statusCode : null,
    message: typeof message === "string" && message.length > 0 ? message : null,
  };
}

/** Paths that create a session as part of registration (not a "sign in"). */
const SIGN_UP_PATHS = ["/sign-up"];

export function isSignUpPath(path: string | undefined | null): boolean {
  if (!path) return false;
  return SIGN_UP_PATHS.some((p) => path.startsWith(p));
}

/** Resolve the auth method from the request path / body. */
export function resolveMethod(ctx: GenericEndpointContext): string | null {
  const path = ctx.path ?? "";
  const anyCtx = ctx as unknown as {
    body?: Record<string, unknown>;
    params?: Record<string, unknown>;
  };
  const providerId =
    (anyCtx.body?.providerId as string | undefined) ??
    (anyCtx.params?.providerId as string | undefined) ??
    (anyCtx.params?.id as string | undefined);
  if (path.includes("/callback/") || path.includes("/oauth2/callback/")) {
    return providerId ?? "social";
  }
  if (path.includes("/sign-in/social") || path.includes("/link-social")) {
    return providerId ?? "social";
  }
  if (path.includes("/magic-link")) return "magic-link";
  if (path.includes("/email-otp")) return "email-otp";
  if (path.includes("/phone-number")) return "phone";
  if (path.includes("/passkey")) return "passkey";
  if (path.includes("/siwe")) return "siwe";
  if (path.includes("/sign-in/email") || path.includes("/sign-up/email")) {
    return "email";
  }
  return providerId ?? null;
}

function readString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

/**
 * Pull common fields (actor, subject, org, ip, ua, identifier) out of a request
 * context. Safe against partially-populated contexts (e.g. database hooks fired
 * outside an HTTP request).
 */
export function extractContext(ctx: GenericEndpointContext | undefined): {
  userId: string | null;
  sessionId: string | null;
  organizationId: string | null;
  identifier: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  path: string | null;
} {
  if (!ctx) {
    return {
      userId: null,
      sessionId: null,
      organizationId: null,
      identifier: null,
      ipAddress: null,
      userAgent: null,
      path: null,
    };
  }
  const anyCtx = ctx as unknown as {
    body?: Record<string, unknown>;
    params?: Record<string, unknown>;
    query?: Record<string, unknown>;
    request?: Request;
    headers?: Headers;
    context: {
      session?: {
        session?: Record<string, unknown>;
        user?: Record<string, unknown>;
      } | null;
      newSession?: {
        session?: Record<string, unknown>;
        user?: Record<string, unknown>;
      } | null;
      options?: unknown;
    };
  };

  const active = anyCtx.context?.newSession ?? anyCtx.context?.session ?? null;
  const user = active?.user ?? null;
  const session = active?.session ?? null;

  const userId =
    readString(user?.id) ??
    readString(anyCtx.body?.userId) ??
    readString(anyCtx.params?.userId) ??
    null;

  const organizationId =
    readString(anyCtx.body?.organizationId) ??
    readString(anyCtx.params?.organizationId) ??
    readString(session?.activeOrganizationId) ??
    readString(anyCtx.query?.organizationId) ??
    null;

  const identifier =
    readString(anyCtx.body?.email) ??
    readString(anyCtx.body?.identifier) ??
    readString(user?.email) ??
    readString(anyCtx.body?.newEmail) ??
    null;

  let ipAddress: string | null = null;
  try {
    if (anyCtx.request && anyCtx.context?.options) {
      ipAddress =
        getIp(anyCtx.request, anyCtx.context.options as never) ?? null;
    }
  } catch {
    ipAddress = null;
  }

  const userAgent =
    anyCtx.headers?.get("user-agent") ??
    anyCtx.request?.headers?.get("user-agent") ??
    null;

  return {
    userId,
    sessionId: readString(session?.id),
    organizationId,
    identifier,
    ipAddress,
    userAgent,
    path: ctx.path ?? null,
  };
}

/** Resolve the configured event names produced by a given path. */
export function eventsForPath(
  path: string | undefined | null,
  pathEvents: Record<string, AuditEventName | AuditEventName[]>,
): AuditEventName[] {
  if (!path) return [];
  const match = pathEvents[path];
  if (!match) return [];
  return Array.isArray(match) ? match : [match];
}

export type PartialAuditEvent = Partial<
  Omit<AuditEvent, "id" | "eventType" | "createdAt">
>;
