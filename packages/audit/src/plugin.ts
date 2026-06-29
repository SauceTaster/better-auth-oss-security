import type { BetterAuthPlugin, GenericEndpointContext } from "better-auth";
import {
  APIError,
  createAuthEndpoint,
  createAuthMiddleware,
  sessionMiddleware,
} from "better-auth/api";
import { verifyChain } from "./chain";
import {
  DEFAULT_FAILURE_PATH_EVENTS,
  DEFAULT_PATH_EVENTS,
  eventsForPath,
  extractApiError,
  failureEventsForPath,
  isSignUpPath,
  resolveMethod,
} from "./events";
import { createRecorder } from "./recorder";
import { cleartextPiiFields } from "./redact";
import { databaseSink } from "./sinks/database";
import type { AuditOptions } from "./types";

const DEFAULT_MODEL = "auditLog";

function auditSchema(modelName: string) {
  return {
    [modelName]: {
      fields: {
        // Indexed columns are the ones SIEM-style queries filter and sort on:
        // per-actor (`userId`), per-tenant (`organizationId`), per-event-type
        // (`eventType`), the pre-auth subject (`identifier`), and the time axis
        // (`createdAt`, also the default sort key). `@better-auth/cli generate`
        // emits a single-column index for each. Recommended *composite* indexes
        // (which the per-field flag cannot express) are documented as raw SQL in
        // the README.
        eventType: {
          type: "string",
          required: true,
          input: false,
          index: true,
        },
        userId: { type: "string", required: false, input: false, index: true },
        organizationId: {
          type: "string",
          required: false,
          input: false,
          index: true,
        },
        identifier: {
          type: "string",
          required: false,
          input: false,
          index: true,
        },
        sessionId: { type: "string", required: false, input: false },
        actorId: { type: "string", required: false, input: false },
        ipAddress: { type: "string", required: false, input: false },
        userAgent: { type: "string", required: false, input: false },
        method: { type: "string", required: false, input: false },
        path: { type: "string", required: false, input: false },
        status: { type: "string", required: false, input: false },
        metadata: { type: "string", required: false, input: false },
        createdAt: { type: "date", required: true, input: false, index: true },
        // Tamper-evident hash chain (populated only when `chain: true`). Always
        // declared so enabling chaining never requires a separate migration.
        sequence: { type: "number", required: false, input: false },
        prevHash: { type: "string", required: false, input: false },
        rowHash: { type: "string", required: false, input: false },
      },
    },
  } as const;
}

type AdapterRow = Record<string, unknown>;

function parseRow(row: AdapterRow): AdapterRow {
  const metadata = row.metadata;
  if (typeof metadata === "string") {
    try {
      return { ...row, metadata: JSON.parse(metadata) };
    } catch {
      return row;
    }
  }
  return row;
}

function parseLimit(value: unknown): number {
  const n = Number.parseInt(String(value ?? ""), 10);
  if (Number.isNaN(n) || n <= 0) return 50;
  return Math.min(n, 100);
}

function parseOffset(value: unknown): number {
  const n = Number.parseInt(String(value ?? ""), 10);
  if (Number.isNaN(n) || n < 0) return 0;
  return n;
}

interface WhereClause {
  field: string;
  value: string | string[];
  operator?: "eq" | "in";
}

/**
 * Whether a Better Auth role string grants a privileged (owner/admin) capability.
 * Roles are stored as a comma-separated list of exact tokens, so we split and
 * compare exact, normalized tokens — never a substring test. A substring match
 * would over-grant to custom roles that merely *contain* the word (e.g.
 * `billing-admin`, `admin-readonly`, `co-owner`), silently widening the audit
 * authorization boundary.
 */
export function hasPrivilegedRole(
  role: string | null | undefined,
  privileged: readonly string[] = ["owner", "admin"],
): boolean {
  if (typeof role !== "string" || role.length === 0) return false;
  return role
    .split(",")
    .map((r) => r.trim().toLowerCase())
    .some((r) => privileged.includes(r));
}

/** Resolve organizations where the user is an owner/admin (organization plugin). */
async function adminOrgIds(
  ctx: GenericEndpointContext,
  userId: string,
): Promise<string[]> {
  try {
    const members = await ctx.context.adapter.findMany<{
      organizationId: string;
      role: string;
    }>({
      model: "member",
      where: [{ field: "userId", value: userId }],
    });
    return members
      .filter((m) => hasPrivilegedRole(m.role))
      .map((m) => m.organizationId)
      .filter((v): v is string => typeof v === "string");
  } catch {
    return [];
  }
}

/**
 * Whether the session user may perform an instance-wide audit operation
 * (currently: chain verification). True when the admin plugin marks the user's
 * `role` as `admin`/`owner`, or when they are an owner/admin of at least one
 * organization. This intentionally mirrors the org-scoped gate already used by
 * `getAllAuditLogs` so the same operators who can read every org's logs can also
 * attest the chain.
 */
async function isAuditAdmin(
  ctx: GenericEndpointContext,
  user: { id: string; role?: string | null },
): Promise<boolean> {
  if (hasPrivilegedRole(user.role)) {
    return true;
  }
  const orgIds = await adminOrgIds(ctx, user.id);
  return orgIds.length > 0;
}

/** Parse a truthy query flag (`?verify=true` / `1`). */
function parseBoolean(value: unknown): boolean {
  const s = String(value ?? "").toLowerCase();
  return s === "true" || s === "1" || s === "yes";
}

/**
 * Emit a single startup warning when audit will persist PII (IP / user-agent /
 * identifier) in cleartext because no `redact` policy covers it. Opt out with
 * `warnOnCleartextPII: false`. Best-effort: a missing logger is ignored.
 */
function maybeWarnCleartextPii(ctx: unknown, options: AuditOptions): void {
  if (options.warnOnCleartextPII === false) return;
  const cleartext = cleartextPiiFields(options.redact);
  if (cleartext.length === 0) return;
  const logger = (
    ctx as { logger?: { warn?: (...a: unknown[]) => void } } | undefined
  )?.logger;
  logger?.warn?.(
    `[audit] PII stored in cleartext: ${cleartext.join(", ")}. ` +
      `Configure 'redact' (e.g. { ipAddress: true, identifier: "hash" }) to ` +
      `minimize, or set 'warnOnCleartextPII: false' to silence this warning.`,
  );
}

// No explicit `: BetterAuthPlugin` return annotation: it would erase the concrete
// `endpoints` shape from `ReturnType<typeof audit>`, which the client plugin uses
// via `$InferServerPlugin` for endpoint type inference. The `satisfies
// BetterAuthPlugin` on the return still enforces conformance.
export function audit(options: AuditOptions = {}) {
  const modelName = options.modelName ?? DEFAULT_MODEL;
  const sinks = options.sinks ?? [
    databaseSink({ modelName, chain: options.chain ?? false }),
  ];
  const recorder = createRecorder(sinks, options);
  const pathEvents = { ...DEFAULT_PATH_EVENTS };
  const failurePathEvents = { ...DEFAULT_FAILURE_PATH_EVENTS };

  async function runQuery(
    ctx: GenericEndpointContext,
    where: WhereClause[],
    query: Record<string, string | undefined>,
  ) {
    const limit = parseLimit(query.limit);
    const offset = parseOffset(query.offset);
    const [rows, total] = await Promise.all([
      ctx.context.adapter.findMany<AdapterRow>({
        model: modelName,
        where: where as never,
        limit,
        offset,
        sortBy: { field: "createdAt", direction: "desc" },
      }),
      ctx.context.adapter.count({ model: modelName, where: where as never }),
    ]);
    return {
      events: rows.map(parseRow),
      total,
      limit,
      offset,
    };
  }

  return {
    id: "audit",
    schema: auditSchema(modelName) as never,
    init(ctx) {
      maybeWarnCleartextPii(ctx, options);
      return {
        options: {
          databaseHooks: {
            user: {
              create: {
                async after(user: Record<string, unknown>, context) {
                  recorder.record(
                    context as GenericEndpointContext | undefined,
                    "user_signed_up",
                    {
                      userId: user.id as string,
                      identifier: (user.email as string) ?? null,
                      method: resolveMethod(
                        (context as GenericEndpointContext) ??
                          ({} as GenericEndpointContext),
                      ),
                    },
                  );
                },
              },
            },
            session: {
              create: {
                async after(session: Record<string, unknown>, context) {
                  const ctx = context as GenericEndpointContext | undefined;
                  recorder.record(ctx, "session_created", {
                    userId: session.userId as string,
                    sessionId: session.id as string,
                  });
                  // `user_signed_in` means an interactive authentication. A
                  // sign-up also creates a session (suppressed via the path), and
                  // admin impersonation mints a session carrying `impersonatedBy`
                  // — that is captured as `user_impersonated`, not a sign-in, so
                  // skip it here to avoid over-counting logins.
                  if (!isSignUpPath(ctx?.path) && !session.impersonatedBy) {
                    recorder.record(ctx, "user_signed_in", {
                      userId: session.userId as string,
                      sessionId: session.id as string,
                      method: ctx ? resolveMethod(ctx) : null,
                    });
                  }
                },
              },
            },
            account: {
              create: {
                async after(account: Record<string, unknown>, context) {
                  const providerId = account.providerId as string | undefined;
                  if (!providerId || providerId === "credential") return;
                  recorder.record(
                    context as GenericEndpointContext | undefined,
                    "account_linked",
                    {
                      userId: account.userId as string,
                      method: providerId,
                      metadata: { providerId },
                    },
                  );
                },
              },
            },
          },
        },
      };
    },
    hooks: {
      after: [
        {
          matcher: (context) =>
            eventsForPath(context.path, pathEvents).length > 0 ||
            failureEventsForPath(context.path, failurePathEvents).length > 0,
          handler: createAuthMiddleware(async (ctx) => {
            const method = resolveMethod(ctx);
            // An endpoint that threw an `APIError` leaves the error on
            // `ctx.context.returned`. When the path maps to a failure event,
            // record it; otherwise treat the request as successful.
            const error = extractApiError(ctx.context.returned);
            if (error) {
              const failureEvents = failureEventsForPath(
                ctx.path,
                failurePathEvents,
              );
              for (const eventType of failureEvents) {
                recorder.record(ctx, eventType, {
                  method,
                  status: "failure",
                  metadata: {
                    errorCode: error.errorCode,
                    statusCode: error.statusCode,
                  },
                });
              }
              // A failed request never produced the success-side effects the
              // success path events describe, so do not record them.
              return;
            }
            for (const eventType of eventsForPath(ctx.path, pathEvents)) {
              recorder.record(ctx, eventType, { method });
            }
          }),
        },
      ],
    },
    endpoints: {
      getAuditLogs: createAuthEndpoint(
        "/audit/list",
        { method: "GET", use: [sessionMiddleware] },
        async (ctx) => {
          const session = ctx.context.session;
          const query = (ctx.query ?? {}) as Record<string, string | undefined>;
          const where: WhereClause[] = [
            { field: "userId", value: session.user.id },
          ];
          if (query.organizationId)
            where.push({
              field: "organizationId",
              value: query.organizationId,
            });
          if (query.eventType)
            where.push({ field: "eventType", value: query.eventType });
          if (query.identifier)
            where.push({ field: "identifier", value: query.identifier });
          const result = await runQuery(ctx, where, query);
          // Opt-in integrity attestation alongside the page of logs. Gated on
          // the same admin check as the standalone verify-chain endpoint so a
          // regular user cannot walk the whole table via `?verify=true`.
          if (parseBoolean(query.verify)) {
            const admin = await isAuditAdmin(ctx, session.user);
            if (admin) {
              return ctx.json({
                ...result,
                verify: await verifyChain(ctx.context.adapter as never, {
                  modelName,
                }),
              });
            }
          }
          return ctx.json(result);
        },
      ),
      getAllAuditLogs: createAuthEndpoint(
        "/audit/list-all",
        { method: "GET", use: [sessionMiddleware] },
        async (ctx) => {
          const session = ctx.context.session;
          const query = (ctx.query ?? {}) as Record<string, string | undefined>;
          const orgIds = await adminOrgIds(ctx, session.user.id);
          if (orgIds.length === 0) {
            return ctx.json({
              events: [],
              total: 0,
              limit: parseLimit(query.limit),
              offset: parseOffset(query.offset),
            });
          }
          let scopedOrgIds = orgIds;
          if (query.organizationId) {
            scopedOrgIds = orgIds.includes(query.organizationId)
              ? [query.organizationId]
              : [];
          }
          if (scopedOrgIds.length === 0) {
            return ctx.json({
              events: [],
              total: 0,
              limit: parseLimit(query.limit),
              offset: parseOffset(query.offset),
            });
          }
          const where: WhereClause[] = [
            { field: "organizationId", value: scopedOrgIds, operator: "in" },
          ];
          if (query.userId)
            where.push({ field: "userId", value: query.userId });
          if (query.eventType)
            where.push({ field: "eventType", value: query.eventType });
          if (query.identifier)
            where.push({ field: "identifier", value: query.identifier });
          const result = await runQuery(ctx, where, query);
          // Honor the same opt-in integrity attestation as `/audit/list`. This
          // endpoint is already admin/owner-gated (reaching here implies a
          // non-empty `adminOrgIds`), so no extra `isAuditAdmin` check is
          // needed — a non-admin short-circuited to the empty response above.
          if (parseBoolean(query.verify)) {
            return ctx.json({
              ...result,
              verify: await verifyChain(ctx.context.adapter as never, {
                modelName,
              }),
            });
          }
          return ctx.json(result);
        },
      ),
      verifyAuditChain: createAuthEndpoint(
        "/audit/verify-chain",
        { method: "GET", use: [sessionMiddleware] },
        async (ctx) => {
          // Integrity attestation is instance-wide (it walks the entire table),
          // so it is restricted to admins/owners rather than any signed-in user.
          const admin = await isAuditAdmin(ctx, ctx.context.session.user);
          if (!admin) {
            throw new APIError("FORBIDDEN", {
              message:
                "Audit chain verification requires an admin or owner role.",
            });
          }
          const result = await verifyChain(ctx.context.adapter as never, {
            modelName,
          });
          return ctx.json(result);
        },
      ),
    },
  } satisfies BetterAuthPlugin;
}
