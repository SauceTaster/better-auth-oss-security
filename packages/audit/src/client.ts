import type { BetterAuthClientPlugin } from "better-auth/client";
import type { audit } from "./plugin";

export interface GetAuditLogsQuery {
  /** Accepted for API compatibility with `@better-auth/infra`; ignored (auth is cookie/session based). */
  session?: unknown;
  /** Accepted for API compatibility; ignored. */
  user?: unknown;
  limit?: number;
  offset?: number;
  organizationId?: string;
  eventType?: string;
  identifier?: string;
  /**
   * When `true` (admin/owner only), the response additionally carries a
   * `verify: { ok, count, broken }` chain-integrity attestation. Ignored for
   * non-admin callers.
   */
  verify?: boolean;
}

export interface GetAllAuditLogsQuery extends GetAuditLogsQuery {
  userId?: string;
}

function toQuery(
  input: Record<string, unknown> | undefined,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!input) return out;
  const allowed = [
    "limit",
    "offset",
    "organizationId",
    "eventType",
    "identifier",
    "userId",
    "verify",
  ];
  for (const key of allowed) {
    const value = input[key];
    if (value === undefined || value === null) continue;
    out[key] = String(value);
  }
  return out;
}

/**
 * Client plugin exposing the audit query methods. Mirrors the paid plugin's
 * surface so calls migrate mechanically:
 *
 *   authClient.audit.getAuditLogs({ limit, offset, eventType })
 *   authClient.audit.getAllAuditLogs({ organizationId })
 *
 * Both resolve to `{ data: { events, total, limit, offset }, error }`.
 */
export const auditClient = () => {
  return {
    id: "audit",
    $InferServerPlugin: {} as ReturnType<typeof audit>,
    getActions: ($fetch) => ({
      audit: {
        getAuditLogs: async (query?: GetAuditLogsQuery) => {
          return $fetch("/audit/list", {
            method: "GET",
            query: toQuery(query as Record<string, unknown> | undefined),
          });
        },
        getAllAuditLogs: async (query?: GetAllAuditLogsQuery) => {
          return $fetch("/audit/list-all", {
            method: "GET",
            query: toQuery(query as Record<string, unknown> | undefined),
          });
        },
        verifyAuditChain: async () => {
          return $fetch("/audit/verify-chain", { method: "GET" });
        },
      },
    }),
  } satisfies BetterAuthClientPlugin;
};
