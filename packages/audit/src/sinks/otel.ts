import type {
  Logger,
  LoggerProvider,
  LogRecord,
} from "@opentelemetry/api-logs";
import type { AuditEvent, AuditSink } from "../types";

/**
 * OpenTelemetry severity numbers (from the stable logs data model). Inlined so
 * that this module has no value-level dependency on `@opentelemetry/api-logs` —
 * the package is an optional peer and is loaded lazily.
 */
const Severity = {
  INFO: 9,
  WARN: 13,
  ERROR: 17,
} as const;

export interface OtelSinkOptions {
  /**
   * A pre-built OTel `Logger`. Highest precedence — use this if you already have
   * a configured logger.
   */
  logger?: Logger;
  /**
   * A `LoggerProvider` to obtain a logger from. Use this to bind to a specific
   * SDK instance rather than the global one.
   */
  loggerProvider?: LoggerProvider;
  /** Instrumentation scope name. Default `better-auth-audit`. */
  scopeName?: string;
  /** Instrumentation scope version. */
  scopeVersion?: string;
  /**
   * Prefix for the emitted `event.name`. Default `auth.`, producing names like
   * `auth.user_signed_in`. `event.name` is static per the semantic conventions.
   */
  eventNamePrefix?: string;
  /** Override the full event name for an event. */
  eventNameFor?: (event: AuditEvent) => string;
  /** Override the severity number for an event. */
  severityFor?: (event: AuditEvent) => number;
  /** Static resource-ish attributes added to every record. */
  staticAttributes?: Record<string, string | number | boolean>;
  /** Add or override attributes per event. Merged last. */
  attributesFor?: (
    event: AuditEvent,
  ) => Record<string, string | number | boolean>;
  /** Emit a human-readable `body` string in addition to attributes. */
  includeBody?: boolean;
}

const HIGH_SEVERITY: ReadonlySet<string> = new Set([
  "user_banned",
  "user_deleted",
  "user_impersonated",
  "security_blocked",
  "security_credential_stuffing",
  "security_impossible_travel",
  "security_geo_blocked",
  "security_bot_blocked",
  "security_suspicious_ip",
  "security_velocity_exceeded",
  "security_free_trial_abuse",
  "security_compromised_password",
  "security_stale_account",
]);

function defaultSeverity(event: AuditEvent): number {
  if (event.status === "failure") return Severity.ERROR;
  if (HIGH_SEVERITY.has(event.eventType)) return Severity.WARN;
  return Severity.INFO;
}

function severityText(n: number): string {
  if (n >= Severity.ERROR) return "ERROR";
  if (n >= Severity.WARN) return "WARN";
  return "INFO";
}

/**
 * Build the attribute set for an event using existing OTel registry attributes
 * where they fit (`user.id`, `session.id`, `client.address`,
 * `user_agent.original`) plus an `audit.*` namespace for domain fields. There is
 * no stable OTel security/audit semantic convention yet, so the `audit.*` keys
 * are this library's own — documented and stable across releases.
 */
function buildAttributes(
  event: AuditEvent,
  eventName: string,
  options: OtelSinkOptions,
): Record<string, string | number | boolean> {
  const attrs: Record<string, string | number | boolean> = {
    "event.name": eventName,
    "audit.id": event.id,
    "audit.event_type": event.eventType,
    ...(options.staticAttributes ?? {}),
  };
  if (event.userId) attrs["user.id"] = event.userId;
  if (event.actorId && event.actorId !== event.userId) {
    attrs["audit.actor_id"] = event.actorId;
  }
  if (event.sessionId) attrs["session.id"] = event.sessionId;
  if (event.organizationId)
    attrs["audit.organization_id"] = event.organizationId;
  if (event.identifier) attrs["audit.identifier"] = event.identifier;
  if (event.ipAddress) attrs["client.address"] = event.ipAddress;
  if (event.userAgent) attrs["user_agent.original"] = event.userAgent;
  if (event.method) attrs["audit.method"] = event.method;
  if (event.path) attrs["url.path"] = event.path;
  if (event.status) attrs["audit.status"] = event.status;
  if (event.metadata) {
    for (const [k, v] of Object.entries(event.metadata)) {
      if (v == null) continue;
      if (
        typeof v === "string" ||
        typeof v === "number" ||
        typeof v === "boolean"
      ) {
        attrs[`audit.meta.${k}`] = v;
      } else {
        attrs[`audit.meta.${k}`] = JSON.stringify(v);
      }
    }
  }
  if (options.attributesFor) Object.assign(attrs, options.attributesFor(event));
  return attrs;
}

/**
 * Emit each audit event as a named OpenTelemetry LogRecord (an "event" in OTel
 * terms: a log record with an `event.name`). This is the vendor-neutral export
 * path — point an OTLP log exporter at Datadog / Splunk / Elastic / Loki / a
 * Collector and your auth audit trail flows there with one integration.
 *
 * Treat this as best-effort fan-out, not a system of record: the OTLP logs
 * pipeline is explicitly best-effort (the BatchLogRecordProcessor drops records
 * when its queue is full). Keep the `databaseSink` as the durable source of
 * truth. The `@opentelemetry/api-logs` JS package is pre-1.0 ("development"),
 * so pin its version.
 */
export function otelSink(options: OtelSinkOptions = {}): AuditSink {
  const scopeName = options.scopeName ?? "better-auth-audit";
  const prefix = options.eventNamePrefix ?? "auth.";
  let logger: Logger | undefined = options.logger;
  let resolved = false;
  let unavailable = false;

  async function resolveLogger(
    warn: (msg: string, ...args: unknown[]) => void,
  ): Promise<Logger | undefined> {
    if (logger || resolved) return logger;
    resolved = true;
    if (options.loggerProvider) {
      logger = options.loggerProvider.getLogger(
        scopeName,
        options.scopeVersion,
      );
      return logger;
    }
    try {
      const mod = await import("@opentelemetry/api-logs");
      logger = mod.logs.getLogger(scopeName, options.scopeVersion);
    } catch {
      unavailable = true;
      warn(
        "[audit] otel sink: '@opentelemetry/api-logs' is not installed and no logger/loggerProvider was provided; events will not be exported to OpenTelemetry.",
      );
    }
    return logger;
  }

  return {
    id: "otel",
    critical: false,
    async init(ctx) {
      await resolveLogger(ctx.logger.warn);
    },
    async write(event, ctx) {
      const log = logger ?? (await resolveLogger(ctx.logger.warn));
      if (!log || unavailable) return;

      const eventName = options.eventNameFor
        ? options.eventNameFor(event)
        : `${prefix}${event.eventType}`;
      const severityNumber = options.severityFor
        ? options.severityFor(event)
        : defaultSeverity(event);

      const record: LogRecord = {
        timestamp: event.createdAt,
        observedTimestamp: new Date(),
        severityNumber,
        severityText: severityText(severityNumber),
        eventName,
        attributes: buildAttributes(event, eventName, options),
      };
      if (options.includeBody) {
        record.body = `${event.eventType}${event.userId ? ` user=${event.userId}` : ""}`;
      }
      log.emit(record);
    },
    async flush() {
      // `forceFlush` lives on the SDK LoggerProvider, not the API type.
      const provider = options.loggerProvider as unknown as
        | { forceFlush?: () => Promise<void> }
        | undefined;
      try {
        await provider?.forceFlush?.();
      } catch {
        /* best effort */
      }
    },
  };
}
