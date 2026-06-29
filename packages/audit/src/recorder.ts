import { randomUUID } from "node:crypto";
import type { GenericEndpointContext } from "better-auth";
import { extractContext, type PartialAuditEvent } from "./events";
import { applyRedaction } from "./redact";
import type {
  AuditEvent,
  AuditEventName,
  AuditLogger,
  AuditOptions,
  AuditSink,
  AuditSinkWriteContext,
} from "./types";

const noopLogger: AuditLogger = {
  error: (...a) => console.error(...a),
  warn: (...a) => console.warn(...a),
  info: () => {},
  debug: () => {},
};

function getLogger(ctx: GenericEndpointContext | undefined): AuditLogger {
  const l = (ctx as unknown as { context?: { logger?: Partial<AuditLogger> } })
    ?.context?.logger;
  if (!l) return noopLogger;
  return {
    error: l.error?.bind(l) ?? noopLogger.error,
    warn: l.warn?.bind(l) ?? noopLogger.warn,
    info: l.info?.bind(l) ?? noopLogger.info,
    debug: l.debug?.bind(l) ?? noopLogger.debug,
  };
}

function runBackground(
  ctx: GenericEndpointContext | undefined,
  promise: Promise<unknown>,
): void {
  const run = (
    ctx as unknown as {
      context?: { runInBackground?: (p: Promise<unknown>) => void };
    }
  )?.context?.runInBackground;
  if (run) {
    run(promise);
  } else {
    // Fallback: detach so a rejection never becomes an unhandled rejection.
    void promise.catch(() => {});
  }
}

function passesFilter(event: AuditEvent, options: AuditOptions): boolean {
  const { events } = options;
  if (!events) return true;
  if (Array.isArray(events)) return events.includes(event.eventType);
  return events(event);
}

export interface Recorder {
  record: (
    ctx: GenericEndpointContext | undefined,
    eventType: AuditEventName,
    partial?: PartialAuditEvent,
  ) => void;
  initSinks: (authContext: GenericEndpointContext["context"]) => Promise<void>;
  sinks: AuditSink[];
}

export function createRecorder(
  sinks: AuditSink[],
  options: AuditOptions,
): Recorder {
  const now = options.now ?? (() => new Date());

  function buildEvent(
    ctx: GenericEndpointContext | undefined,
    eventType: AuditEventName,
    partial: PartialAuditEvent | undefined,
  ): AuditEvent {
    const base = extractContext(ctx);
    const id =
      (
        ctx as unknown as {
          context?: { generateId?: (o: { model: string }) => string };
        }
      )?.context?.generateId?.({ model: "auditLog" }) ?? randomUUID();

    const event: AuditEvent = {
      id,
      eventType,
      userId: base.userId,
      organizationId: base.organizationId,
      identifier: base.identifier,
      sessionId: base.sessionId,
      actorId: base.userId,
      ipAddress: base.ipAddress,
      userAgent: base.userAgent,
      method: null,
      path: base.path,
      status: "success",
      metadata: null,
      createdAt: now(),
      ...partial,
    };
    if (event.actorId == null) event.actorId = event.userId ?? null;
    return event;
  }

  async function dispatch(
    event: AuditEvent,
    writeCtx: AuditSinkWriteContext,
    sink: AuditSink,
  ): Promise<void> {
    try {
      await sink.write(event, writeCtx);
    } catch (error) {
      const log = sink.critical ? writeCtx.logger.error : writeCtx.logger.warn;
      log(`[audit] sink '${sink.id}' failed for '${event.eventType}'`, error);
    }
  }

  function record(
    ctx: GenericEndpointContext | undefined,
    eventType: AuditEventName,
    partial?: PartialAuditEvent,
  ): void {
    if (options.disabled) return;
    const logger = getLogger(ctx);
    let event: AuditEvent;
    try {
      event = buildEvent(ctx, eventType, partial);
      if (!passesFilter(event, options)) return;
      event = applyRedaction(event, options.redact);
    } catch (error) {
      logger.error(`[audit] failed to build event '${eventType}'`, error);
      return;
    }

    const writeCtx: AuditSinkWriteContext = { request: ctx, logger };
    const mode = options.mode ?? "background";

    if (mode === "await") {
      // Caller awaits nothing; we still run all in background but as one task so
      // ordering within the batch is preserved.
      runBackground(
        ctx,
        Promise.all(sinks.map((s) => dispatch(event, writeCtx, s))).then(
          () => undefined,
        ),
      );
      return;
    }

    const critical = sinks.filter((s) => s.critical);
    const rest = sinks.filter((s) => !s.critical);

    if (mode === "await-critical") {
      // Run critical sinks first (durable write), then the rest — all detached
      // from the response, but criticals complete before exporters start.
      runBackground(
        ctx,
        (async () => {
          await Promise.all(critical.map((s) => dispatch(event, writeCtx, s)));
          await Promise.all(rest.map((s) => dispatch(event, writeCtx, s)));
        })(),
      );
      return;
    }

    // background (default): everything detached, maximum throughput.
    for (const s of sinks) {
      runBackground(ctx, dispatch(event, writeCtx, s));
    }
  }

  async function initSinks(
    authContext: GenericEndpointContext["context"],
  ): Promise<void> {
    for (const sink of sinks) {
      if (!sink.init) continue;
      try {
        await sink.init({ authContext, logger: noopLogger });
      } catch (error) {
        noopLogger.error(`[audit] sink '${sink.id}' init failed`, error);
      }
    }
  }

  return { record, initSinks, sinks };
}
