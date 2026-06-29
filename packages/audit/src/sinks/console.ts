import type { AuditEvent, AuditSink } from "../types";

export interface ConsoleSinkOptions {
  /** `json` (default) emits one JSON line per event; `pretty` is human-readable. */
  format?: "json" | "pretty";
  /** Custom write target. Defaults to `console.log`. */
  log?: (line: string) => void;
}

/**
 * A simple stdout sink, handy for local development and for piping into a log
 * collector that scrapes container stdout.
 */
export function consoleSink(options: ConsoleSinkOptions = {}): AuditSink {
  const format = options.format ?? "json";
  const log = options.log ?? ((line: string) => console.log(line));
  return {
    id: "console",
    critical: false,
    write(event: AuditEvent) {
      if (format === "json") {
        log(
          JSON.stringify({
            ...event,
            createdAt: event.createdAt.toISOString(),
          }),
        );
      } else {
        const parts = [
          event.createdAt.toISOString(),
          event.eventType,
          event.userId ? `user=${event.userId}` : null,
          event.organizationId ? `org=${event.organizationId}` : null,
          event.ipAddress ? `ip=${event.ipAddress}` : null,
        ].filter(Boolean);
        log(`[audit] ${parts.join(" ")}`);
      }
    },
  };
}
