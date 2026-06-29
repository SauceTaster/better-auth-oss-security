import { describe, expect, it } from "vitest";
import { otelSink } from "../src/sinks/otel";
import type { AuditEvent, AuditLogger } from "../src/types";

const logger: AuditLogger = {
  error: () => {},
  warn: () => {},
  info: () => {},
  debug: () => {},
};

function event(overrides: Partial<AuditEvent> = {}): AuditEvent {
  return {
    id: "evt_1",
    eventType: "user_signed_in",
    userId: "user_1",
    organizationId: "org_1",
    identifier: "jane@example.com",
    sessionId: "sess_1",
    actorId: "user_1",
    ipAddress: "203.0.113.7",
    userAgent: "UA",
    method: "email",
    path: "/sign-in/email",
    status: "success",
    metadata: { foo: "bar", count: 3 },
    createdAt: new Date("2026-01-01T00:00:00Z"),
    ...overrides,
  };
}

describe("otelSink", () => {
  it("emits a named LogRecord with mapped attributes", async () => {
    const emitted: any[] = [];
    const sink = otelSink({
      logger: { emit: (r: any) => emitted.push(r) } as any,
    });
    await sink.write(event(), { logger });

    expect(emitted).toHaveLength(1);
    const rec = emitted[0];
    expect(rec.eventName).toBe("auth.user_signed_in");
    expect(rec.severityNumber).toBe(9); // INFO
    expect(rec.attributes["user.id"]).toBe("user_1");
    expect(rec.attributes["session.id"]).toBe("sess_1");
    expect(rec.attributes["client.address"]).toBe("203.0.113.7");
    expect(rec.attributes["audit.event_type"]).toBe("user_signed_in");
    expect(rec.attributes["audit.organization_id"]).toBe("org_1");
    expect(rec.attributes["audit.meta.foo"]).toBe("bar");
    expect(rec.attributes["audit.meta.count"]).toBe(3);
    expect(rec.timestamp).toEqual(new Date("2026-01-01T00:00:00Z"));
  });

  it("raises severity for security/failure events", async () => {
    const emitted: any[] = [];
    const sink = otelSink({
      logger: { emit: (r: any) => emitted.push(r) } as any,
    });
    await sink.write(event({ eventType: "security_blocked" }), { logger });
    await sink.write(event({ status: "failure" }), { logger });
    expect(emitted[0].severityNumber).toBe(13); // WARN
    expect(emitted[0].severityText).toBe("WARN");
    expect(emitted[1].severityNumber).toBe(17); // ERROR
  });

  it("supports a custom event name prefix and static attributes", async () => {
    const emitted: any[] = [];
    const sink = otelSink({
      logger: { emit: (r: any) => emitted.push(r) } as any,
      eventNamePrefix: "myapp.auth.",
      staticAttributes: { "service.name": "api" },
    });
    await sink.write(event(), { logger });
    expect(emitted[0].eventName).toBe("myapp.auth.user_signed_in");
    expect(emitted[0].attributes["service.name"]).toBe("api");
  });

  it("no-ops gracefully when OTel is unavailable and no logger provided", async () => {
    // No logger + no provider: dynamic import of api-logs succeeds in dev (it is a
    // devDependency), so this simply must not throw.
    const sink = otelSink();
    await expect(sink.write(event(), { logger })).resolves.toBeUndefined();
  });
});
