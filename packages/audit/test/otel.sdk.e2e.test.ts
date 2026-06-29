import type { ReadableLogRecord } from "@opentelemetry/sdk-logs";
import {
  InMemoryLogRecordExporter,
  LoggerProvider,
  SimpleLogRecordProcessor,
} from "@opentelemetry/sdk-logs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { otelSink } from "../src/sinks/otel";
import type { AuditEvent, AuditLogger } from "../src/types";

/**
 * End-to-end integration test exercising {@link otelSink} against the *real*
 * `@opentelemetry/sdk-logs` SDK (not a hand-rolled fake `logger.emit`). It drives
 * a genuine `LoggerProvider` + `SimpleLogRecordProcessor` into an
 * `InMemoryLogRecordExporter`, then asserts the emitted `LogRecord` reaches the
 * exporter with the expected `eventName`, severity, attributes and body — proving
 * the record shape the sink builds is actually accepted by the SDK.
 */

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
    metadata: { foo: "bar", count: 3, nested: { a: 1 } },
    createdAt: new Date("2026-01-01T00:00:00Z"),
    ...overrides,
  };
}

/** A fresh provider/exporter pair wired through a synchronous SimpleProcessor. */
function makeProvider(): {
  provider: LoggerProvider;
  exporter: InMemoryLogRecordExporter;
} {
  const exporter = new InMemoryLogRecordExporter();
  const provider = new LoggerProvider({
    processors: [new SimpleLogRecordProcessor(exporter)],
  });
  return { provider, exporter };
}

const providers: LoggerProvider[] = [];

/** Return the single exported record, asserting exactly one was emitted. */
function only(exporter: InMemoryLogRecordExporter): ReadableLogRecord {
  const records = exporter.getFinishedLogRecords();
  expect(records).toHaveLength(1);
  const rec = records[0];
  if (!rec) throw new Error("no record");
  return rec;
}

afterEach(async () => {
  for (const p of providers.splice(0)) {
    await p.shutdown().catch(() => {});
  }
});

describe("otelSink (real @opentelemetry/sdk-logs)", () => {
  it("emits a LogRecord through a real LoggerProvider into the in-memory exporter", async () => {
    const { provider, exporter } = makeProvider();
    providers.push(provider);

    const sink = otelSink({ loggerProvider: provider });
    await sink.init?.({ authContext: {} as never, logger });
    await sink.write(event(), { logger });

    const rec = only(exporter);
    expect(rec.eventName).toBe("auth.user_signed_in");
    expect(rec.severityNumber).toBe(9); // INFO
    expect(rec.severityText).toBe("INFO");
    expect(rec.attributes["user.id"]).toBe("user_1");
    expect(rec.attributes["session.id"]).toBe("sess_1");
    expect(rec.attributes["client.address"]).toBe("203.0.113.7");
    expect(rec.attributes["user_agent.original"]).toBe("UA");
    expect(rec.attributes["url.path"]).toBe("/sign-in/email");
    expect(rec.attributes["audit.event_type"]).toBe("user_signed_in");
    expect(rec.attributes["audit.organization_id"]).toBe("org_1");
    expect(rec.attributes["audit.meta.foo"]).toBe("bar");
    expect(rec.attributes["audit.meta.count"]).toBe(3);
    // Non-primitive metadata is JSON-serialized into a string attribute.
    expect(rec.attributes["audit.meta.nested"]).toBe(JSON.stringify({ a: 1 }));
    // The event timestamp is carried through to the record's hrTime.
    expect(rec.hrTime[0]).toBe(
      Math.trunc(new Date("2026-01-01T00:00:00Z").getTime() / 1000),
    );
    // No body unless includeBody is set.
    expect(rec.body).toBeUndefined();
  });

  it("uses a pre-built Logger obtained from the provider (logger option)", async () => {
    const { provider, exporter } = makeProvider();
    providers.push(provider);

    const sink = otelSink({
      logger: provider.getLogger("custom-scope"),
    });
    await sink.write(event({ id: "evt_2" }), { logger });

    const rec = only(exporter);
    expect(rec.attributes["audit.id"]).toBe("evt_2");
    // The logger carries the instrumentation scope name we asked for.
    expect(rec.instrumentationScope.name).toBe("custom-scope");
  });

  it("emits a human-readable body when includeBody is set", async () => {
    const { provider, exporter } = makeProvider();
    providers.push(provider);

    const sink = otelSink({ loggerProvider: provider, includeBody: true });
    await sink.write(event(), { logger });

    expect(only(exporter).body).toBe("user_signed_in user=user_1");
  });

  it("maps security and failure events to elevated severities end-to-end", async () => {
    const { provider, exporter } = makeProvider();
    providers.push(provider);

    const sink = otelSink({ loggerProvider: provider });
    await sink.write(
      event({ id: "sec", eventType: "security_credential_stuffing" }),
      { logger },
    );
    await sink.write(event({ id: "fail", status: "failure" }), { logger });

    const records = exporter.getFinishedLogRecords();
    const sec = records.find((r) => r.attributes["audit.id"] === "sec");
    const fail = records.find((r) => r.attributes["audit.id"] === "fail");
    expect(sec?.severityNumber).toBe(13); // WARN
    expect(sec?.severityText).toBe("WARN");
    expect(fail?.severityNumber).toBe(17); // ERROR
    expect(fail?.severityText).toBe("ERROR");
  });

  it("records the actor id only when it differs from the subject user", async () => {
    const { provider, exporter } = makeProvider();
    providers.push(provider);

    const sink = otelSink({ loggerProvider: provider });
    await sink.write(
      event({ id: "impersonation", userId: "user_1", actorId: "admin_9" }),
      { logger },
    );

    const rec = only(exporter);
    expect(rec.attributes["user.id"]).toBe("user_1");
    expect(rec.attributes["audit.actor_id"]).toBe("admin_9");
  });

  it("flush() force-flushes the configured LoggerProvider", async () => {
    const { provider, exporter } = makeProvider();
    providers.push(provider);
    const forceFlush = vi.spyOn(provider, "forceFlush");

    const sink = otelSink({ loggerProvider: provider });
    await sink.write(event(), { logger });
    await sink.flush?.();

    expect(forceFlush).toHaveBeenCalledTimes(1);
    // The record made it all the way to the exporter.
    expect(exporter.getFinishedLogRecords()).toHaveLength(1);
  });

  it("honors custom severityFor / eventNameFor / attributesFor overrides through the SDK", async () => {
    const { provider, exporter } = makeProvider();
    providers.push(provider);

    const sink = otelSink({
      loggerProvider: provider,
      eventNameFor: (e) => `evt:${e.eventType}`,
      severityFor: () => 17,
      attributesFor: (e) => ({ "custom.attr": `x-${e.id}` }),
      staticAttributes: { "service.name": "api" },
    });
    await sink.write(event(), { logger });

    const rec = only(exporter);
    expect(rec.eventName).toBe("evt:user_signed_in");
    expect(rec.severityNumber).toBe(17);
    expect(rec.attributes["custom.attr"]).toBe("x-evt_1");
    expect(rec.attributes["service.name"]).toBe("api");
  });
});
