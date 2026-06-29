import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { OtelSinkOptions } from "../src/sinks/otel";
import type { AuditEvent, AuditLogger } from "../src/types";

/**
 * Negative / edge unit coverage for {@link otelSink} that the SDK e2e suite
 * (`otel.sdk.e2e.test.ts`) does not exercise:
 *
 *  1. the `unavailable` warn-once path when `@opentelemetry/api-logs` fails to
 *     import and no `logger`/`loggerProvider` was provided;
 *  2. the `scopeVersion` pass-through to `provider.getLogger`;
 *  3. the `flush()` no-op when no `loggerProvider` is configured.
 *
 * The api-logs dynamic import is mocked to throw so the import-failure branch is
 * deterministic (in dev the real package is a devDependency and always resolves).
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
    createdAt: new Date("2026-01-01T00:00:00Z"),
    status: "success",
    ...overrides,
  };
}

describe("otelSink — api-logs unavailable", () => {
  beforeEach(() => {
    vi.resetModules();
    // Force the lazy `import("@opentelemetry/api-logs")` to reject so the sink
    // takes the `unavailable` branch instead of resolving the global logger.
    vi.doMock("@opentelemetry/api-logs", () => {
      throw new Error("module not installed");
    });
  });

  afterEach(() => {
    vi.doUnmock("@opentelemetry/api-logs");
    vi.resetModules();
  });

  it("warns once on init and then no-ops every write without throwing", async () => {
    const { otelSink } = await import("../src/sinks/otel");
    const warn = vi.fn();
    const warnLogger: AuditLogger = { ...logger, warn };

    const sink = otelSink();
    await sink.init?.({ authContext: {} as never, logger: warnLogger });

    // init resolved (and failed to load) the logger and warned exactly once.
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0]?.[0]).toContain("@opentelemetry/api-logs");

    // Subsequent writes must not throw and must not warn again (resolved=true).
    await expect(
      sink.write(event(), { logger: warnLogger }),
    ).resolves.toBeUndefined();
    await expect(
      sink.write(event({ id: "evt_2" }), { logger: warnLogger }),
    ).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it("warns once on the first write when init was never called", async () => {
    const { otelSink } = await import("../src/sinks/otel");
    const warn = vi.fn();
    const warnLogger: AuditLogger = { ...logger, warn };

    const sink = otelSink();
    await sink.write(event(), { logger: warnLogger });
    await sink.write(event({ id: "evt_2" }), { logger: warnLogger });

    expect(warn).toHaveBeenCalledTimes(1);
  });
});

describe("otelSink — scopeVersion + flush no-op", () => {
  it("passes scopeName and scopeVersion through to provider.getLogger", async () => {
    const { otelSink } = await import("../src/sinks/otel");
    const getLogger = vi.fn(() => ({ emit: () => {} }));
    const provider = {
      getLogger,
    } as unknown as OtelSinkOptions["loggerProvider"];

    const sink = otelSink({
      loggerProvider: provider,
      scopeName: "my-scope",
      scopeVersion: "2.3.4",
    });
    await sink.write(event(), { logger });

    expect(getLogger).toHaveBeenCalledWith("my-scope", "2.3.4");
  });

  it("flush() is a no-op (does not throw) when no loggerProvider is configured", async () => {
    const { otelSink } = await import("../src/sinks/otel");
    const sink = otelSink({ logger: { emit: () => {} } as never });
    await expect(sink.flush?.()).resolves.toBeUndefined();
  });

  it("flush() swallows a forceFlush rejection from the provider", async () => {
    const { otelSink } = await import("../src/sinks/otel");
    const provider = {
      getLogger: () => ({ emit: () => {} }),
      forceFlush: () => Promise.reject(new Error("collector down")),
    } as unknown as OtelSinkOptions["loggerProvider"];

    const sink = otelSink({ loggerProvider: provider });
    await expect(sink.flush?.()).resolves.toBeUndefined();
  });
});
