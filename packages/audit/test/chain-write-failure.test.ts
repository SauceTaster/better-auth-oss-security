import { describe, expect, it, vi } from "vitest";
import { verifyChain } from "../src/chain";
import { createRecorder } from "../src/recorder";
import { databaseSink } from "../src/sinks/database";
import type { AuditLogger } from "../src/types";

/**
 * A minimal in-memory adapter. `failOnCreateIndex` makes the Nth `create`
 * (0-based) reject once with a transient error, simulating a mid-stream DB
 * write failure while the chained sink is mid-flight.
 */
function memoryAdapter(failOnCreateIndex?: number) {
  const rows: Record<string, unknown>[] = [];
  let createCalls = 0;
  return {
    rows,
    get createCalls() {
      return createCalls;
    },
    async findMany<T>({
      limit,
      offset,
      sortBy,
    }: {
      model: string;
      limit?: number;
      offset?: number;
      sortBy?: { field: string; direction: "asc" | "desc" };
    }): Promise<T[]> {
      const out = [...rows];
      if (sortBy?.field === "sequence") {
        out.sort((a, b) => {
          const av = Number(a.sequence);
          const bv = Number(b.sequence);
          return sortBy.direction === "desc" ? bv - av : av - bv;
        });
      }
      const start = offset ?? 0;
      const end = limit != null ? start + limit : undefined;
      return out.slice(start, end) as T[];
    },
    async create({ data }: { model: string; data: Record<string, unknown> }) {
      const current = createCalls++;
      if (failOnCreateIndex != null && current === failOnCreateIndex) {
        throw new Error("transient db error");
      }
      rows.push({ ...data });
      return data;
    },
  };
}

function spyLogger(): AuditLogger & {
  error: ReturnType<typeof vi.fn>;
  warn: ReturnType<typeof vi.fn>;
} {
  return {
    error: vi.fn(),
    warn: vi.fn(),
    info: vi.fn(),
    debug: vi.fn(),
  };
}

/**
 * Build a fake endpoint context whose `context` carries the adapter, logger and
 * a `runInBackground` that collects the detached promises so the test can
 * deterministically await the whole fan-out before asserting.
 */
let idCounter = 0;

function makeCtx(adapter: unknown, logger: AuditLogger) {
  const background: Promise<unknown>[] = [];
  const ctx = {
    context: {
      adapter,
      logger,
      runInBackground: (p: Promise<unknown>) => {
        background.push(p);
      },
      generateId: ({ model }: { model: string }) => `${model}-${idCounter++}`,
    },
  };
  return { ctx: ctx as never, background };
}

describe("databaseSink chained write-failure isolation (via recorder)", () => {
  it("logs a critical chained-write failure via logger.error and never throws", async () => {
    idCounter = 0;
    // Fail the 3rd chained create (index 2 → the 3rd recorded event).
    const adapter = memoryAdapter(2);
    const logger = spyLogger();
    const { ctx, background } = makeCtx(adapter, logger);

    // `mode:"await"` funnels the batch through a single background task per
    // record() call, so awaiting `background` drains the whole fan-out.
    const recorder = createRecorder([databaseSink({ chain: true })], {
      mode: "await",
    });

    // Record five events one after another. The 3rd write rejects inside the
    // sink; the recorder must swallow it (logger.error, critical sink) without
    // propagating — record() itself is fire-and-forget and never throws.
    for (let i = 0; i < 5; i++) {
      expect(() => recorder.record(ctx, "user_signed_in")).not.toThrow();
    }

    // Drain all detached batches; none of them should reject.
    await expect(Promise.all(background)).resolves.toBeDefined();

    // The failed write was logged exactly once at error level (critical sink),
    // not warn (which is the non-critical path).
    expect(logger.error).toHaveBeenCalledTimes(1);
    const [message, err] = logger.error.mock.calls[0]!;
    expect(message).toContain("sink 'database' failed");
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toBe("transient db error");
    expect(logger.warn).not.toHaveBeenCalled();
  });

  it("the chain queue survives the rejected write so later events stay gap-free", async () => {
    idCounter = 0;
    const adapter = memoryAdapter(2);
    const logger = spyLogger();
    const { ctx, background } = makeCtx(adapter, logger);
    const recorder = createRecorder([databaseSink({ chain: true })], {
      mode: "await",
    });

    for (let i = 0; i < 5; i++) recorder.record(ctx, "user_signed_in");
    await Promise.all(background);

    // 5 attempted, 1 rejected → 4 rows persisted.
    expect(adapter.createCalls).toBe(5);
    expect(adapter.rows.length).toBe(4);

    // The failed write never consumed a sequence number, so the survivors form
    // a contiguous 0..3 chain (no hole) and verify intact.
    const sequences = adapter.rows
      .map((r) => Number(r.sequence))
      .sort((a, b) => a - b);
    expect(sequences).toEqual([0, 1, 2, 3]);

    const result = await verifyChain(adapter as never);
    expect(result.ok).toBe(true);
    expect(result.count).toBe(4);
    expect(result.broken).toBeNull();
  });

  it("a healthy non-critical peer sink still receives the event the DB write failed", async () => {
    idCounter = 0;
    const adapter = memoryAdapter(0); // first (and only) DB write rejects
    const logger = spyLogger();
    const { ctx, background } = makeCtx(adapter, logger);

    const peerEvents: string[] = [];
    const peerSink = {
      id: "peer",
      critical: false,
      async write(event: { eventType: string }) {
        peerEvents.push(event.eventType);
      },
    };

    const recorder = createRecorder([databaseSink({ chain: true }), peerSink], {
      mode: "await",
    });

    recorder.record(ctx, "user_signed_up");
    await Promise.all(background);

    // The DB sink failed (logged at error), but the fan-out continued and the
    // healthy peer still observed the event — a failing sink never aborts the
    // batch.
    expect(logger.error).toHaveBeenCalledTimes(1);
    expect(adapter.rows.length).toBe(0);
    expect(peerEvents).toEqual(["user_signed_up"]);
  });
});
