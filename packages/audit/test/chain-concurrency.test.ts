import { describe, expect, it } from "vitest";
import { verifyChain } from "../src/chain";
import { databaseSink } from "../src/sinks/database";
import type { AuditEvent, AuditSinkWriteContext } from "../src/types";

/**
 * A deliberately racy in-memory adapter. Both `findMany` and `create` yield to
 * the microtask/macrotask queue before touching the backing array, so if the
 * sink did NOT serialize its chained writes, two concurrently-issued events
 * would both read the same head (same `sequence`/`prevHash`) before either
 * insert lands — producing duplicate sequences and a forked chain. The variable
 * latency widens the interleaving window so a regression surfaces reliably.
 */
function racyAdapter(rows: Record<string, unknown>[]) {
  let createCalls = 0;
  let findManyCalls = 0;
  const adapter = {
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
      findManyCalls += 1;
      // Yield with a small jitter so reads and writes interleave unpredictably.
      await new Promise((r) => setTimeout(r, Math.random() * 4));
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
      createCalls += 1;
      // Yield before committing so an un-serialized writer could slip its read
      // in between this read-head and this insert.
      await new Promise((r) => setTimeout(r, Math.random() * 4));
      rows.push({ ...data });
      return data;
    },
  };
  return {
    adapter,
    rows,
    get createCalls() {
      return createCalls;
    },
    get findManyCalls() {
      return findManyCalls;
    },
  };
}

function makeEvent(i: number): AuditEvent {
  return {
    id: `evt-${i}`,
    eventType: "user_signed_in",
    userId: `u${i}`,
    organizationId: null,
    identifier: `user${i}@example.com`,
    sessionId: `s${i}`,
    actorId: `u${i}`,
    ipAddress: "127.0.0.1",
    userAgent: "vitest",
    method: "email",
    path: "/sign-in/email",
    status: "success",
    metadata: { i },
    createdAt: new Date(1_700_000_000_000 + i * 1000),
  };
}

function writeContext(adapter: unknown): AuditSinkWriteContext {
  const logger = {
    error: () => {},
    warn: () => {},
    info: () => {},
    debug: () => {},
  };
  return {
    // The sink reads the adapter off `ctx.request.context.adapter`.
    request: { context: { adapter } } as never,
    logger,
  };
}

describe("databaseSink chain serialization under concurrency", () => {
  it("stays gap-free when many writes are issued in parallel", async () => {
    const N = 50;
    const harness = racyAdapter([]);
    const { adapter, rows } = harness;
    const sink = databaseSink({ chain: true });
    const ctx = writeContext(adapter);

    // Fire every write at once — no awaiting between them. The sink must
    // funnel them through its internal serialized tail.
    await Promise.all(
      Array.from({ length: N }, (_, i) => sink.write(makeEvent(i), ctx)),
    );

    expect(rows.length).toBe(N);
    expect(harness.createCalls).toBe(N);

    // Sequences are exactly 0..N-1, each present once (gap-free, no duplicates).
    const sequences = rows.map((r) => Number(r.sequence)).sort((a, b) => a - b);
    expect(sequences).toEqual(Array.from({ length: N }, (_, i) => i));

    // The full chain verifies: every prevHash links to its predecessor's
    // rowHash and no hash was forked.
    const result = await verifyChain(adapter as never);
    expect(result.ok).toBe(true);
    expect(result.count).toBe(N);
    expect(result.broken).toBeNull();
  });

  it("preserves insertion order in the chain (id ordering tracks sequence)", async () => {
    const N = 30;
    const { adapter, rows } = racyAdapter([]);
    const sink = databaseSink({ chain: true });
    const ctx = writeContext(adapter);

    await Promise.all(
      Array.from({ length: N }, (_, i) => sink.write(makeEvent(i), ctx)),
    );

    // Because the queue serializes strictly FIFO, the event fired first gets
    // sequence 0, the next gets 1, and so on.
    const bySequence = [...rows].sort(
      (a, b) => Number(a.sequence) - Number(b.sequence),
    );
    expect(bySequence.map((r) => r.id)).toEqual(
      Array.from({ length: N }, (_, i) => `evt-${i}`),
    );
  });

  it("a single failed write does not break the chain for subsequent writes", async () => {
    const { adapter, rows } = racyAdapter([]);
    // Make the 3rd create (index 2) reject once, leaving a hole the queue must
    // recover from without corrupting the surviving chain.
    let createIndex = 0;
    const realCreate = adapter.create.bind(adapter);
    adapter.create = async (args) => {
      const current = createIndex++;
      if (current === 2) {
        throw new Error("transient db error");
      }
      return realCreate(args);
    };

    const sink = databaseSink({ chain: true });
    const ctx = writeContext(adapter);

    const results = await Promise.allSettled(
      Array.from({ length: 6 }, (_, i) => sink.write(makeEvent(i), ctx)),
    );

    // Exactly one write rejected (the surfaced critical failure); the rest land.
    const rejected = results.filter((r) => r.status === "rejected");
    expect(rejected.length).toBe(1);
    expect(rows.length).toBe(5);

    // The surviving rows still form an intact, gap-free chain (sequences are
    // contiguous because the failed write never consumed a sequence number).
    const result = await verifyChain(adapter as never);
    expect(result.ok).toBe(true);
    expect(result.count).toBe(5);
  });
});
