import { describe, expect, it } from "vitest";
import {
  type ChainQueryAdapter,
  canonicalize,
  computeRowHash,
  GENESIS_PREV_HASH,
  verifyChain,
} from "../src/chain";
import type { AuditLogRecord } from "../src/types";

function baseRecord(overrides: Partial<AuditLogRecord> = {}): AuditLogRecord {
  return {
    id: "id-1",
    eventType: "user_signed_in",
    userId: "u1",
    organizationId: null,
    identifier: "a@example.com",
    sessionId: "s1",
    actorId: "u1",
    ipAddress: "127.0.0.1",
    userAgent: "vitest",
    method: "email",
    path: "/sign-in/email",
    status: "success",
    metadata: null,
    createdAt: new Date("2024-01-01T00:00:00.000Z"),
    ...overrides,
  };
}

/** Build a valid chain of N records as plain rows, ready for an array adapter. */
function buildChain(n: number): Record<string, unknown>[] {
  const rows: Record<string, unknown>[] = [];
  let prevHash = GENESIS_PREV_HASH;
  for (let i = 0; i < n; i++) {
    const record = baseRecord({ id: `id-${i}`, identifier: `user${i}@x.com` });
    const rowHash = computeRowHash(record, i, prevHash);
    rows.push({ ...record, sequence: i, prevHash, rowHash });
    prevHash = rowHash;
  }
  return rows;
}

/** A trivial in-memory adapter that sorts/pages over a row array. */
function arrayAdapter(rows: Record<string, unknown>[]): ChainQueryAdapter {
  return {
    async findMany({ limit, offset, sortBy }) {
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
      return out.slice(start, end) as never;
    },
  };
}

describe("audit hash chain", () => {
  it("canonicalize is order-stable and disambiguates field boundaries", () => {
    const a = canonicalize(
      baseRecord({ id: "ab", eventType: "c" }),
      0,
      GENESIS_PREV_HASH,
    );
    const b = canonicalize(
      baseRecord({ id: "a", eventType: "bc" }),
      0,
      GENESIS_PREV_HASH,
    );
    expect(a).not.toBe(b);
  });

  it("computeRowHash is deterministic for identical inputs", () => {
    const r = baseRecord();
    expect(computeRowHash(r, 3, "deadbeef")).toBe(
      computeRowHash(r, 3, "deadbeef"),
    );
  });

  it("a sequence/prevHash change changes the hash", () => {
    const r = baseRecord();
    expect(computeRowHash(r, 0, GENESIS_PREV_HASH)).not.toBe(
      computeRowHash(r, 1, GENESIS_PREV_HASH),
    );
    expect(computeRowHash(r, 0, GENESIS_PREV_HASH)).not.toBe(
      computeRowHash(r, 0, "ff"),
    );
  });

  it("verifies an intact chain", async () => {
    const rows = buildChain(5);
    const result = await verifyChain(arrayAdapter(rows), { batchSize: 2 });
    expect(result.ok).toBe(true);
    expect(result.count).toBe(5);
    expect(result.broken).toBeNull();
  });

  it("verifies an empty table as intact", async () => {
    const result = await verifyChain(arrayAdapter([]));
    expect(result.ok).toBe(true);
    expect(result.count).toBe(0);
  });

  it("detects an altered row (hash_mismatch)", async () => {
    const rows = buildChain(4);
    // Tamper with row 2's contents without recomputing its hash.
    rows[2]!.identifier = "attacker@evil.com";
    const result = await verifyChain(arrayAdapter(rows));
    expect(result.ok).toBe(false);
    expect(result.broken?.reason).toBe("hash_mismatch");
    expect(result.broken?.sequence).toBe(2);
    expect(result.count).toBe(2);
  });

  it("detects a deleted row (sequence_gap)", async () => {
    const rows = buildChain(4);
    rows.splice(2, 1); // remove sequence 2, leaving 0,1,3
    const result = await verifyChain(arrayAdapter(rows));
    expect(result.ok).toBe(false);
    expect(result.broken?.reason).toBe("sequence_gap");
    expect(result.broken?.sequence).toBe(3);
  });

  it("detects a reordered/replaced row (prev_mismatch)", async () => {
    const rows = buildChain(4);
    // Re-stamp row 2 with a fresh, internally-consistent rowHash but the wrong
    // prevHash — as if a row were spliced in or re-anchored.
    const record = baseRecord({ id: "id-2", identifier: "user2@x.com" });
    const badPrev = "a".repeat(64);
    rows[2] = {
      ...record,
      sequence: 2,
      prevHash: badPrev,
      rowHash: computeRowHash(record, 2, badPrev),
    };
    const result = await verifyChain(arrayAdapter(rows));
    expect(result.ok).toBe(false);
    expect(result.broken?.reason).toBe("prev_mismatch");
    expect(result.broken?.sequence).toBe(2);
  });
});
