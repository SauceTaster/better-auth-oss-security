import type { GenericEndpointContext } from "better-auth";
import {
  type ChainedAuditLogRecord,
  computeRowHash,
  GENESIS_PREV_HASH,
} from "../chain";
import type { AuditEvent, AuditLogRecord, AuditSink } from "../types";

export const DEFAULT_MODEL_NAME = "auditLog";

export interface DatabaseSinkOptions {
  /** Model/table name. Must match the plugin's `modelName`. Default `auditLog`. */
  modelName?: string;
  /**
   * Enable tamper-evident hash chaining. Each row stores a `sequence`
   * (monotonic, gap-free), a `prevHash` (the predecessor's `rowHash`), and a
   * `rowHash` (sha256 of the canonicalized fields + sequence + prevHash).
   * `verifyChain()` can later detect any alteration, deletion, reordering or
   * insertion.
   *
   * Chaining serializes DB writes for this sink (each row must read the
   * previous head to anchor on), so it trades write throughput for integrity.
   * It is therefore mutually exclusive in spirit with buffered/batched writes.
   * Default `false`.
   */
  chain?: boolean;
}

function serialize(event: AuditEvent): AuditLogRecord & { id: string } {
  return {
    id: event.id,
    eventType: event.eventType,
    userId: event.userId ?? null,
    organizationId: event.organizationId ?? null,
    identifier: event.identifier ?? null,
    sessionId: event.sessionId ?? null,
    actorId: event.actorId ?? event.userId ?? null,
    ipAddress: event.ipAddress ?? null,
    userAgent: event.userAgent ?? null,
    method: event.method ?? null,
    path: event.path ?? null,
    status: event.status ?? "success",
    metadata: event.metadata ? JSON.stringify(event.metadata) : null,
    createdAt: event.createdAt,
  };
}

interface ChainAdapter {
  create: (args: {
    model: string;
    data: Record<string, unknown>;
    forceAllowId?: boolean;
  }) => Promise<unknown>;
  findMany: <T>(args: {
    model: string;
    where?: unknown;
    limit?: number;
    sortBy?: { field: string; direction: "asc" | "desc" };
  }) => Promise<T[]>;
}

/**
 * The durable sink: persists every event to the `auditLog` table via Better
 * Auth's database adapter. This is the source of truth and powers the
 * `getAuditLogs` / `getAllAuditLogs` query endpoints. It is `critical` by
 * default so a failed write is surfaced rather than silently dropped.
 *
 * When `chain: true`, rows are written through a per-sink serialized queue so
 * the monotonic `sequence` and hash chain stay consistent under concurrent
 * events; see {@link verifyChain} to audit the result.
 */
export function databaseSink(options: DatabaseSinkOptions = {}): AuditSink {
  const modelName = options.modelName ?? DEFAULT_MODEL_NAME;
  const chain = options.chain ?? false;

  // Serializes chained writes: each row depends on the current head, so writes
  // must happen one-at-a-time within this sink instance.
  let tail: Promise<void> = Promise.resolve();

  async function readHead(
    adapter: ChainAdapter,
  ): Promise<ChainedAuditLogRecord | null> {
    const rows = await adapter.findMany<Record<string, unknown>>({
      model: modelName,
      limit: 1,
      sortBy: { field: "sequence", direction: "desc" },
    });
    const row = rows[0];
    if (!row) return null;
    return {
      ...(row as unknown as AuditLogRecord),
      sequence: Number(row.sequence ?? 0),
      prevHash:
        typeof row.prevHash === "string" ? row.prevHash : GENESIS_PREV_HASH,
      rowHash: typeof row.rowHash === "string" ? row.rowHash : "",
    };
  }

  async function writeChained(
    adapter: ChainAdapter,
    record: AuditLogRecord & { id: string },
  ): Promise<void> {
    const head = await readHead(adapter);
    const sequence = head ? head.sequence + 1 : 0;
    const prevHash = head ? head.rowHash : GENESIS_PREV_HASH;
    const rowHash = computeRowHash(record, sequence, prevHash);
    const data: Record<string, unknown> = {
      ...record,
      sequence,
      prevHash,
      rowHash,
    };
    await adapter.create({
      model: modelName,
      data,
      forceAllowId: true,
    });
  }

  return {
    id: "database",
    critical: true,
    async write(event, ctx) {
      const request = ctx.request as GenericEndpointContext | undefined;
      const adapter = request?.context?.adapter as ChainAdapter | undefined;
      if (!adapter) {
        ctx.logger.warn(
          "[audit] database sink: no adapter on context; event not persisted",
          { eventType: event.eventType, id: event.id },
        );
        return;
      }
      const record = serialize(event);

      if (!chain) {
        await adapter.create({
          model: modelName,
          data: record as unknown as Record<string, unknown>,
          forceAllowId: true,
        });
        return;
      }

      // Chain the write onto the serialized tail. Each task awaits the prior
      // one so the sequence/hash head is read after the previous insert lands.
      // We must not let one failed write break the queue for the next.
      const run = tail.then(() => writeChained(adapter, record));
      tail = run.catch(() => {});
      await run;
    },
  };
}
