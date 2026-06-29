import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it, vi } from "vitest";
import { verifyChain } from "../src/chain";
import { audit } from "../src/plugin";

function freshDb(): Record<string, any[]> {
  return {
    user: [],
    session: [],
    account: [],
    verification: [],
    auditLog: [],
    member: [],
    organization: [],
  };
}

function makeAuth() {
  const db = freshDb();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: "test-secret-test-secret-test-secret",
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [audit({ chain: true })],
  });
  return { auth, db };
}

async function adapterFor(auth: ReturnType<typeof makeAuth>["auth"]) {
  const ctx = await auth.$context;
  return ctx.adapter;
}

async function rowCount(auth: ReturnType<typeof makeAuth>["auth"]) {
  const adapter = await adapterFor(auth);
  const rows = await adapter.findMany<Record<string, any>>({
    model: "auditLog",
  });
  return rows.length;
}

describe("audit hash chain (end-to-end)", () => {
  it("persists sequence/prevHash/rowHash and verifies the chain across events", async () => {
    const { auth } = makeAuth();

    // Generate several events: a sign-up plus two sign-ins -> multiple rows.
    await auth.api.signUpEmail({
      body: {
        email: "alice@example.com",
        password: "Password123!",
        name: "Alice",
      },
    });
    await auth.api.signInEmail({
      body: { email: "alice@example.com", password: "Password123!" },
    });
    await auth.api.signInEmail({
      body: { email: "alice@example.com", password: "Password123!" },
    });

    // Wait for the durable, serialized writes to land.
    await vi.waitFor(
      async () => expect(await rowCount(auth)).toBeGreaterThanOrEqual(4),
      {
        timeout: 4000,
        interval: 25,
      },
    );

    const adapter = await adapterFor(auth);
    const rows = await adapter.findMany<Record<string, any>>({
      model: "auditLog",
      sortBy: { field: "sequence", direction: "asc" },
    });

    // Sequence is gap-free starting at 0.
    expect(rows.map((r) => Number(r.sequence))).toEqual(rows.map((_, i) => i));
    // Every row carries the integrity columns.
    for (const row of rows) {
      expect(typeof row.rowHash).toBe("string");
      expect((row.rowHash as string).length).toBe(64);
      expect(typeof row.prevHash).toBe("string");
    }
    // First row anchors on the genesis prevHash.
    expect(rows[0]!.prevHash).toBe("0".repeat(64));
    // Each row's prevHash equals the previous row's rowHash.
    for (let i = 1; i < rows.length; i++) {
      expect(rows[i]!.prevHash).toBe(rows[i - 1]!.rowHash);
    }

    const result = await verifyChain(adapter as never);
    expect(result.ok).toBe(true);
    expect(result.count).toBe(rows.length);
    expect(result.broken).toBeNull();
  });

  it("verifyChain flags a row whose contents were tampered with", async () => {
    const { auth } = makeAuth();

    await auth.api.signUpEmail({
      body: { email: "bob@example.com", password: "Password123!", name: "Bob" },
    });

    await vi.waitFor(
      async () => expect(await rowCount(auth)).toBeGreaterThanOrEqual(2),
      {
        timeout: 4000,
        interval: 25,
      },
    );

    const adapter = await adapterFor(auth);
    const rows = await adapter.findMany<Record<string, any>>({
      model: "auditLog",
      sortBy: { field: "sequence", direction: "asc" },
    });
    const target = rows[1]!;

    // Mutate a persisted row out-of-band, simulating a malicious DB edit.
    await adapter.update({
      model: "auditLog",
      where: [{ field: "id", value: target.id }],
      update: { identifier: "attacker@evil.com" },
    });

    const result = await verifyChain(adapter as never);
    expect(result.ok).toBe(false);
    expect(result.broken?.reason).toBe("hash_mismatch");
    expect(result.broken?.id).toBe(target.id);
  });
});
