import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import {
  admin as adminPlugin,
  organization as organizationPlugin,
} from "better-auth/plugins";
import { describe, expect, it, vi } from "vitest";
import { audit } from "../src/plugin";

/** Memory adapter throws on reads of unseeded models, so seed the standard tables. */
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

/** Build an auth instance with hash chaining + the admin plugin (for the role gate). */
function makeAuth() {
  const db = freshDb();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: "test-secret-test-secret-test-secret",
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [adminPlugin(), audit({ chain: true })],
  });
  return { auth, db };
}

/**
 * Build an auth instance with the organization plugin so the `member`/
 * `organization` models are registered — `/audit/list-all`'s admin gate
 * (`adminOrgIds`) reads org membership, not the admin-plugin `role`.
 */
function makeOrgAuth() {
  const db = freshDb();
  const auth = betterAuth({
    baseURL: "http://localhost:3000",
    secret: "test-secret-test-secret-test-secret",
    database: memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [organizationPlugin(), audit({ chain: true })],
  });
  return { auth, db };
}

/** Either factory's auth — the org plugin widens the inferred user/api types. */
type AnyAuth =
  | ReturnType<typeof makeAuth>["auth"]
  | ReturnType<typeof makeOrgAuth>["auth"];

async function adapterFor(auth: AnyAuth) {
  const ctx = await auth.$context;
  return ctx.adapter;
}

async function rowCount(auth: AnyAuth) {
  const adapter = await adapterFor(auth);
  const rows = await adapter.findMany<Record<string, any>>({
    model: "auditLog",
  });
  return rows.length;
}

/** Sign up a user, returning the session cookie header for authed calls. */
async function signUpWithCookie(auth: AnyAuth, email: string) {
  const res = await auth.api.signUpEmail({
    body: { email, password: "Password123!", name: "Tester" },
    returnHeaders: true,
  });
  const setCookie = res.headers.get("set-cookie") ?? "";
  const cookie = setCookie.split(";")[0] ?? "";
  return { headers: new Headers({ cookie }), userId: res.response.user.id };
}

/** Promote a user to the `admin` role via the admin plugin's user.role field. */
async function makeAdmin(auth: AnyAuth, userId: string) {
  const adapter = await adapterFor(auth);
  await adapter.update({
    model: "user",
    where: [{ field: "id", value: userId }],
    update: { role: "admin" },
  });
}

/**
 * Seed an organization + an owner membership so `adminOrgIds` (which reads the
 * `member` model directly) returns a non-empty list — the gate that
 * `/audit/list-all` uses. The adapter generates ids, so we read the created
 * organization's id back and link the membership to it.
 */
async function makeOrgAdmin(auth: AnyAuth, userId: string) {
  const adapter = await adapterFor(auth);
  const org = await adapter.create<Record<string, any>>({
    model: "organization",
    data: { name: "Acme", slug: "acme", createdAt: new Date() },
  });
  await adapter.create({
    model: "member",
    data: {
      organizationId: org.id,
      userId,
      role: "owner",
      createdAt: new Date(),
    },
  });
  return org.id as string;
}

describe("verify-chain endpoint (end-to-end)", () => {
  it("returns ok:true for an intact chain to an admin", async () => {
    const { auth } = makeAuth();
    const { headers, userId } = await signUpWithCookie(
      auth,
      "owner@example.com",
    );
    await makeAdmin(auth, userId);

    await vi.waitFor(
      async () => expect(await rowCount(auth)).toBeGreaterThanOrEqual(2),
      {
        timeout: 4000,
        interval: 25,
      },
    );

    const result: any = await (auth.api as any).verifyAuditChain({ headers });
    expect(result.ok).toBe(true);
    expect(result.count).toBeGreaterThanOrEqual(2);
    expect(result.broken).toBeNull();
  });

  it("returns ok:false with the tampered row when a row is altered", async () => {
    const { auth } = makeAuth();
    const { headers, userId } = await signUpWithCookie(
      auth,
      "owner2@example.com",
    );
    await makeAdmin(auth, userId);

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
    await adapter.update({
      model: "auditLog",
      where: [{ field: "id", value: target.id }],
      update: { identifier: "attacker@evil.com" },
    });

    const result: any = await (auth.api as any).verifyAuditChain({ headers });
    expect(result.ok).toBe(false);
    expect(result.broken?.reason).toBe("hash_mismatch");
    expect(result.broken?.id).toBe(target.id);
  });

  it("forbids a non-admin (default role) from verifying the chain", async () => {
    const { auth } = makeAuth();
    const { headers } = await signUpWithCookie(auth, "regular@example.com");

    await expect(
      (auth.api as any).verifyAuditChain({ headers }),
    ).rejects.toMatchObject({ status: "FORBIDDEN" });
  });

  it("rejects an unauthenticated request", async () => {
    const { auth } = makeAuth();
    await expect((auth.api as any).verifyAuditChain({})).rejects.toBeDefined();
  });

  it("attaches a verify result to getAuditLogs when ?verify=true for an admin", async () => {
    const { auth } = makeAuth();
    const { headers, userId } = await signUpWithCookie(
      auth,
      "owner3@example.com",
    );
    await makeAdmin(auth, userId);

    await vi.waitFor(
      async () => expect(await rowCount(auth)).toBeGreaterThanOrEqual(2),
      {
        timeout: 4000,
        interval: 25,
      },
    );

    const result: any = await (auth.api as any).getAuditLogs({
      headers,
      query: { verify: "true" },
    });
    expect(Array.isArray(result.events)).toBe(true);
    expect(result.verify).toBeDefined();
    expect(result.verify.ok).toBe(true);
    expect(result.verify.broken).toBeNull();
  });

  it("omits the verify result from getAuditLogs for a non-admin even with ?verify=true", async () => {
    const { auth } = makeAuth();
    const { headers } = await signUpWithCookie(auth, "regular2@example.com");

    await vi.waitFor(
      async () => expect(await rowCount(auth)).toBeGreaterThanOrEqual(2),
      {
        timeout: 4000,
        interval: 25,
      },
    );

    const result: any = await (auth.api as any).getAuditLogs({
      headers,
      query: { verify: "true" },
    });
    expect(result.verify).toBeUndefined();
  });

  it("attaches a verify result to getAllAuditLogs when ?verify=true for an org admin", async () => {
    const { auth } = makeOrgAuth();
    const { headers, userId } = await signUpWithCookie(
      auth,
      "org-owner@example.com",
    );
    await makeOrgAdmin(auth, userId);

    await vi.waitFor(
      async () => expect(await rowCount(auth)).toBeGreaterThanOrEqual(2),
      {
        timeout: 4000,
        interval: 25,
      },
    );

    const result: any = await (auth.api as any).getAllAuditLogs({
      headers,
      query: { verify: "true" },
    });
    expect(Array.isArray(result.events)).toBe(true);
    expect(result.verify).toBeDefined();
    expect(result.verify.ok).toBe(true);
    expect(result.verify.broken).toBeNull();
  });

  it("surfaces a tampered chain through getAllAuditLogs ?verify=true", async () => {
    const { auth } = makeOrgAuth();
    const { headers, userId } = await signUpWithCookie(
      auth,
      "org-owner2@example.com",
    );
    await makeOrgAdmin(auth, userId);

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
    await adapter.update({
      model: "auditLog",
      where: [{ field: "id", value: target.id }],
      update: { identifier: "attacker@evil.com" },
    });

    const result: any = await (auth.api as any).getAllAuditLogs({
      headers,
      query: { verify: "true" },
    });
    expect(result.verify.ok).toBe(false);
    expect(result.verify.broken?.id).toBe(target.id);
  });

  it("returns no events and no verify result from getAllAuditLogs for a non-admin", async () => {
    const { auth } = makeOrgAuth();
    const { headers } = await signUpWithCookie(auth, "org-regular@example.com");

    await vi.waitFor(
      async () => expect(await rowCount(auth)).toBeGreaterThanOrEqual(2),
      {
        timeout: 4000,
        interval: 25,
      },
    );

    const result: any = await (auth.api as any).getAllAuditLogs({
      headers,
      query: { verify: "true" },
    });
    expect(result.events).toEqual([]);
    expect(result.verify).toBeUndefined();
  });
});
