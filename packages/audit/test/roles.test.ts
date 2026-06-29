import { describe, expect, it } from "vitest";
import { hasPrivilegedRole } from "../src/plugin";

describe("hasPrivilegedRole (audit authorization boundary)", () => {
  it("accepts exact privileged roles", () => {
    expect(hasPrivilegedRole("owner")).toBe(true);
    expect(hasPrivilegedRole("admin")).toBe(true);
    expect(hasPrivilegedRole("ADMIN")).toBe(true);
    expect(hasPrivilegedRole(" owner ")).toBe(true);
  });

  it("accepts a privileged role inside a comma-separated list", () => {
    expect(hasPrivilegedRole("member,admin")).toBe(true);
    expect(hasPrivilegedRole("owner,billing")).toBe(true);
  });

  it("does NOT over-grant to custom roles that merely contain the word", () => {
    // These are the exact strings the old substring `/owner|admin/i` test wrongly matched.
    expect(hasPrivilegedRole("billing-admin")).toBe(false);
    expect(hasPrivilegedRole("admin-readonly")).toBe(false);
    expect(hasPrivilegedRole("co-owner")).toBe(false);
    expect(hasPrivilegedRole("administrador")).toBe(false);
    expect(hasPrivilegedRole("superadmin")).toBe(false);
  });

  it("rejects ordinary and empty roles", () => {
    expect(hasPrivilegedRole("member")).toBe(false);
    expect(hasPrivilegedRole("")).toBe(false);
    expect(hasPrivilegedRole(null)).toBe(false);
    expect(hasPrivilegedRole(undefined)).toBe(false);
  });
});
