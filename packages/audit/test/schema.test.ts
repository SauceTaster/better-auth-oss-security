import { describe, expect, it } from "vitest";
import { audit } from "../src/plugin";

/**
 * The audit plugin declares its `auditLog` model inline. These tests pin the
 * indexed columns and field shape so a regression (a dropped `index: true` or a
 * renamed model) fails loudly — the single-column indexes are what keep the
 * SIEM-style `getAuditLogs` filters off a full table scan.
 */
interface SchemaField {
  type: string;
  required?: boolean;
  index?: boolean;
}

function auditFields(modelName = "auditLog"): Record<string, SchemaField> {
  const plugin = audit({ modelName });
  const schema = plugin.schema as Record<
    string,
    { fields: Record<string, SchemaField> }
  >;
  const model = schema[modelName];
  if (!model) throw new Error(`model ${modelName} missing from schema`);
  return model.fields;
}

function field(fields: Record<string, SchemaField>, name: string): SchemaField {
  const f = fields[name];
  if (!f) throw new Error(`field ${name} missing from schema`);
  return f;
}

describe("audit schema", () => {
  it("declares the model under the default name", () => {
    const plugin = audit();
    expect(plugin.schema).toBeTruthy();
    expect(Object.keys(plugin.schema as object)).toContain("auditLog");
  });

  it("honors a custom modelName", () => {
    const plugin = audit({ modelName: "securityLog" });
    expect(Object.keys(plugin.schema as object)).toEqual(["securityLog"]);
  });

  it("marks the query/sort columns as indexed", () => {
    const fields = auditFields();
    for (const name of [
      "eventType",
      "userId",
      "organizationId",
      "identifier",
      "createdAt",
    ]) {
      expect(field(fields, name).index, `${name} should be indexed`).toBe(true);
    }
  });

  it("does not index high-cardinality / free-text columns", () => {
    const fields = auditFields();
    for (const name of [
      "metadata",
      "userAgent",
      "ipAddress",
      "path",
      "status",
    ]) {
      expect(
        field(fields, name).index ?? false,
        `${name} should not be indexed`,
      ).toBe(false);
    }
  });

  it("keeps required flags correct and the chain columns optional", () => {
    const fields = auditFields();
    expect(field(fields, "eventType").required).toBe(true);
    expect(field(fields, "createdAt").required).toBe(true);
    // Hash-chain columns are always declared but only populated when chain: true.
    for (const name of ["sequence", "prevHash", "rowHash"]) {
      expect(field(fields, name).required ?? false).toBe(false);
    }
  });
});
