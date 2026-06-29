import { createHash } from "node:crypto";
import type { AuditEvent, RedactOptions } from "./types";

/**
 * Report which personally-identifiable fields the given redaction config still
 * persists in **cleartext**. Used to surface the default privacy posture.
 *
 * By design `audit()` stores `ipAddress`, `userAgent` and the `identifier`
 * (often an email) verbatim unless redaction is configured — the audit trail's
 * forensic value comes from those very fields, so the library defaults to
 * fidelity over minimization. This helper lets the plugin warn an operator who
 * has not made a deliberate choice, without changing the stored data.
 *
 * @returns the list of cleartext PII field names (empty when all are redacted).
 */
export function cleartextPiiFields(
  options: RedactOptions | undefined,
): string[] {
  const fields: string[] = [];
  if (!options?.ipAddress) fields.push("ipAddress");
  if (!options?.userAgent) fields.push("userAgent");
  // `keep` (or unset) leaves the identifier verbatim; `mask`/`hash`/`drop` do not.
  const id = options?.identifier ?? "keep";
  if (id === "keep") fields.push("identifier");
  return fields;
}

function maskIdentifier(value: string): string {
  const at = value.indexOf("@");
  if (at > 0) {
    const local = value.slice(0, at);
    const domain = value.slice(at);
    const first = local[0] ?? "";
    return `${first}${"*".repeat(Math.max(local.length - 1, 1))}${domain}`;
  }
  if (value.length <= 2) return "*".repeat(value.length);
  return `${value[0]}${"*".repeat(value.length - 2)}${value[value.length - 1]}`;
}

function hashIdentifier(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

/**
 * Apply PII redaction to an event. Returns a new object; never mutates input.
 */
export function applyRedaction(
  event: AuditEvent,
  options: RedactOptions | undefined,
): AuditEvent {
  if (!options) return event;
  let next: AuditEvent = { ...event };

  if (options.ipAddress) next.ipAddress = null;
  if (options.userAgent) next.userAgent = null;

  if (next.identifier && options.identifier && options.identifier !== "keep") {
    switch (options.identifier) {
      case "mask":
        next.identifier = maskIdentifier(next.identifier);
        break;
      case "hash":
        next.identifier = hashIdentifier(next.identifier);
        break;
      case "drop":
        next.identifier = null;
        break;
    }
  }

  if (options.custom) next = options.custom(next);
  return next;
}
