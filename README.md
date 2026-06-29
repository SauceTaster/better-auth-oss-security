# better-auth-oss-security

Open-source replacements for **Better Auth's paid Infrastructure security
plugins**, because paywalling security primitives is lame.

[Better Auth Infrastructure](https://better-auth.com/docs/infrastructure) is a
paid, hosted service. Its `dash()` and `sentinel()` plugins are thin clients that
ship your auth events and security state to Better Auth's cloud (`apiUrl`,
`kvUrl`, `apiKey`) — the detection logic and the audit store live server-side and
are gated (`sentinel()` requires the **pro** plan or above). This repo
reimplements that functionality as ordinary Better Auth plugins that run entirely
against **your own database** — no hosted backend, no API key, no plan tier.

## Packages

| Package                                 | Replaces                                   | Status |
| --------------------------------------- | ------------------------------------------ | ------ |
| [`better-auth-audit`](packages/audit)   | `dash()` audit logs + log export           | ✅ **Done** — DB-backed audit trail + OpenTelemetry / webhook / console sinks, query endpoints, redaction. Typechecks, builds, 101 tests green. |
| [`better-auth-sentinel`](packages/sentinel) | `sentinel()` abuse & threat protection | ✅ **Done** — local detectors (credential stuffing, velocity/rate-limit, disposable email, impossible travel, HIBP compromised passwords, geo-block, bot, suspicious IP, stale accounts) + Proof-of-Work challenges + a client plugin that auto-solves them + a server-signed, privacy-respecting visitor fingerprint, against a pluggable store (memory / Redis / Valkey / `secondaryStorage`) instead of hosted KV. Emits `security_*` events into the audit pipeline. Typechecks, builds, 302 tests green. Free-trial abuse detection is still planned. |
| `better-auth-dash` *(maybe)*            | `dash()` admin/analytics console           | ⬜ **Deferred** — the admin-CRUD/analytics surface largely overlaps Better Auth's **free** `admin` + `organization` plugins; it's a management UI, not paywalled security. |

## How the paywall maps to OSS

| Paid (`@better-auth/infra`)                       | This repo                                              |
| ------------------------------------------------- | ----------------------------------------------------- |
| Events POSTed to hosted Infra (`apiUrl`/`apiKey`) | Events written to your DB via the Better Auth adapter |
| Read back via hosted dashboard / API              | `getAuditLogs` / `getAllAuditLogs` endpoints on your server |
| No export path (hosted-only)                      | Pluggable sinks: **OpenTelemetry**, webhook, console  |
| Sentinel rate-limit state in hosted KV            | Pluggable store: in-memory / your DB / Redis / Valkey |
| Sentinel checks call the Infra API                | Detection runs locally in-process                     |

## Tamper-evident audit trail (hash chaining)

For compliance use-cases where the audit log must be provably unaltered, enable
hash chaining on the database sink:

```ts
audit({ chain: true });
```

Each persisted row then carries three extra columns:

- `sequence` — a monotonic, gap-free position (0-based)
- `prevHash` — the predecessor row's `rowHash` (a fixed genesis value for row 0)
- `rowHash` — `sha256(canonical(fields) + sequence + prevHash)`

Because every row commits to its predecessor, any later **alteration**,
**deletion**, **reordering** or **insertion** breaks the chain. Verify it
offline at any time:

```ts
import { verifyChain } from "better-auth-audit";

const result = await verifyChain(ctx.adapter); // { ok, count, broken }
if (!result.ok) {
  // result.broken => { sequence, id, reason: "hash_mismatch" | "prev_mismatch" | "sequence_gap" }
}
```

Operators can also attest integrity over HTTP without direct DB access. A
session-gated, **admin/owner-only** endpoint runs the same walker server-side:

```http
GET /audit/verify-chain   ->   { ok, count, broken }
```

or fold the attestation into a page of logs with the `verify` flag (admin/owner
only; silently omitted for other callers):

```http
GET /audit/list?verify=true   ->   { events, total, ..., verify: { ok, count, broken } }
```

From the typed client:

```ts
const { data } = await authClient.audit.verifyAuditChain();
if (data && !data.ok) { /* data.broken => { sequence, id, reason } */ }
```

**Tradeoff:** chaining serializes the durable write — each row must read the
current chain head to anchor on, so events are persisted one-at-a-time per
process. This lowers write throughput and is mutually exclusive with buffered /
batched writes. The columns are always declared in the schema, so enabling
`chain` never requires a separate migration; existing unchained rows simply have
`NULL` integrity columns and are not part of a verifiable chain.

## Indexing the audit log

The `auditLog` model marks its high-traffic query columns — `eventType`,
`userId`, `organizationId`, `identifier`, and `createdAt` — with `index: true`,
so `@better-auth/cli generate` (or `migrate`) emits a single-column index for
each. Those cover the `getAuditLogs` / `getAllAuditLogs` filters and the default
`createdAt DESC` sort. The `id` column is the primary key and is therefore
already unique and indexed by the adapter — no extra declaration is needed (and a
planned idempotent DB sink relies on that uniqueness for exactly-once inserts).

Per-field flags cannot express **composite** indexes, which materially help the
most common access patterns (a tenant or user reading their own recent events).
Add these by hand after running the generator — example for PostgreSQL (adjust
the identifier quoting / `IF NOT EXISTS` support for your engine):

```sql
-- "show me org X's most recent events"
CREATE INDEX IF NOT EXISTS audit_log_org_created_idx
  ON "auditLog" ("organizationId", "createdAt" DESC);

-- "show me user U's most recent events"
CREATE INDEX IF NOT EXISTS audit_log_user_created_idx
  ON "auditLog" ("userId", "createdAt" DESC);

-- "show me recent <eventType> across the instance" (e.g. sign-in failures)
CREATE INDEX IF NOT EXISTS audit_log_type_created_idx
  ON "auditLog" ("eventType", "createdAt" DESC);

-- pre-auth lookups keyed by the redacted identifier hash
CREATE INDEX IF NOT EXISTS audit_log_identifier_created_idx
  ON "auditLog" ("identifier", "createdAt" DESC);
```

A composite `(col, createdAt DESC)` index supersedes the single-column index on
`col` for these queries; keep the single-column ones only if you also filter on
that column **without** a time bound. When hash chaining is enabled, also index
`sequence` (it is walked in order by `verifyChain()`):

```sql
CREATE INDEX IF NOT EXISTS audit_log_sequence_idx ON "auditLog" ("sequence");
```

## PII redaction (cleartext by default)

Audit records are forensic evidence, so `audit()` stores the client IP address,
user-agent and the `identifier` (the email/username an actor authenticated with)
**verbatim** unless you configure redaction — the trail's investigative value
comes from those very fields. There is no automatic hashing or masking.

If you are subject to data-minimization rules (GDPR/CCPA) or do not need raw PII
for investigations, opt into redaction:

```ts
audit({
  redact: {
    ipAddress: true,        // drop the IP from every event
    userAgent: true,        // drop the user-agent
    identifier: "hash",     // "keep" (default) | "mask" | "hash" | "drop"
    // custom: (event) => ({ ...event, metadata: scrub(event.metadata) }),
  },
});
```

When no `redact` policy covers a PII field, the plugin emits a **single startup
warning** naming the cleartext fields. Once you have made a deliberate choice,
silence it with `warnOnCleartextPII: false`.

## Development

```bash
pnpm install
pnpm -r build      # build all packages
pnpm -r test       # run all test suites
pnpm -r typecheck
```

Requires pnpm and Node 20+.

## License

Dual-licensed under either [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option — `SPDX: (MIT OR Apache-2.0)`.
